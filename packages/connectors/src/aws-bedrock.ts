import type { AwsBedrockFacts, AwsBedrockGuardrailFact } from "@cloudaisecurity/checks";
import { signAwsGetHeaders } from "./aws-sigv4.js";
import { getJson, incompleteList, ProviderHttpError, retryBudget, type CollectResult, type Connector, type Credentials, type RetryBudget, type VerifyResult, verifyFailure } from "./types.js";

const REGION_RE = /^[a-z]{2}(?:-[a-z]+)+-\d+$/;
const ACCESS_KEY_RE = /^(?:AKIA|ASIA)[A-Z0-9]{16}$/;
const MAX_DETAIL_FETCHES = 50;

export interface ParsedAwsBedrockCreds {
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

/**
 * Parses AWS Bedrock credentials from `accountId` ("<region>", e.g. "us-east-1")
 * and `secret` ("<accessKeyId>:<secretAccessKey>" or "<accessKeyId>:<secretAccessKey>:<sessionToken>").
 */
export function parseAwsBedrockCredentials(creds: Credentials): ParsedAwsBedrockCreds | { error: string } {
  const region = (creds.accountId ?? "").trim().toLowerCase();
  if (!REGION_RE.test(region)) {
    return { error: "Enter a valid AWS region (for example, us-east-1 or eu-west-1)." };
  }
  const parts = creds.secret.trim().split(":");
  if (parts.length < 2 || parts.length > 3) {
    return { error: "Enter the AWS IAM credential as <access-key-id>:<secret-access-key>." };
  }
  const [accessKeyId, secretAccessKey, sessionToken] = parts.map((s) => s.trim());
  if (!ACCESS_KEY_RE.test(accessKeyId!) || !secretAccessKey || secretAccessKey.length < 16) {
    return { error: "Access key ID must be a valid AWS key (AKIA... or ASIA...) and secret access key must be non-empty." };
  }
  return { region, accessKeyId: accessKeyId!, secretAccessKey, ...(sessionToken ? { sessionToken } : {}) };
}

async function bedrockGet<T>(parsed: ParsedAwsBedrockCreds & { budget?: RetryBudget }, path: string, now?: Date): Promise<T> {
  const url = `https://bedrock.${parsed.region}.amazonaws.com${path}`;
  const headers = await signAwsGetHeaders({
    url,
    region: parsed.region,
    service: "bedrock",
    accessKeyId: parsed.accessKeyId,
    secretAccessKey: parsed.secretAccessKey,
    sessionToken: parsed.sessionToken,
    now,
  });
  return getJson<T>(url, headers, { budget: parsed.budget });
}

async function bedrockListAll<T>(
  parsed: ParsedAwsBedrockCreds,
  path: string,
  listKey: string,
  now?: Date,
  maxPages = 20,
): Promise<T[]> {
  const out: T[] = [];
  let nextToken: string | undefined;
  for (let i = 0; i < maxPages; i++) {
    const sep = path.includes("?") ? "&" : "?";
    const urlPath = `${path}${nextToken ? `${sep}nextToken=${encodeURIComponent(nextToken)}` : ""}`;
    const res = await bedrockGet<Record<string, any>>(parsed, urlPath, now);
    if (!Array.isArray(res?.[listKey])) {
      throw new ProviderHttpError(path.split("?")[0]!, 502, `Unexpected Bedrock list response: missing ${listKey} array.`);
    }
    out.push(...(res[listKey] as T[]));
    if (!res.nextToken) return out;
    nextToken = String(res.nextToken);
  }
  throw incompleteList(path.split("?")[0]!);
}

function isSideActive(enabled: unknown, action: unknown, fallbackAction = "BLOCK"): boolean {
  if (enabled === false) return false;
  const resolved = typeof action === "string" && action.trim().length > 0 ? action : fallbackAction;
  return resolved.toUpperCase() !== "NONE";
}

function isContentFilterActive(f: any): boolean {
  const inputActive =
    typeof f?.inputStrength === "string" &&
    f.inputStrength.toUpperCase() !== "NONE" &&
    isSideActive(f?.inputEnabled, f?.inputAction);
  const outputActive =
    typeof f?.outputStrength === "string" &&
    f.outputStrength.toUpperCase() !== "NONE" &&
    isSideActive(f?.outputEnabled, f?.outputAction);
  return inputActive || outputActive;
}

function isTopicActive(t: any): boolean {
  return isSideActive(t?.inputEnabled, t?.inputAction) || isSideActive(t?.outputEnabled, t?.outputAction);
}

function isSensitiveItemActive(item: any): boolean {
  const topAction = typeof item?.action === "string" && item.action.trim().length > 0 ? item.action : "BLOCK";
  if (topAction.toUpperCase() === "NONE") return false;
  return (
    isSideActive(item?.inputEnabled, item?.inputAction, topAction) ||
    isSideActive(item?.outputEnabled, item?.outputAction, topAction)
  );
}

function parseGuardrailDetail(detail: any, fallbackId: string, fallbackName: string, version: string): AwsBedrockGuardrailFact {
  const filters: any[] = Array.isArray(detail?.contentPolicy?.filters) ? detail.contentPolicy.filters : [];
  const activeFilters = filters.filter(isContentFilterActive);
  const hasContentFilter = activeFilters.length > 0;
  const hasPromptAttackFilter = activeFilters.some((f) => String(f?.type ?? "").toUpperCase() === "PROMPT_ATTACK");
  const topics: any[] = Array.isArray(detail?.topicPolicy?.topics) ? detail.topicPolicy.topics : [];
  const hasTopicPolicy = topics.some(isTopicActive);
  const piiEntities: any[] = Array.isArray(detail?.sensitiveInformationPolicy?.piiEntities)
    ? detail.sensitiveInformationPolicy.piiEntities
    : [];
  const regexes: any[] = Array.isArray(detail?.sensitiveInformationPolicy?.regexes)
    ? detail.sensitiveInformationPolicy.regexes
    : [];
  const hasSensitiveInfoFilter = piiEntities.some(isSensitiveItemActive) || regexes.some(isSensitiveItemActive);
  const hasKmsKey = typeof detail?.kmsKeyArn === "string" && detail.kmsKeyArn.trim().length > 0;
  return {
    id: String(detail?.guardrailId ?? fallbackId),
    name: String(detail?.name ?? fallbackName),
    version,
    hasContentFilter,
    hasPromptAttackFilter,
    hasTopicPolicy,
    hasSensitiveInfoFilter,
    hasKmsKey,
  };
}

export const awsBedrockConnector: Connector<"aws-bedrock"> = {
  provider: "aws-bedrock",
  credentialGuide: {
    label: "AWS IAM access key",
    docsUrl: "https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonBedrockReadOnly.html",
    readOnlyByProvider: false,
    readOnlyOption: "AmazonBedrockReadOnly",
    scope: "Attach the AWS managed policy AmazonBedrockReadOnly (or a custom read-only policy for Bedrock control-plane Get/List actions) in the connected region. A credential with broader IAM permissions would still be accepted.",
    use: "We send only SigV4-signed GET requests to bedrock.<region>.amazonaws.com. No model invocations or write calls are ever sent.",
  },

  async verify(creds: Credentials): Promise<VerifyResult> {
    const parsed = parseAwsBedrockCredentials(creds);
    if ("error" in parsed) return { ok: false, permissions: [], reason: "refused", error: parsed.error };
    try {
      await bedrockGet(parsed, "/logging/modelinvocations");
      return {
        ok: true,
        permissions: ["bedrock:GetModelInvocationLoggingConfiguration"],
      };
    } catch (e) {
      return verifyFailure("AWS Bedrock", e, (status) => {
        if (status === 401 || status === 403) {
          return "AWS rejected the credential or denied bedrock:GetModelInvocationLoggingConfiguration. Attach AmazonBedrockReadOnly and check the region.";
        }
        return undefined;
      });
    }
  },

  async collect(creds: Credentials, now = new Date()): Promise<CollectResult<"aws-bedrock">> {
    const parsed = parseAwsBedrockCredentials(creds);
    if ("error" in parsed) {
      return {
        facts: { region: creds.accountId ?? "", collectedAt: now.toISOString() },
        errors: [{ endpoint: "credentials", status: 400, message: parsed.error }],
        endpoints: ["credentials"],
      };
    }
    // One per collection: every bedrockGet below reads it from the parsed credential.
    Object.assign(parsed, { budget: retryBudget() });

    const errors: CollectResult<"aws-bedrock">["errors"] = [];
    const endpoints: string[] = [];
    const attempt = async <T>(endpoint: string, fn: () => Promise<T>): Promise<T | undefined> => {
      endpoints.push(endpoint);
      try {
        return await fn();
      } catch (e) {
        errors.push({ endpoint, status: e instanceof ProviderHttpError ? e.status : 0, message: e instanceof Error ? e.message : String(e) });
        return undefined;
      }
    };

    const loggingRaw = await attempt("GET /logging/modelinvocations", () => bedrockGet<any>(parsed, "/logging/modelinvocations", now));
    const invocationLogging =
      loggingRaw === undefined
        ? undefined
        : {
            s3Enabled: Boolean(loggingRaw?.loggingConfig?.s3Config?.bucketName),
            cloudWatchEnabled: Boolean(loggingRaw?.loggingConfig?.cloudWatchConfig?.logGroupName),
            textDataDeliveryEnabled:
              typeof loggingRaw?.loggingConfig?.textDataDeliveryEnabled === "boolean"
                ? loggingRaw.loggingConfig.textDataDeliveryEnabled
                : null,
          };

    const guardrailList = await attempt("GET /guardrails", async () => {
      const list = await bedrockListAll<any>(parsed, "/guardrails", "guardrails", now);
      if (list.length > MAX_DETAIL_FETCHES) throw incompleteList("/guardrails");
      return list;
    });
    let guardrails: AwsBedrockGuardrailFact[] | undefined;
    let guardrailsUnreadableCount = 0;
    if (guardrailList !== undefined) {
      guardrails = [];
      for (const summary of guardrailList) {
        const id = String(summary?.id ?? "");
        const name = String(summary?.name ?? id);
        if (!id) {
          guardrailsUnreadableCount++;
          continue;
        }
        // The list without an identifier holds working drafts only. Listing one guardrail adds its published versions.
        const versions = await attempt(`GET /guardrails?guardrailIdentifier=${id}`, () =>
          bedrockListAll<any>(parsed, `/guardrails?guardrailIdentifier=${encodeURIComponent(String(summary?.arn || id))}`, "guardrails", now),
        );
        // Without the list it is not known whether the draft is what runs, so the draft is not read in its place.
        if (!versions) {
          guardrailsUnreadableCount++;
          continue;
        }
        const published = versions.map((v) => String(v?.version)).filter((v) => /^\d+$/.test(v)).map(Number);
        const version = published.length > 0 ? String(Math.max(...published)) : "DRAFT";
        const detail = await attempt(`GET /guardrails/${id}`, () =>
          bedrockGet<any>(parsed, `/guardrails/${encodeURIComponent(id)}?guardrailVersion=${version}`, now),
        );
        if (detail) guardrails.push(parseGuardrailDetail(detail, id, name, version));
        else guardrailsUnreadableCount++;
      }
    }

    const customRaw = await attempt("GET /custom-models", async () => {
      const list = await bedrockListAll<any>(parsed, "/custom-models", "modelSummaries", now);
      if (list.length > MAX_DETAIL_FETCHES) throw incompleteList("/custom-models");
      return list;
    });
    let customModels: AwsBedrockFacts["customModels"];
    if (customRaw !== undefined) {
      customModels = [];
      for (const summary of customRaw) {
        const id = String(summary?.modelArn ?? summary?.modelName ?? "");
        const name = String(summary?.modelName ?? id);
        const baseModelArn = summary?.baseModelArn ? String(summary.baseModelArn) : null;
        if (!id) {
          customModels.push({ name, baseModelArn, hasKmsKey: null });
          continue;
        }
        const detail = await attempt(`GET /custom-models/${name}`, () =>
          bedrockGet<any>(parsed, `/custom-models/${encodeURIComponent(id)}`, now),
        );
        customModels.push({
          name,
          baseModelArn,
          hasKmsKey: detail === undefined ? null : typeof detail?.modelKmsKeyArn === "string" && detail.modelKmsKeyArn.trim().length > 0,
        });
      }
    }

    const jobsRaw = await attempt("GET /model-customization-jobs", async () => {
      const list = await bedrockListAll<any>(parsed, "/model-customization-jobs", "modelCustomizationJobSummaries", now);
      if (list.length > MAX_DETAIL_FETCHES) throw incompleteList("/model-customization-jobs");
      return list;
    });
    let customizationJobs: AwsBedrockFacts["customizationJobs"];
    if (jobsRaw !== undefined) {
      customizationJobs = [];
      for (const summary of jobsRaw) {
        const id = String(summary?.jobArn ?? summary?.jobName ?? "");
        const name = String(summary?.jobName ?? id);
        if (!id) {
          customizationJobs.push({ name, hasKmsKey: null, hasVpcConfig: null });
          continue;
        }
        const detail = await attempt(`GET /model-customization-jobs/${name}`, () =>
          bedrockGet<any>(parsed, `/model-customization-jobs/${encodeURIComponent(id)}`, now),
        );
        customizationJobs.push({
          name,
          hasKmsKey: detail === undefined ? null : typeof detail?.outputModelKmsKeyArn === "string" && detail.outputModelKmsKeyArn.trim().length > 0,
          hasVpcConfig: detail === undefined ? null : Boolean(detail?.vpcConfig?.subnetIds?.length),
        });
      }
    }

    // The account's own profiles only. Without the type, AWS lists its cross-region profiles, which every account has.
    const profilesRaw = await attempt("GET /inference-profiles", () =>
      bedrockListAll<any>(parsed, "/inference-profiles?type=APPLICATION", "inferenceProfileSummaries", now),
    );
    const inferenceProfiles = profilesRaw?.map((p: any) => ({
      id: String(p?.inferenceProfileId ?? p?.inferenceProfileName ?? ""),
      type: p?.type ? String(p.type) : null,
      name: p?.inferenceProfileName ? String(p.inferenceProfileName) : null,
      modelArns: (Array.isArray(p?.models) ? p.models : []).map((m: any) => String(m?.modelArn ?? "")).filter(Boolean),
    }));

    const provisionedRaw = await attempt("GET /provisioned-model-throughputs", () =>
      bedrockListAll<any>(parsed, "/provisioned-model-throughputs", "provisionedModelSummaries", now),
    );
    const provisionedThroughputs = provisionedRaw?.map((pt: any) => ({
      modelArn: String(pt?.modelArn ?? pt?.provisionedModelName ?? ""),
      status: pt?.status ? String(pt.status) : null,
      name: pt?.provisionedModelName ? String(pt.provisionedModelName) : null,
      foundationModelArn: pt?.foundationModelArn ? String(pt.foundationModelArn) : null,
    }));

    const facts: AwsBedrockFacts = {
      region: parsed.region,
      invocationLogging,
      guardrails,
      ...(guardrailsUnreadableCount > 0 ? { guardrailsUnreadableCount } : {}),
      customModels,
      customizationJobs,
      inferenceProfiles,
      provisionedThroughputs,
      collectedAt: now.toISOString(),
    };
    return { facts, errors, endpoints };
  },
};
