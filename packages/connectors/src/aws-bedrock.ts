import type { AwsBedrockFacts, AwsBedrockGuardrailFact } from "@cloudaisecurity/checks";
import { signAwsGetHeaders } from "./aws-sigv4.js";
import { getJson, incompleteList, ProviderHttpError, type CollectResult, type Connector, type Credentials, type VerifyResult, verifyFailure } from "./types.js";

const REGION_RE = /^[a-z]{2}(?:-[a-z]+)+-\d+$/;
const ACCESS_KEY_RE = /^(?:AKIA|ASIA)[A-Z0-9]{16}$/;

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

async function bedrockGet<T>(parsed: ParsedAwsBedrockCreds, path: string, now?: Date): Promise<T> {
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
  return getJson<T>(url, headers);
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
    const items = Array.isArray(res[listKey]) ? (res[listKey] as T[]) : [];
    out.push(...items);
    if (!res.nextToken) return out;
    nextToken = String(res.nextToken);
  }
  throw incompleteList(path.split("?")[0]!);
}

function parseGuardrailDetail(detail: any, fallbackId: string, fallbackName: string): AwsBedrockGuardrailFact {
  const filters: any[] = Array.isArray(detail?.contentPolicy?.filters) ? detail.contentPolicy.filters : [];
  const activeFilters = filters.filter(
    (f) =>
      (typeof f?.inputStrength === "string" && f.inputStrength !== "NONE") ||
      (typeof f?.outputStrength === "string" && f.outputStrength !== "NONE"),
  );
  const hasContentFilter = activeFilters.length > 0;
  const hasPromptAttackFilter = activeFilters.some((f) => String(f?.type ?? "").toUpperCase() === "PROMPT_ATTACK");
  const hasTopicPolicy = Array.isArray(detail?.topicPolicy?.topics) && detail.topicPolicy.topics.length > 0;
  const hasSensitiveInfoFilter =
    (Array.isArray(detail?.sensitiveInformationPolicy?.piiEntities) && detail.sensitiveInformationPolicy.piiEntities.length > 0) ||
    (Array.isArray(detail?.sensitiveInformationPolicy?.regexes) && detail.sensitiveInformationPolicy.regexes.length > 0);
  const hasKmsKey = typeof detail?.kmsKeyArn === "string" && detail.kmsKeyArn.trim().length > 0;
  return {
    id: String(detail?.guardrailId ?? fallbackId),
    name: String(detail?.name ?? fallbackName),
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
    label: "AWS IAM read-only access key (AmazonBedrockReadOnly)",
    docsUrl: "https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonBedrockReadOnly.html",
    readOnlyByProvider: true,
    scope: "Attach the AWS managed policy AmazonBedrockReadOnly (or a custom policy with bedrock:GetModelInvocationLoggingConfiguration, ListGuardrails, GetGuardrail, ListCustomModels, ListModelCustomizationJobs, ListInferenceProfiles and ListProvisionedModelThroughputs) in the connected region.",
    use: "We send only SigV4-signed GET requests to bedrock.<region>.amazonaws.com. No model invocations or write calls are ever sent.",
  },

  async verify(creds: Credentials): Promise<VerifyResult> {
    const parsed = parseAwsBedrockCredentials(creds);
    if ("error" in parsed) return { ok: false, permissions: [], reason: "refused", error: parsed.error };
    try {
      await bedrockGet(parsed, "/logging/modelinvocations");
      return {
        ok: true,
        permissions: ["bedrock:GetModelInvocationLoggingConfiguration", "bedrock:ListGuardrails", "bedrock:ListInferenceProfiles"],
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

    const guardrailList = await attempt("GET /guardrails", () => bedrockListAll<any>(parsed, "/guardrails", "guardrails", now));
    let guardrails: AwsBedrockGuardrailFact[] | undefined;
    if (guardrailList !== undefined) {
      guardrails = [];
      for (const summary of guardrailList.slice(0, 50)) {
        const id = String(summary?.id ?? "");
        const name = String(summary?.name ?? id);
        if (!id) continue;
        const detail = await attempt(`GET /guardrails/${id}`, () => bedrockGet<any>(parsed, `/guardrails/${encodeURIComponent(id)}`, now));
        if (detail) guardrails.push(parseGuardrailDetail(detail, id, name));
      }
    }

    const customRaw = await attempt("GET /custom-models", () => bedrockListAll<any>(parsed, "/custom-models", "modelSummaries", now));
    const customModels = customRaw?.map((m: any) => ({
      name: String(m?.modelName ?? m?.modelArn ?? ""),
      baseModelArn: m?.baseModelArn ? String(m.baseModelArn) : null,
      hasKmsKey: typeof m?.modelKmsKeyArn === "string" && m.modelKmsKeyArn.trim().length > 0,
    }));

    const jobsRaw = await attempt("GET /model-customization-jobs", () =>
      bedrockListAll<any>(parsed, "/model-customization-jobs", "modelCustomizationJobSummaries", now),
    );
    const customizationJobs = jobsRaw?.map((j: any) => ({
      name: String(j?.jobName ?? j?.jobArn ?? ""),
      hasKmsKey: typeof j?.customModelKmsKeyArn === "string" && j.customModelKmsKeyArn.trim().length > 0,
      hasVpcConfig: Boolean(j?.vpcConfig?.subnetIds?.length),
    }));

    const profilesRaw = await attempt("GET /inference-profiles", () =>
      bedrockListAll<any>(parsed, "/inference-profiles", "inferenceProfileSummaries", now),
    );
    const inferenceProfiles = profilesRaw?.map((p: any) => ({
      id: String(p?.inferenceProfileId ?? p?.inferenceProfileName ?? ""),
      type: p?.type ? String(p.type) : null,
    }));

    const provisionedRaw = await attempt("GET /provisioned-model-throughputs", () =>
      bedrockListAll<any>(parsed, "/provisioned-model-throughputs", "provisionedModelSummaries", now),
    );
    const provisionedThroughputs = provisionedRaw?.map((pt: any) => ({
      modelArn: String(pt?.modelArn ?? pt?.provisionedModelName ?? ""),
      status: pt?.status ? String(pt.status) : null,
    }));

    const facts: AwsBedrockFacts = {
      region: parsed.region,
      invocationLogging,
      guardrails,
      customModels,
      customizationJobs,
      inferenceProfiles,
      provisionedThroughputs,
      collectedAt: now.toISOString(),
    };
    return { facts, errors, endpoints };
  },
};
