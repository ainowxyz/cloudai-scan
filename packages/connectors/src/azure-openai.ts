import type { AzureOpenAIAccountFact, AzureOpenAIDeploymentFact, AzureOpenAIFacts, AzureOpenAIRaiPolicyFact } from "@cloudaisecurity/checks";
import { getJson, incompleteList, ProviderHttpError, retryBudget, type CollectResult, type Connector, type Credentials, type RetryBudget, type VerifyResult, verifyFailure } from "./types.js";

const ARM_BASE = "https://management.azure.com";
const COGNITIVE_API_VERSION = "2024-10-01";
const INSIGHTS_API_VERSION = "2021-05-01-preview";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const RG_RE = /^[-\w.()]{1,90}$/;

export interface ParsedAzureCreds {
  tenantId: string;
  subscriptionId: string;
  resourceGroup?: string;
  clientId: string;
  clientSecret: string;
}

/**
 * Parses Azure OpenAI credentials from `accountId` ("<tenantId>/<subscriptionId>" or
 * "<tenantId>/<subscriptionId>/<resourceGroup>") and `secret` ("<clientId>:<clientSecret>").
 */
export function parseAzureCredentials(creds: Credentials): ParsedAzureCreds | { error: string } {
  const rawAccount = (creds.accountId ?? "").trim();
  const parts = rawAccount.split("/").map((s) => s.trim()).filter(Boolean);
  if (parts.length < 2 || parts.length > 3) {
    return { error: "Enter the Azure scope as <tenant-id>/<subscription-id> (or <tenant-id>/<subscription-id>/<resource-group>)." };
  }
  const [tenantId, subscriptionId, resourceGroup] = parts;
  if (!UUID_RE.test(tenantId!) || !UUID_RE.test(subscriptionId!)) {
    return { error: "Tenant ID and Subscription ID must be valid Azure GUIDs." };
  }
  // Azure allows no name that ends in a period, and "." or ".." would not stay one part of a path.
  if (resourceGroup !== undefined && (!RG_RE.test(resourceGroup) || resourceGroup.endsWith("."))) {
    return { error: "Resource group name contains unsupported characters." };
  }

  const rawSecret = creds.secret.trim();
  const sep = rawSecret.indexOf(":");
  if (sep <= 0 || sep === rawSecret.length - 1) {
    return { error: "Enter the Entra ID service principal credential as <client-id>:<client-secret>." };
  }
  const clientId = rawSecret.slice(0, sep).trim();
  const clientSecret = rawSecret.slice(sep + 1).trim();
  if (!UUID_RE.test(clientId) || clientSecret.length < 8) {
    return { error: "Client ID must be a valid Azure GUID and client secret must be non-empty." };
  }
  return { tenantId: tenantId!, subscriptionId: subscriptionId!, resourceGroup, clientId, clientSecret };
}

async function fetchArmToken(parsed: ParsedAzureCreds, budget?: RetryBudget): Promise<string> {
  const body = new URLSearchParams({
    grant_type: "client_credentials",
    client_id: parsed.clientId,
    client_secret: parsed.clientSecret,
    scope: "https://management.azure.com/.default",
  }).toString();
  const res = await getJson<{ access_token?: string }>(
    `https://login.microsoftonline.com/${encodeURIComponent(parsed.tenantId)}/oauth2/v2.0/token`,
    { "content-type": "application/x-www-form-urlencoded" },
    // The secret as it is, and as the form body writes it.
    { method: "POST", body, budget, secrets: [parsed.clientSecret, new URLSearchParams({ s: parsed.clientSecret }).toString().slice(2)] },
  );
  if (!res.access_token) {
    throw new ProviderHttpError("POST /oauth2/v2.0/token", 401, "Microsoft Entra ID did not return an access token.");
  }
  return res.access_token;
}

async function armListAll<T>(firstUrl: string, headers: Record<string, string>, budget: RetryBudget, maxPages = 20): Promise<T[]> {
  const out: T[] = [];
  let nextUrl: string | undefined = firstUrl;
  for (let i = 0; i < maxPages && nextUrl; i++) {
    const page: { value?: unknown; nextLink?: string } = await getJson<{ value?: unknown; nextLink?: string }>(nextUrl, headers, { budget });
    if (!Array.isArray(page?.value)) {
      throw new ProviderHttpError(nextUrl.replace(ARM_BASE, "").split("?")[0]!, 502, "Unexpected Azure Resource Manager list response: missing value array.");
    }
    out.push(...(page.value as T[]));
    if (!page.nextLink) return out;
    nextUrl = page.nextLink;
  }
  throw incompleteList(firstUrl.replace(ARM_BASE, "").split("?")[0]!);
}

function accountsListUrl(parsed: ParsedAzureCreds): string {
  const scope = parsed.resourceGroup
    ? `/subscriptions/${encodeURIComponent(parsed.subscriptionId)}/resourceGroups/${encodeURIComponent(parsed.resourceGroup)}`
    : `/subscriptions/${encodeURIComponent(parsed.subscriptionId)}`;
  return `${ARM_BASE}${scope}/providers/Microsoft.CognitiveServices/accounts?api-version=${COGNITIVE_API_VERSION}`;
}

function isOpenAIAccount(raw: any): boolean {
  const kind = String(raw?.kind ?? "").toLowerCase();
  return kind === "openai" || kind === "aiservices";
}

const HARM_CATEGORIES = ["hate", "sexual", "violence", "selfharm"] as const;

function normFilterName(raw: unknown): string {
  return String(raw ?? "")
    .toLowerCase()
    .replace(/[\s_-]+/g, "");
}

function parseRaiPolicy(raw: any): AzureOpenAIRaiPolicyFact {
  const filters: any[] = Array.isArray(raw?.properties?.contentFilters) ? raw.properties.contentFilters : [];
  // Require both enabled and blocking so annotation-only filters do not count as enforced filtering.
  const enforced = filters.filter((f) => f?.enabled !== false && f?.blocking === true);
  // Require all four harm categories to block on both Prompt and Completion.
  const hasContentFilters = HARM_CATEGORIES.every((cat) => {
    const matching = enforced.filter((f) => normFilterName(f?.name) === cat);
    const hasPrompt = matching.some((f) => String(f?.source ?? "").toLowerCase() === "prompt");
    const hasCompletion = matching.some((f) => String(f?.source ?? "").toLowerCase() === "completion");
    return hasPrompt && hasCompletion;
  });
  const hasJailbreakShield = enforced.some((f) => normFilterName(f?.name) === "jailbreak");
  const hasIndirectAttackShield = enforced.some((f) => normFilterName(f?.name) === "indirectattack");
  return { name: String(raw?.name ?? ""), hasContentFilters, hasJailbreakShield, hasIndirectAttackShield };
}

export const azureOpenAIConnector: Connector<"azure-openai"> = {
  provider: "azure-openai",
  credentialGuide: {
    label: "Microsoft Entra ID service principal",
    docsUrl: "https://learn.microsoft.com/en-us/azure/ai-services/openai/how-to/role-based-access-control",
    readOnlyByProvider: false,
    readOnlyOption: "Reader",
    scope: "Assign the built-in Reader role on your Azure subscription or resource group containing Azure OpenAI resources. Reader cannot modify resources, read API keys or invoke models, though a service principal granted broader roles would still be accepted.",
    use: "We request an Azure Resource Manager access token from login.microsoftonline.com and send only GET requests to management.azure.com for CognitiveServices accounts, deployments, raiPolicies and diagnosticSettings.",
  },

  async verify(creds: Credentials): Promise<VerifyResult> {
    const parsed = parseAzureCredentials(creds);
    if ("error" in parsed) return { ok: false, permissions: [], reason: "refused", error: parsed.error };
    try {
      const token = await fetchArmToken(parsed);
      await getJson(accountsListUrl(parsed), { authorization: `Bearer ${token}` });
      return {
        ok: true,
        permissions: ["CognitiveServices/accounts:read"],
      };
    } catch (e) {
      return verifyFailure("Azure OpenAI", e, (status) => {
        if (status === 400 || status === 401) return "Entra ID rejected the service principal credentials. Check the Tenant ID, Client ID and Client Secret.";
        if (status === 403) return "This service principal does not have Reader access to the Azure subscription or resource group.";
        if (status === 404) return "The Azure subscription or resource group was not found.";
        return undefined;
      });
    }
  },

  async collect(creds: Credentials, now = new Date()): Promise<CollectResult<"azure-openai">> {
    const parsed = parseAzureCredentials(creds);
    if ("error" in parsed) {
      return {
        facts: { collectedAt: now.toISOString() },
        errors: [{ endpoint: "credentials", status: 400, message: parsed.error }],
        endpoints: ["credentials"],
      };
    }

    const errors: CollectResult<"azure-openai">["errors"] = [];
    const endpoints: string[] = [];
    const budget = retryBudget();
    const attempt = async <T>(endpoint: string, fn: () => Promise<T>): Promise<T | undefined> => {
      endpoints.push(endpoint);
      try {
        return await fn();
      } catch (e) {
        errors.push({ endpoint, status: e instanceof ProviderHttpError ? e.status : 0, message: e instanceof Error ? e.message : String(e) });
        return undefined;
      }
    };

    const token = await attempt("POST /oauth2/v2.0/token", () => fetchArmToken(parsed, budget));
    if (!token) {
      return { facts: { collectedAt: now.toISOString() }, errors, endpoints };
    }
    // Signing in reads nothing from the account. A token that was issued is not listed as a request, or a run
    // that could read no account would count it as one that answered.
    endpoints.pop();
    const headers = { authorization: `Bearer ${token}` };

    const rawAccounts = await attempt("GET /providers/Microsoft.CognitiveServices/accounts", () =>
      armListAll<any>(accountsListUrl(parsed), headers, budget),
    );
    if (!rawAccounts) {
      return { facts: { collectedAt: now.toISOString() }, errors, endpoints };
    }

    const accounts: AzureOpenAIAccountFact[] = [];
    for (const raw of rawAccounts.filter(isOpenAIAccount)) {
      const resourceId = String(raw.id ?? "");
      const name = String(raw.name ?? "");
      const location = String(raw.location ?? "unknown");
      const props = raw.properties ?? {};
      // An account that never set disableLocalAuth or encryption can come back without it: it then accepts keys and
      // Microsoft manages the encryption key. Only an account returned with its properties is read that way.
      const unset = (value: unknown) => typeof raw.properties === "object" && raw.properties !== null && value == null;

      const rawDeployments = await attempt(`GET ${name}/deployments`, () =>
        armListAll<any>(`${ARM_BASE}${resourceId}/deployments?api-version=${COGNITIVE_API_VERSION}`, headers, budget),
      );
      const deployments: AzureOpenAIDeploymentFact[] | undefined = rawDeployments?.map((d: any) => ({
        name: String(d?.name ?? ""),
        modelName: String(d?.properties?.model?.name ?? "unknown"),
        modelVersion: d?.properties?.model?.version ? String(d.properties.model.version) : null,
        skuName: d?.sku?.name ? String(d.sku.name) : null,
        raiPolicyName: typeof d?.properties?.raiPolicyName === "string" && d.properties.raiPolicyName.trim() ? d.properties.raiPolicyName.trim() : null,
      }));

      const rawRai = await attempt(`GET ${name}/raiPolicies`, () =>
        armListAll<any>(`${ARM_BASE}${resourceId}/raiPolicies?api-version=${COGNITIVE_API_VERSION}`, headers, budget),
      );
      const raiPolicies: AzureOpenAIRaiPolicyFact[] | undefined = rawRai?.map(parseRaiPolicy);

      const rawDiag = await attempt(`GET ${name}/diagnosticSettings`, () =>
        getJson<{ value?: unknown }>(`${ARM_BASE}${resourceId}/providers/Microsoft.Insights/diagnosticSettings?api-version=${INSIGHTS_API_VERSION}`, headers, { budget }),
      );
      const diagnosticLoggingEnabled =
        rawDiag === undefined || !Array.isArray(rawDiag.value)
          ? undefined
          : rawDiag.value.some(
              (s: any) =>
                Array.isArray(s?.properties?.logs) && s.properties.logs.some((l: any) => l?.enabled === true),
            );

      accounts.push({
        id: resourceId,
        name,
        location,
        disableLocalAuth: unset(props.disableLocalAuth) ? false : typeof props.disableLocalAuth === "boolean" ? props.disableLocalAuth : null,
        publicNetworkAccess: typeof props.publicNetworkAccess === "string" ? props.publicNetworkAccess : null,
        networkDefaultAction: typeof props.networkAcls?.defaultAction === "string" ? props.networkAcls.defaultAction : null,
        encryptionKeySource: unset(props.encryption) ? "Microsoft.CognitiveServices" : typeof props.encryption?.keySource === "string" ? props.encryption.keySource : null,
        deployments,
        raiPolicies,
        diagnosticLoggingEnabled,
      });
    }

    const facts: AzureOpenAIFacts = { accounts, scope: parsed.resourceGroup ? "resource group" : "subscription", collectedAt: now.toISOString() };
    return { facts, errors, endpoints };
  },
};
