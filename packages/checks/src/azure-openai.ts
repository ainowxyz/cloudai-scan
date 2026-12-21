import type { AzureOpenAIFacts, CheckDefinition } from "./types.js";
import { agree, notApplicable, notReadable, pluralise } from "./util.js";

const DOCS_ACCOUNTS = "https://learn.microsoft.com/en-us/rest/api/aiservices/accountmanagement/accounts/list";
const DOCS_DEPLOYMENTS = "https://learn.microsoft.com/en-us/rest/api/aiservices/accountmanagement/deployments/list";
const DOCS_RAI = "https://learn.microsoft.com/en-us/rest/api/aiservices/accountmanagement/rai-policies/list";
const DOCS_DIAG = "https://learn.microsoft.com/en-us/rest/api/monitor/diagnostic-settings/list";

export const azureOpenAIChecks: CheckDefinition<AzureOpenAIFacts>[] = [
  {
    id: "AZO-001",
    provider: "azure-openai",
    title: "Static API key authentication is disabled",
    description: "Reads properties.disableLocalAuth on each Azure OpenAI account. When true, static API keys are refused and callers must authenticate with Microsoft Entra ID.",
    severity: "high",
    source: "GET /subscriptions/{subscriptionId}/providers/Microsoft.CognitiveServices/accounts: properties.disableLocalAuth",
    docsUrl: DOCS_ACCOUNTS,
    limits: "Shows whether local API key authentication is disabled on the resource. It does not inspect which Entra ID principals hold data-plane roles.",
    remediation: "Migrate callers to Microsoft Entra ID managed identities or service principals and set disableLocalAuth to true on each Azure OpenAI account.",
    answers: [
      { framework: "generic-ai", itemId: "GAI-12" },
      { framework: "generic-ai", itemId: "GAI-14" },
    ],
    evaluate: (f) => {
      if (!f.accounts) return notReadable("Azure OpenAI accounts could not be read with this credential.");
      if (f.accounts.length === 0) return notApplicable("No Azure OpenAI accounts found in scope.");
      const unknown = f.accounts.filter((a) => a.disableLocalAuth === null);
      if (unknown.length === f.accounts.length) return notReadable("disableLocalAuth was not returned for any Azure OpenAI account.");
      const enabled = f.accounts.filter((a) => a.disableLocalAuth !== true);
      const disabledCount = f.accounts.length - enabled.length;
      const observed = [`${disabledCount} of ${pluralise(f.accounts.length, "Azure OpenAI account")} with static API keys disabled`];
      return enabled.length === 0
        ? { status: "pass", summary: "Static API key authentication is disabled on every Azure OpenAI account.", evidence: [], observed }
        : {
            status: "fail",
            summary: `${pluralise(enabled.length, "Azure OpenAI account")} still ${agree(enabled.length, "allows", "allow")} static API key authentication.`,
            evidence: enabled.slice(0, 10).map((a) => a.name),
            observed,
          };
    },
  },
  {
    id: "AZO-002",
    provider: "azure-openai",
    title: "Public network access is restricted",
    description: "Reads properties.publicNetworkAccess and properties.networkAcls.defaultAction on each Azure OpenAI account. Passes when public network access is disabled or default network access is Deny.",
    severity: "high",
    source: "GET /subscriptions/{subscriptionId}/providers/Microsoft.CognitiveServices/accounts: properties.publicNetworkAccess, properties.networkAcls.defaultAction",
    docsUrl: DOCS_ACCOUNTS,
    limits: "Shows network boundary settings on the Azure OpenAI resource. It does not inspect private endpoint routing, VNet peerings or firewall rules upstream.",
    remediation: "Set publicNetworkAccess to Disabled (with Private Endpoints) or set networkAcls.defaultAction to Deny with explicit VNet or IP allow rules.",
    answers: [{ framework: "generic-ai", itemId: "GAI-04" }],
    evaluate: (f) => {
      if (!f.accounts) return notReadable("Azure OpenAI accounts could not be read with this credential.");
      if (f.accounts.length === 0) return notApplicable("No Azure OpenAI accounts found in scope.");
      const readable = f.accounts.filter((a) => a.publicNetworkAccess !== null || a.networkDefaultAction !== null);
      if (readable.length === 0) return notReadable("Network access settings were not returned for any Azure OpenAI account.");
      const open = f.accounts.filter(
        (a) => a.publicNetworkAccess?.toLowerCase() !== "disabled" && a.networkDefaultAction?.toLowerCase() !== "deny",
      );
      const restricted = f.accounts.length - open.length;
      const observed = [`${restricted} of ${pluralise(f.accounts.length, "Azure OpenAI account")} with restricted network access`];
      return open.length === 0
        ? { status: "pass", summary: "Every Azure OpenAI account restricts public network access.", evidence: [], observed }
        : {
            status: "fail",
            summary: `${pluralise(open.length, "Azure OpenAI account")} ${agree(open.length, "allows", "allow")} unrestricted public network access.`,
            evidence: open.slice(0, 10).map((a) => a.name),
            observed,
          };
    },
  },
  {
    id: "AZO-003",
    provider: "azure-openai",
    title: "Customer-managed encryption keys are configured",
    description: "Reads properties.encryption.keySource on each Azure OpenAI account. Passes when every account uses Microsoft.KeyVault rather than Microsoft-managed keys.",
    severity: "medium",
    source: "GET /subscriptions/{subscriptionId}/providers/Microsoft.CognitiveServices/accounts: properties.encryption.keySource",
    docsUrl: DOCS_ACCOUNTS,
    limits: "Shows whether a Key Vault customer-managed key is configured on the resource. It does not inspect key rotation policies or Key Vault access controls.",
    remediation: "Configure a customer-managed key in Azure Key Vault on each Azure OpenAI account.",
    answers: [{ framework: "generic-ai", itemId: "GAI-08" }],
    evaluate: (f) => {
      if (!f.accounts) return notReadable("Azure OpenAI accounts could not be read with this credential.");
      if (f.accounts.length === 0) return notApplicable("No Azure OpenAI accounts found in scope.");
      const cmk = f.accounts.filter((a) => a.encryptionKeySource?.toLowerCase() === "microsoft.keyvault");
      const missing = f.accounts.filter((a) => a.encryptionKeySource?.toLowerCase() !== "microsoft.keyvault");
      const observed = [`${cmk.length} of ${pluralise(f.accounts.length, "Azure OpenAI account")} using customer-managed keys (Key Vault)`];
      return missing.length === 0
        ? { status: "pass", summary: "Every Azure OpenAI account uses a customer-managed key in Azure Key Vault.", evidence: [], observed }
        : {
            status: "fail",
            summary: `${pluralise(missing.length, "Azure OpenAI account")} ${agree(missing.length, "does", "do")} not use a customer-managed encryption key.`,
            evidence: missing.slice(0, 10).map((a) => a.name),
            observed,
          };
    },
  },
  {
    id: "AZO-004",
    provider: "azure-openai",
    title: "Responsible AI content filters and Prompt Shields are active",
    description: "Reads raiPolicies on each Azure OpenAI account. Passes when every account with policies has content filtering and Prompt Shields (jailbreak / indirect attack detection) enabled.",
    severity: "medium",
    source: "GET /subscriptions/{subscriptionId}/providers/Microsoft.CognitiveServices/accounts/{name}/raiPolicies: properties.contentFilters",
    docsUrl: DOCS_RAI,
    limits: "Shows configured RAI policies on the account. It does not verify how applications handle blocked responses or test live prompt injection resistance.",
    remediation: "Enable content filters and Prompt Shields (jailbreak and indirect attack detection) in the Responsible AI policy assigned to each deployment.",
    answers: [
      { framework: "generic-ai", itemId: "GAI-16" },
      { framework: "generic-ai", itemId: "GAI-17" },
    ],
    evaluate: (f) => {
      if (!f.accounts) return notReadable("Azure OpenAI accounts could not be read with this credential.");
      if (f.accounts.length === 0) return notApplicable("No Azure OpenAI accounts found in scope.");
      const unreadable = f.accounts.filter((a) => a.raiPolicies === undefined);
      if (unreadable.length === f.accounts.length) return notReadable("Responsible AI policies could not be read for any Azure OpenAI account.");
      const readable = f.accounts.filter((a) => a.raiPolicies !== undefined);
      const protectedAccounts = readable.filter((a) => a.raiPolicies!.some((p) => p.hasContentFilters && p.hasPromptShield));
      const unprotected = readable.filter((a) => !a.raiPolicies!.some((p) => p.hasContentFilters && p.hasPromptShield));
      const observed = [
        `${protectedAccounts.length} of ${pluralise(readable.length, "readable Azure OpenAI account")} with content filters and Prompt Shields`,
        ...(unreadable.length > 0 ? [`${pluralise(unreadable.length, "account")} not readable`] : []),
      ];
      if (unprotected.length > 0) {
        return {
          status: "fail",
          summary: `${pluralise(unprotected.length, "Azure OpenAI account")} ${agree(unprotected.length, "lacks", "lack")} an active Responsible AI policy with content filters and Prompt Shields.`,
          evidence: unprotected.slice(0, 10).map((a) => a.name),
          observed,
        };
      }
      if (unreadable.length > 0) {
        return notReadable(`Responsible AI policies could not be read on ${pluralise(unreadable.length, "Azure OpenAI account")}.`);
      }
      return { status: "pass", summary: "Every Azure OpenAI account has content filters and Prompt Shields configured.", evidence: [], observed };
    },
  },
  {
    id: "AZO-005",
    provider: "azure-openai",
    title: "Diagnostic logging is enabled",
    description: "Reads Microsoft.Insights/diagnosticSettings on each Azure OpenAI account. Passes when every account exports at least one enabled log category to Log Analytics, Storage or Event Hub.",
    severity: "medium",
    source: "GET /subscriptions/{subscriptionId}/providers/Microsoft.CognitiveServices/accounts/{name}/providers/Microsoft.Insights/diagnosticSettings: properties.logs",
    docsUrl: DOCS_DIAG,
    limits: "Shows whether diagnostic settings export logs. It does not show log retention period, alerting rules or who reviews the logs.",
    remediation: "Add a diagnostic setting on each Azure OpenAI account exporting Audit and RequestResponse logs to Log Analytics, Storage or Event Hub.",
    answers: [{ framework: "generic-ai", itemId: "GAI-20" }],
    evaluate: (f) => {
      if (!f.accounts) return notReadable("Azure OpenAI accounts could not be read with this credential.");
      if (f.accounts.length === 0) return notApplicable("No Azure OpenAI accounts found in scope.");
      const unreadable = f.accounts.filter((a) => a.diagnosticLoggingEnabled === undefined);
      if (unreadable.length === f.accounts.length) return notReadable("Diagnostic settings could not be read for any Azure OpenAI account.");
      const readable = f.accounts.filter((a) => a.diagnosticLoggingEnabled !== undefined);
      const disabled = readable.filter((a) => !a.diagnosticLoggingEnabled);
      const enabledCount = readable.length - disabled.length;
      const observed = [
        `${enabledCount} of ${pluralise(readable.length, "readable Azure OpenAI account")} with diagnostic logging enabled`,
        ...(unreadable.length > 0 ? [`${pluralise(unreadable.length, "account")} not readable`] : []),
      ];
      if (disabled.length > 0) {
        return {
          status: "fail",
          summary: `${pluralise(disabled.length, "Azure OpenAI account")} ${agree(disabled.length, "has", "have")} no enabled diagnostic log export.`,
          evidence: disabled.slice(0, 10).map((a) => a.name),
          observed,
        };
      }
      if (unreadable.length > 0) {
        return notReadable(`Diagnostic settings could not be read on ${pluralise(unreadable.length, "Azure OpenAI account")}.`);
      }
      return { status: "pass", summary: "Diagnostic logging is enabled on every Azure OpenAI account.", evidence: [], observed };
    },
  },
  {
    id: "AZO-006",
    provider: "azure-openai",
    title: "Deployed models and data-residency SKUs",
    description: "Lists model deployments across connected Azure OpenAI accounts, including model name, version, region and deployment SKU (Regional, DataZone or Global).",
    severity: "info",
    source: "GET /subscriptions/{subscriptionId}/providers/Microsoft.CognitiveServices/accounts/{name}/deployments: properties.model, sku.name",
    docsUrl: DOCS_DEPLOYMENTS,
    limits: "Inventory only. Shows configured deployments, not which applications call them or whether traffic volume is non-zero.",
    remediation: "Review deployed models and prefer Regional or DataZone SKUs where data residency is required.",
    answers: [
      { framework: "generic-ai", itemId: "GAI-03" },
      { framework: "generic-ai", itemId: "GAI-10" },
      { framework: "generic-ai", itemId: "GAI-21" },
    ],
    evaluate: (f) => {
      if (!f.accounts) return notReadable("Azure OpenAI accounts could not be read with this credential.");
      if (f.accounts.length === 0) return notApplicable("No Azure OpenAI accounts found in scope.");
      const unreadable = f.accounts.filter((a) => a.deployments === undefined);
      if (unreadable.length === f.accounts.length) return notReadable("Deployments could not be read for any Azure OpenAI account.");
      const rows: { name: string; values: (string | null)[] }[] = [];
      const observed: string[] = [];
      for (const account of f.accounts) {
        for (const d of account.deployments ?? []) {
          const modelLabel = d.modelVersion ? `${d.modelName} (${d.modelVersion})` : d.modelName;
          rows.push({ name: modelLabel, values: [d.skuName ?? null, account.location] });
          observed.push(`${modelLabel} (${d.skuName ?? "unknown SKU"}, ${account.location})`);
        }
      }
      if (rows.length === 0) {
        if (unreadable.length > 0) return notReadable(`Deployments could not be read on ${pluralise(unreadable.length, "Azure OpenAI account")}.`);
        return notApplicable("No model deployments found on the connected Azure OpenAI accounts.");
      }
      return {
        status: "pass",
        summary: `${pluralise(rows.length, "model deployment")} found across ${pluralise(f.accounts.length - unreadable.length, "Azure OpenAI account")}.`,
        evidence: [],
        observed: [...new Set(observed)].slice(0, 50),
        table: { subject: "Model", columns: ["SKU", "Region"], rows: rows.slice(0, 50) },
      };
    },
  },
];
