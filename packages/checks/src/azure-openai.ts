import type { AzureOpenAIFacts, CheckDefinition } from "./types.js";
import { agree, counted, groupByLine, notApplicable, notReadable, pluralise, publicModelName } from "./util.js";

const DOCS_ACCOUNTS = "https://learn.microsoft.com/en-us/rest/api/aiservices/accountmanagement/accounts/list";
const DOCS_DEPLOYMENTS = "https://learn.microsoft.com/en-us/rest/api/aiservices/accountmanagement/deployments/list";
const DOCS_RAI = "https://learn.microsoft.com/en-us/rest/api/aiservices/accountmanagement/rai-policies/list";
const DOCS_DIAG = "https://learn.microsoft.com/en-us/rest/api/monitor/diagnostic-settings/list";

/** What was listed. The resource group is not named: its name is the customer's own. */
const scopeOf = (f: AzureOpenAIFacts) => `in the connected ${f.scope ?? "subscription or resource group"}`;

/** Global and Developer deployments may be processed in any Azure region, whichever region the account is in. */
const anyRegion = (sku: string | null) => /^(global|developer)/i.test(sku ?? "");

export const azureOpenAIChecks: CheckDefinition<AzureOpenAIFacts>[] = [
  {
    id: "AZO-001",
    provider: "azure-openai",
    title: "Static API key authentication is disabled",
    description: "Reads properties.disableLocalAuth on each Azure OpenAI account. When true, static API keys are refused and callers must authenticate with Microsoft Entra ID. An account returned with its properties but without this one is read as Azure's default: keys are accepted.",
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
      if (f.accounts.length === 0) return notApplicable(`No Azure OpenAI accounts found ${scopeOf(f)}.`);
      const readable = f.accounts.filter((a) => a.disableLocalAuth !== null);
      const unknown = f.accounts.filter((a) => a.disableLocalAuth === null);
      if (readable.length === 0) return notReadable(`disableLocalAuth was not returned for any Azure OpenAI account ${scopeOf(f)}.`);
      const enabled = readable.filter((a) => a.disableLocalAuth === false);
      const disabledCount = readable.length - enabled.length;
      const observed = [
        `${disabledCount} of ${pluralise(readable.length, "readable Azure OpenAI account")} ${scopeOf(f)} with static API keys disabled`,
        ...(unknown.length > 0 ? [`${pluralise(unknown.length, "account")} not readable`] : []),
      ];
      if (enabled.length > 0) {
        return {
          status: "fail",
          summary: `${pluralise(enabled.length, "Azure OpenAI account")} ${scopeOf(f)} still ${agree(enabled.length, "allows", "allow")} static API key authentication.`,
          evidence: enabled.slice(0, 10).map((a) => a.name),
          observed,
        };
      }
      if (unknown.length > 0) {
        return notReadable(`disableLocalAuth was not returned for ${pluralise(unknown.length, "Azure OpenAI account")} ${scopeOf(f)}.`);
      }
      return { status: "pass", summary: `Static API key authentication is disabled on every Azure OpenAI account ${scopeOf(f)}.`, evidence: [], observed };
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
    answers: [],
    evaluate: (f) => {
      if (!f.accounts) return notReadable("Azure OpenAI accounts could not be read with this credential.");
      if (f.accounts.length === 0) return notApplicable(`No Azure OpenAI accounts found ${scopeOf(f)}.`);
      const readable = f.accounts.filter((a) => a.publicNetworkAccess !== null || a.networkDefaultAction !== null);
      const unknown = f.accounts.filter((a) => a.publicNetworkAccess === null && a.networkDefaultAction === null);
      if (readable.length === 0) return notReadable(`Network access settings were not returned for any Azure OpenAI account ${scopeOf(f)}.`);
      const open = readable.filter(
        (a) => a.publicNetworkAccess?.toLowerCase() !== "disabled" && a.networkDefaultAction?.toLowerCase() !== "deny",
      );
      const restricted = readable.length - open.length;
      const observed = [
        `${restricted} of ${pluralise(readable.length, "readable Azure OpenAI account")} ${scopeOf(f)} with restricted network access`,
        ...(unknown.length > 0 ? [`${pluralise(unknown.length, "account")} not readable`] : []),
      ];
      if (open.length > 0) {
        return {
          status: "fail",
          summary: `${pluralise(open.length, "Azure OpenAI account")} ${scopeOf(f)} ${agree(open.length, "allows", "allow")} unrestricted public network access.`,
          evidence: open.slice(0, 10).map((a) => a.name),
          observed,
        };
      }
      if (unknown.length > 0) {
        return notReadable(`Network access settings were not returned for ${pluralise(unknown.length, "Azure OpenAI account")} ${scopeOf(f)}.`);
      }
      return { status: "pass", summary: `Every Azure OpenAI account ${scopeOf(f)} restricts public network access.`, evidence: [], observed };
    },
  },
  {
    id: "AZO-003",
    provider: "azure-openai",
    title: "Customer-managed encryption keys are configured",
    description: "Reads properties.encryption.keySource on each Azure OpenAI account. Passes when every account uses Microsoft.KeyVault rather than Microsoft-managed keys. An account returned with its properties but without encryption settings is read as Azure's default: Microsoft-managed keys.",
    severity: "medium",
    source: "GET /subscriptions/{subscriptionId}/providers/Microsoft.CognitiveServices/accounts: properties.encryption.keySource",
    docsUrl: DOCS_ACCOUNTS,
    limits: "Shows whether a Key Vault customer-managed key is configured on the resource. It does not inspect key rotation policies or Key Vault access controls.",
    remediation: "Configure a customer-managed key in Azure Key Vault on each Azure OpenAI account.",
    answers: [],
    evaluate: (f) => {
      if (!f.accounts) return notReadable("Azure OpenAI accounts could not be read with this credential.");
      if (f.accounts.length === 0) return notApplicable(`No Azure OpenAI accounts found ${scopeOf(f)}.`);
      const readable = f.accounts.filter((a) => a.encryptionKeySource !== null);
      const unknown = f.accounts.filter((a) => a.encryptionKeySource === null);
      if (readable.length === 0) return notReadable(`Encryption keySource was not returned for any Azure OpenAI account ${scopeOf(f)}.`);
      const cmk = readable.filter((a) => a.encryptionKeySource!.toLowerCase() === "microsoft.keyvault");
      const missing = readable.filter((a) => a.encryptionKeySource!.toLowerCase() !== "microsoft.keyvault");
      const observed = [
        `${cmk.length} of ${pluralise(readable.length, "readable Azure OpenAI account")} ${scopeOf(f)} using customer-managed keys (Key Vault)`,
        ...(unknown.length > 0 ? [`${pluralise(unknown.length, "account")} not readable`] : []),
      ];
      if (missing.length > 0) {
        return {
          status: "fail",
          summary: `${pluralise(missing.length, "Azure OpenAI account")} ${scopeOf(f)} ${agree(missing.length, "does", "do")} not use a customer-managed encryption key.`,
          evidence: missing.slice(0, 10).map((a) => a.name),
          observed,
        };
      }
      if (unknown.length > 0) {
        return notReadable(`Encryption keySource was not returned for ${pluralise(unknown.length, "Azure OpenAI account")} ${scopeOf(f)}.`);
      }
      return { status: "pass", summary: `Every Azure OpenAI account ${scopeOf(f)} uses a customer-managed key in Azure Key Vault.`, evidence: [], observed };
    },
  },
  {
    id: "AZO-004",
    provider: "azure-openai",
    title: "Responsible AI content filters and Prompt Shields are active on deployments",
    description: "Reads deployments and raiPolicies on each Azure OpenAI account. Passes when every deployment references an RAI policy that blocks harmful content and enables both Prompt Shields (jailbreak and indirect attack).",
    severity: "medium",
    source: "GET /subscriptions/{subscriptionId}/providers/Microsoft.CognitiveServices/accounts/{name}/deployments: properties.raiPolicyName; GET /subscriptions/{subscriptionId}/providers/Microsoft.CognitiveServices/accounts/{name}/raiPolicies: properties.contentFilters",
    docsUrl: DOCS_RAI,
    limits: "Shows blocking RAI policies assigned to deployments. It does not test live prompt injection resistance or inspect application-level handling of filtered responses.",
    remediation: "Assign a Responsible AI policy with blocking content filters and both Prompt Shields (jailbreak and indirect attack) to every deployment.",
    answers: [
      { framework: "generic-ai", itemId: "GAI-16" },
      { framework: "generic-ai", itemId: "GAI-17" },
    ],
    evaluate: (f) => {
      if (!f.accounts) return notReadable("Azure OpenAI accounts could not be read with this credential.");
      if (f.accounts.length === 0) return notApplicable(`No Azure OpenAI accounts found ${scopeOf(f)}.`);
      const unreadable = f.accounts.filter((a) => a.raiPolicies === undefined || a.deployments === undefined);
      const readable = f.accounts.filter((a) => a.raiPolicies !== undefined && a.deployments !== undefined);
      if (readable.length === 0) return notReadable(`Deployments or Responsible AI policies could not be read for any Azure OpenAI account ${scopeOf(f)}.`);

      let totalDeployments = 0;
      let protectedDeployments = 0;
      const unprotected: string[] = [];

      for (const account of readable) {
        const policyByName = new Map(account.raiPolicies!.map((p) => [p.name.toLowerCase(), p] as const));
        for (const dep of account.deployments!) {
          totalDeployments++;
          const assigned = dep.raiPolicyName ? policyByName.get(dep.raiPolicyName.toLowerCase()) : undefined;
          const ok = Boolean(assigned && assigned.hasContentFilters && assigned.hasJailbreakShield && assigned.hasIndirectAttackShield);
          if (ok) protectedDeployments++;
          else unprotected.push(`${account.name}/${dep.name}`);
        }
      }

      if (totalDeployments === 0) {
        if (unreadable.length > 0) {
          return notReadable(`Deployments or Responsible AI policies could not be read on ${pluralise(unreadable.length, "Azure OpenAI account")} ${scopeOf(f)}.`);
        }
        return notApplicable(`No model deployments found on the Azure OpenAI accounts ${scopeOf(f)}.`);
      }

      const observed = [
        `${protectedDeployments} of ${pluralise(totalDeployments, "deployment")} ${scopeOf(f)} with blocking content filters and both Prompt Shields`,
        ...(unreadable.length > 0 ? [`${pluralise(unreadable.length, "account")} not readable`] : []),
      ];
      if (unprotected.length > 0) {
        return {
          status: "fail",
          summary: `${pluralise(unprotected.length, "deployment")} ${scopeOf(f)} ${agree(unprotected.length, "lacks", "lack")} an assigned Responsible AI policy with blocking content filters and both Prompt Shields.`,
          evidence: unprotected.slice(0, 10),
          observed,
        };
      }
      if (unreadable.length > 0) {
        return notReadable(`Deployments or Responsible AI policies could not be read on ${pluralise(unreadable.length, "Azure OpenAI account")} ${scopeOf(f)}.`);
      }
      return {
        status: "pass",
        summary: `Every Azure OpenAI deployment ${scopeOf(f)} uses a Responsible AI policy with blocking content filters and both Prompt Shields.`,
        evidence: [],
        observed,
      };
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
      if (f.accounts.length === 0) return notApplicable(`No Azure OpenAI accounts found ${scopeOf(f)}.`);
      const unreadable = f.accounts.filter((a) => a.diagnosticLoggingEnabled === undefined);
      if (unreadable.length === f.accounts.length) return notReadable(`Diagnostic settings could not be read for any Azure OpenAI account ${scopeOf(f)}.`);
      const readable = f.accounts.filter((a) => a.diagnosticLoggingEnabled !== undefined);
      const disabled = readable.filter((a) => !a.diagnosticLoggingEnabled);
      const enabledCount = readable.length - disabled.length;
      const observed = [
        `${enabledCount} of ${pluralise(readable.length, "readable Azure OpenAI account")} ${scopeOf(f)} with diagnostic logging enabled`,
        ...(unreadable.length > 0 ? [`${pluralise(unreadable.length, "account")} not readable`] : []),
      ];
      if (disabled.length > 0) {
        return {
          status: "fail",
          summary: `${pluralise(disabled.length, "Azure OpenAI account")} ${scopeOf(f)} ${agree(disabled.length, "has", "have")} no enabled diagnostic log export.`,
          evidence: disabled.slice(0, 10).map((a) => a.name),
          observed,
        };
      }
      if (unreadable.length > 0) {
        return notReadable(`Diagnostic settings could not be read on ${pluralise(unreadable.length, "Azure OpenAI account")} ${scopeOf(f)}.`);
      }
      return { status: "pass", summary: `Diagnostic logging is enabled on every Azure OpenAI account ${scopeOf(f)}.`, evidence: [], observed };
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
    limits: "Inventory only. Shows configured deployments, not which applications call them or whether traffic volume is non-zero. The region is the account's, which is not always where prompts are processed: Global and Developer deployment types may be processed in any Azure region, and Data Zone types anywhere in their data zone.",
    remediation: "Review deployed models and prefer Regional or DataZone SKUs where data residency is required.",
    answers: [
      { framework: "generic-ai", itemId: "GAI-03" },
      { framework: "generic-ai", itemId: "GAI-10" },
      { framework: "generic-ai", itemId: "GAI-21" },
    ],
    evaluate: (f) => {
      if (!f.accounts) return notReadable("Azure OpenAI accounts could not be read with this credential.");
      if (f.accounts.length === 0) return notApplicable(`No Azure OpenAI accounts found ${scopeOf(f)}.`);
      const unreadable = f.accounts.filter((a) => a.deployments === undefined);
      if (unreadable.length === f.accounts.length) return notReadable(`Deployments could not be read for any Azure OpenAI account ${scopeOf(f)}.`);
      const deployments: { modelLabel: string; sku: string | null; location: string }[] = [];
      const fineTuned: string[] = [];
      for (const account of f.accounts) {
        for (const d of account.deployments ?? []) {
          const model = publicModelName(d.modelName);
          if (model !== d.modelName) fineTuned.push(`${account.name}/${d.name}: ${d.modelName}`);
          // A fine-tuned model's version is the customer's own numbering, so it is left out with the name.
          const modelLabel = model === d.modelName && d.modelVersion ? `${model} (${d.modelVersion})` : model;
          deployments.push({ modelLabel, sku: d.skuName ?? null, location: account.location });
        }
      }
      if (deployments.length === 0) {
        if (unreadable.length > 0) return notReadable(`Deployments could not be read on ${pluralise(unreadable.length, "Azure OpenAI account")} ${scopeOf(f)}.`);
        return notApplicable(`No model deployments found on the Azure OpenAI accounts ${scopeOf(f)}.`);
      }
      const readableCount = f.accounts.length - unreadable.length;
      const partialNote = unreadable.length > 0 ? ` (${pluralise(unreadable.length, "account")} not readable)` : "";
      // Deployments that read the same are one line with their number, so the lines add up to the count.
      const lines = groupByLine(deployments, (d) => `${d.modelLabel} (${d.sku ?? "unknown SKU"}, ${d.location}${anyRegion(d.sku) ? ", may be processed in any region" : ""})`);
      return {
        status: "pass",
        summary: `${pluralise(deployments.length, "model deployment")} found across ${pluralise(readableCount, "readable Azure OpenAI account")} ${scopeOf(f)}${partialNote}.`,
        evidence: fineTuned.slice(0, 50),
        observed: [
          ...lines.map(([line, of]) => counted(line, of.length)).slice(0, 48),
          ...(unreadable.length > 0 ? [`${pluralise(unreadable.length, "Azure OpenAI account")} could not be inventoried`] : []),
          `Deployments listed ${scopeOf(f)}`,
        ],
        table: {
          subject: "Model",
          columns: ["SKU", "Region"],
          // A model on more than one line also carries its SKU and region, so that no two rows have the same name.
          rows: lines.slice(0, 50).map(([, of]) => {
            const { modelLabel, sku, location } = of[0]!;
            const shared = lines.filter(([, other]) => other[0]!.modelLabel === modelLabel).length > 1;
            return { name: `${counted(modelLabel, of.length)}${shared ? ` (${sku ?? "unknown SKU"}, ${location})` : ""}`, values: [sku, anyRegion(sku) ? `${location} (may be processed in any region)` : location] };
          }),
        },
      };
    },
  },
];
