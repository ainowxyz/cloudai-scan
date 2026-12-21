import { describe, expect, it } from "vitest";
import { runChecks, type AzureOpenAIFacts } from "../src/index.js";

const byId = (facts: AzureOpenAIFacts) => new Map(runChecks("azure-openai", facts).map((r) => [r.id, r]));

const passingAccount = {
  id: "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/aoai-prod",
  name: "aoai-prod",
  location: "uksouth",
  disableLocalAuth: true,
  publicNetworkAccess: "Disabled",
  networkDefaultAction: "Deny",
  encryptionKeySource: "Microsoft.KeyVault",
  deployments: [
    { name: "gpt-4o-prod", modelName: "gpt-4o", modelVersion: "2024-11-20", skuName: "DataZoneStandard" },
  ],
  raiPolicies: [{ name: "strict-rai", hasContentFilters: true, hasPromptShield: true }],
  diagnosticLoggingEnabled: true,
};

describe("Azure OpenAI checks (AZO-001..AZO-006)", () => {
  it("passes every rule when accounts are hardened and readable", () => {
    const res = byId({ accounts: [passingAccount], collectedAt: "2026-12-21T00:00:00Z" });
    for (const id of ["AZO-001", "AZO-002", "AZO-003", "AZO-004", "AZO-005", "AZO-006"]) {
      expect(res.get(id)?.status, id).toBe("pass");
    }
    expect(res.get("AZO-006")?.table?.rows).toEqual([
      { name: "gpt-4o (2024-11-20)", values: ["DataZoneStandard", "uksouth"] },
    ]);
  });

  it("fails AZO-001..AZO-005 when controls are weak or disabled", () => {
    const res = byId({
      accounts: [
        {
          ...passingAccount,
          disableLocalAuth: false,
          publicNetworkAccess: "Enabled",
          networkDefaultAction: "Allow",
          encryptionKeySource: "Microsoft.CognitiveServices",
          raiPolicies: [{ name: "default", hasContentFilters: true, hasPromptShield: false }],
          diagnosticLoggingEnabled: false,
        },
      ],
      collectedAt: "2026-12-21T00:00:00Z",
    });
    for (const id of ["AZO-001", "AZO-002", "AZO-003", "AZO-004", "AZO-005"]) {
      expect(res.get(id)?.status, id).toBe("fail");
    }
  });

  it("reports unverifiable (not readable) when endpoints could not be read", () => {
    const allUnread = byId({ collectedAt: "2026-12-21T00:00:00Z" });
    for (const id of ["AZO-001", "AZO-002", "AZO-003", "AZO-004", "AZO-005", "AZO-006"]) {
      expect(allUnread.get(id)?.status, id).toBe("unverifiable");
    }

    const partialUnread = byId({
      accounts: [
        {
          ...passingAccount,
          disableLocalAuth: null,
          publicNetworkAccess: null,
          networkDefaultAction: null,
          deployments: undefined,
          raiPolicies: undefined,
          diagnosticLoggingEnabled: undefined,
        },
      ],
      collectedAt: "2026-12-21T00:00:00Z",
    });
    for (const id of ["AZO-001", "AZO-002", "AZO-004", "AZO-005", "AZO-006"]) {
      expect(partialUnread.get(id)?.status, id).toBe("unverifiable");
    }
  });

  it("reports not_applicable when no Azure OpenAI accounts exist in scope", () => {
    const res = byId({ accounts: [], collectedAt: "2026-12-21T00:00:00Z" });
    for (const id of ["AZO-001", "AZO-002", "AZO-003", "AZO-004", "AZO-005", "AZO-006"]) {
      expect(res.get(id)?.status, id).toBe("not_applicable");
    }
  });
});
