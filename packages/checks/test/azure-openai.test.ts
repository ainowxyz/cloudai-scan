import { describe, expect, it } from "vitest";
import { buildAnswers, runChecks, type AzureOpenAIFacts } from "../src/index.js";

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
    { name: "gpt-4o-prod", modelName: "gpt-4o", modelVersion: "2024-11-20", skuName: "DataZoneStandard", raiPolicyName: "strict-rai" },
  ],
  raiPolicies: [{ name: "strict-rai", hasContentFilters: true, hasJailbreakShield: true, hasIndirectAttackShield: true }],
  diagnosticLoggingEnabled: true,
};

describe("Azure OpenAI checks (AZO-001..AZO-006)", () => {
  it("passes every rule when accounts are hardened and readable, and feeds buildAnswers", () => {
    const results = runChecks("azure-openai", { accounts: [passingAccount], collectedAt: "2026-12-21T00:00:00Z" });
    const res = new Map(results.map((r) => [r.id, r]));
    for (const id of ["AZO-001", "AZO-002", "AZO-003", "AZO-004", "AZO-005", "AZO-006"]) {
      expect(res.get(id)?.status, id).toBe("pass");
    }
    expect(res.get("AZO-006")?.table?.rows).toEqual([
      { name: "gpt-4o (2024-11-20)", values: ["DataZoneStandard", "uksouth"] },
    ]);

    // Tessl 5004005250: AZO checks must be recognized by buildAnswers CATALOGUE
    const built = buildAnswers({
      providers: ["azure-openai"],
      results: results.map((r) => ({ checkId: r.id, provider: r.provider, status: r.status, summary: r.summary, observed: r.observed, table: r.table })),
      statements: [],
    });
    const gai12 = built.answers.find((a) => a.id === "GAI-12");
    expect(gai12?.observed.some((o) => o.checkId === "AZO-001")).toBe(true);
  });

  it("fails AZO-001..AZO-005 when controls are weak, unused, or missing one Prompt Shield", () => {
    const res = byId({
      accounts: [
        {
          ...passingAccount,
          disableLocalAuth: false,
          publicNetworkAccess: "Enabled",
          networkDefaultAction: "Allow",
          encryptionKeySource: "Microsoft.CognitiveServices",
          // Unused strict-rai exists, but deployment uses weak-rai missing indirect attack shield
          deployments: [{ name: "d1", modelName: "gpt-4o", modelVersion: "2024-11-20", skuName: "GlobalStandard", raiPolicyName: "weak-rai" }],
          raiPolicies: [
            { name: "strict-rai", hasContentFilters: true, hasJailbreakShield: true, hasIndirectAttackShield: true },
            { name: "weak-rai", hasContentFilters: true, hasJailbreakShield: true, hasIndirectAttackShield: false },
          ],
          diagnosticLoggingEnabled: false,
        },
      ],
      collectedAt: "2026-12-21T00:00:00Z",
    });
    for (const id of ["AZO-001", "AZO-002", "AZO-003", "AZO-004", "AZO-005"]) {
      expect(res.get(id)?.status, id).toBe("fail");
    }
  });

  it("gives every deployment row its own name", () => {
    const west = { ...passingAccount, id: `${passingAccount.id}-west`, location: "westeurope" };
    const rows = byId({ accounts: [passingAccount, west], collectedAt: "2026-12-21T00:00:00Z" }).get("AZO-006")?.table?.rows ?? [];
    expect(rows.map((r) => r.name)).toEqual(["gpt-4o (2024-11-20) (DataZoneStandard, uksouth)", "gpt-4o (2024-11-20) (DataZoneStandard, westeurope)"]);
  });

  it("reports unverifiable (not fail) when settings are null/unknown and discloses partial AZO-006 coverage", () => {
    const allUnread = byId({ collectedAt: "2026-12-21T00:00:00Z" });
    for (const id of ["AZO-001", "AZO-002", "AZO-003", "AZO-004", "AZO-005", "AZO-006"]) {
      expect(allUnread.get(id)?.status, id).toBe("unverifiable");
    }

    // One passing account + one account with null/undefined settings -> AZO-001..005 unverifiable (never fail), AZO-006 discloses missing account
    const partial = byId({
      accounts: [
        passingAccount,
        {
          ...passingAccount,
          id: "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/aoai-unknown",
          name: "aoai-unknown",
          disableLocalAuth: null,
          publicNetworkAccess: null,
          networkDefaultAction: null,
          encryptionKeySource: null,
          deployments: undefined,
          raiPolicies: undefined,
          diagnosticLoggingEnabled: undefined,
        },
      ],
      collectedAt: "2026-12-21T00:00:00Z",
    });
    for (const id of ["AZO-001", "AZO-002", "AZO-003", "AZO-004", "AZO-005"]) {
      expect(partial.get(id)?.status, id).toBe("unverifiable");
    }
    expect(partial.get("AZO-006")?.summary).toContain("1 account not readable");
    expect(partial.get("AZO-006")?.observed.some((o) => o.includes("could not be inventoried"))).toBe(true);
  });

  it("reports not_applicable when no Azure OpenAI accounts exist in scope", () => {
    const res = byId({ accounts: [], collectedAt: "2026-12-21T00:00:00Z" });
    for (const id of ["AZO-001", "AZO-002", "AZO-003", "AZO-004", "AZO-005", "AZO-006"]) {
      expect(res.get(id)?.status, id).toBe("not_applicable");
    }
  });

  it("AZO-006 publishes the base of a fine-tuned model, not the name the customer gave it", () => {
    const ft = "gpt-4o-mini-2024-07-18.ft-0a1b2c3d4e5f-contoso-claims";
    const res = byId({
      accounts: [
        {
          ...passingAccount,
          deployments: [{ name: "claims", modelName: ft, modelVersion: "1", skuName: "Standard", raiPolicyName: null }],
        },
      ],
      collectedAt: "2026-12-21T00:00:00Z",
    }).get("AZO-006")!;
    expect(JSON.stringify([res.summary, res.observed, res.table])).not.toContain("contoso");
    expect(res.observed).toEqual(["gpt-4o-mini-2024-07-18 (fine-tuned) (Standard, uksouth)"]);
    expect(res.table?.rows).toEqual([{ name: "gpt-4o-mini-2024-07-18 (fine-tuned)", values: ["Standard", "uksouth"] }]);
    expect(res.evidence).toEqual([`aoai-prod/claims: ${ft}`]);
  });

  it("AZO-006 says how many deployments share one line", () => {
    const deployment = (name: string, modelName: string) => ({ name, modelName, modelVersion: "1", skuName: "Standard", raiPolicyName: null });
    const res = byId({
      accounts: [
        {
          ...passingAccount,
          deployments: [
            deployment("claims", "gpt-4o-mini-2024-07-18.ft-0a1b2c3d4e5f-contoso-claims"),
            deployment("support", "gpt-4o-mini-2024-07-18.ft-6a7b8c9d0e1f-contoso-support"),
          ],
        },
      ],
      collectedAt: "2026-12-21T00:00:00Z",
    }).get("AZO-006")!;
    expect(res.summary).toContain("2 model deployments");
    expect(res.observed).toEqual(["2 × gpt-4o-mini-2024-07-18 (fine-tuned) (Standard, uksouth)"]);
    expect(res.table?.rows).toEqual([{ name: "2 × gpt-4o-mini-2024-07-18 (fine-tuned)", values: ["Standard", "uksouth"] }]);
    expect(res.evidence).toHaveLength(2);
  });
});
