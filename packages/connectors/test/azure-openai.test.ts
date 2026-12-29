import { afterEach, describe, expect, it, vi } from "vitest";
import { runChecks } from "@cloudaisecurity/checks";
import { assertReadOnly, azureOpenAIConnector, getJson, parseAzureCredentials, readNothing } from "../src/index.js";

const TENANT = "11111111-1111-1111-1111-111111111111";
const SUB = "22222222-2222-2222-2222-222222222222";
const CLIENT = "33333333-3333-3333-3333-333333333333";
const CREDS = { accountId: `${TENANT}/${SUB}/rg-ai`, secret: `${CLIENT}:super-secret-value-123` };

afterEach(() => {
  vi.restoreAllMocks();
});

describe("azure-openai allow-list and credential parsing", () => {
  it("refuses non-GET methods and paths outside the allow-list on management.azure.com", async () => {
    const acctUrl = `https://management.azure.com/subscriptions/${SUB}/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts`;
    expect(() => assertReadOnly(acctUrl, "GET")).not.toThrow();
    expect(() => assertReadOnly(acctUrl, "POST")).toThrow(/allow-list/);
    expect(() => assertReadOnly(acctUrl, "PUT")).toThrow(/allow-list/);
    expect(() => assertReadOnly(acctUrl, "DELETE")).toThrow(/allow-list/);
    expect(() => assertReadOnly(`${acctUrl}/aoai-prod/listKeys`, "POST")).toThrow(/allow-list/);
    expect(() =>
      assertReadOnly(`https://management.azure.com/subscriptions/${SUB}/providers/Microsoft.KeyVault/vaults`, "GET"),
    ).toThrow(/allow-list/);
    await expect(
      getJson(`https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/token`, {}, {
        method: "POST",
        body: "grant_type=client_credentials&scope=https://graph.microsoft.com/.default",
      }),
    ).rejects.toThrow(/client_credentials/);
  });

  it("validates GUIDs and credential format", () => {
    expect(parseAzureCredentials({ accountId: "bad", secret: `${CLIENT}:secret-value` })).toHaveProperty("error");
    expect(parseAzureCredentials({ accountId: `${TENANT}/${SUB}`, secret: "no-colon" })).toHaveProperty("error");
    expect(parseAzureCredentials(CREDS)).toEqual({
      tenantId: TENANT,
      subscriptionId: SUB,
      resourceGroup: "rg-ai",
      clientId: CLIENT,
      clientSecret: "super-secret-value-123",
    });
  });
});

describe("azureOpenAIConnector verify and collect", () => {
  it("verifies and collects recorded ARM responses, requiring blocking filters and both Prompt Shields", async () => {
    const accountId = `/subscriptions/${SUB}/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/aoai-prod`;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL) => {
        const url = String(input);
        if (url.includes("/oauth2/v2.0/token")) {
          return new Response(JSON.stringify({ access_token: "arm-token-abc" }), { status: 200 });
        }
        if (url.includes("/deployments?")) {
          return new Response(
            JSON.stringify({
              value: [
                {
                  name: "d1",
                  properties: { model: { name: "gpt-4o", version: "2024-11-20" }, raiPolicyName: "strict" },
                  sku: { name: "DataZoneStandard" },
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (url.includes("/raiPolicies?")) {
          return new Response(
            JSON.stringify({
              value: [
                {
                  name: "strict",
                  properties: {
                    contentFilters: [
                      { name: "Hate", source: "Prompt", enabled: true, blocking: true },
                      { name: "Hate", source: "Completion", enabled: true, blocking: true },
                      { name: "Sexual", source: "Prompt", enabled: true, blocking: true },
                      { name: "Sexual", source: "Completion", enabled: true, blocking: true },
                      { name: "Violence", source: "Prompt", enabled: true, blocking: true },
                      { name: "Violence", source: "Completion", enabled: true, blocking: true },
                      { name: "Selfharm", source: "Prompt", enabled: true, blocking: true },
                      { name: "Selfharm", source: "Completion", enabled: true, blocking: true },
                      { name: "Jailbreak", source: "Prompt", enabled: true, blocking: true },
                      { name: "Indirect Attack", source: "Prompt", enabled: true, blocking: true },
                    ],
                  },
                },
                {
                  name: "annotate-only",
                  properties: {
                    contentFilters: [
                      { name: "Hate", source: "Prompt", enabled: true, blocking: false },
                      { name: "Hate", source: "Completion", enabled: true, blocking: false },
                      { name: "Sexual", source: "Prompt", enabled: true, blocking: false },
                      { name: "Sexual", source: "Completion", enabled: true, blocking: false },
                      { name: "Violence", source: "Prompt", enabled: true, blocking: false },
                      { name: "Violence", source: "Completion", enabled: true, blocking: false },
                      { name: "Selfharm", source: "Prompt", enabled: true, blocking: false },
                      { name: "Selfharm", source: "Completion", enabled: true, blocking: false },
                      { name: "Jailbreak", source: "Prompt", enabled: true, blocking: false },
                      { name: "Indirect Attack", source: "Prompt", enabled: true, blocking: false },
                    ],
                  },
                },
                {
                  name: "partial-filters",
                  properties: {
                    contentFilters: [
                      { name: "Hate", source: "Prompt", enabled: true, blocking: true },
                      { name: "Sexual", source: "Prompt", enabled: true, blocking: true },
                      { name: "Violence", source: "Prompt", enabled: true, blocking: true },
                      { name: "Selfharm", source: "Prompt", enabled: true, blocking: true },
                    ],
                  },
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (url.includes("/diagnosticSettings?")) {
          return new Response(
            JSON.stringify({ value: [{ name: "diag1", properties: { logs: [{ category: "Audit", enabled: true }] } }] }),
            { status: 200 },
          );
        }
        if (url.includes("/Microsoft.CognitiveServices/accounts?")) {
          return new Response(
            JSON.stringify({
              value: [
                {
                  id: accountId,
                  name: "aoai-prod",
                  kind: "OpenAI",
                  location: "uksouth",
                  properties: {
                    disableLocalAuth: true,
                    publicNetworkAccess: "Disabled",
                    networkAcls: { defaultAction: "Deny" },
                    encryption: { keySource: "Microsoft.KeyVault" },
                  },
                },
                { id: "/subscriptions/x/other", name: "speech-only", kind: "SpeechServices", location: "uksouth", properties: {} },
              ],
            }),
            { status: 200 },
          );
        }
        return new Response("not found", { status: 404 });
      }),
    );

    const v = await azureOpenAIConnector.verify(CREDS);
    expect(v.ok).toBe(true);
    expect(v.permissions).toEqual(["CognitiveServices/accounts:read"]);

    const collected = await azureOpenAIConnector.collect(CREDS, new Date("2026-12-21T00:00:00Z"));
    expect(collected.errors).toEqual([]);
    expect(collected.facts.accounts).toHaveLength(1);
    expect(collected.facts.accounts?.[0]?.deployments?.[0]).toEqual({
      name: "d1",
      modelName: "gpt-4o",
      modelVersion: "2024-11-20",
      skuName: "DataZoneStandard",
      raiPolicyName: "strict",
    });
    expect(collected.facts.accounts?.[0]?.raiPolicies).toEqual([
      { name: "strict", hasContentFilters: true, hasJailbreakShield: true, hasIndirectAttackShield: true },
      { name: "annotate-only", hasContentFilters: false, hasJailbreakShield: false, hasIndirectAttackShield: false },
      { name: "partial-filters", hasContentFilters: false, hasJailbreakShield: false, hasIndirectAttackShield: false },
    ]);
  });

  it("treats missing value array in ARM list responses as an error rather than empty list (Tessl 5004005278)", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL) => {
        const url = String(input);
        if (url.includes("/oauth2/v2.0/token")) {
          return new Response(JSON.stringify({ access_token: "arm-token-abc" }), { status: 200 });
        }
        return new Response(JSON.stringify({}), { status: 200 });
      }),
    );
    const collected = await azureOpenAIConnector.collect(CREDS, new Date("2026-12-21T00:00:00Z"));
    expect(collected.facts.accounts).toBeUndefined();
    expect(collected.errors.length).toBeGreaterThan(0);
  });

  it("does not count signing in as a read: a token and a refused account list is nothing read", async () => {
    const answers = (accounts: Response) =>
      vi.fn(async (input: string | URL) =>
        String(input).includes("/oauth2/v2.0/token") ? new Response(JSON.stringify({ access_token: "arm-token-abc" }), { status: 200 }) : accounts,
      );
    vi.stubGlobal("fetch", answers(new Response(JSON.stringify({ error: { message: "denied" } }), { status: 403 })));
    const refused = await azureOpenAIConnector.collect(CREDS);
    expect(readNothing(refused)).toBe(true);
    // Callers that count failed requests against `endpoints` see the same: one request, refused.
    expect(refused.endpoints).toEqual(["GET /providers/Microsoft.CognitiveServices/accounts"]);

    vi.stubGlobal("fetch", answers(new Response(JSON.stringify({ value: [] }), { status: 200 })));
    expect(readNothing(await azureOpenAIConnector.collect(CREDS))).toBe(false);
  });

  /** A token, then one OpenAI account per entry of `accounts`; every other request answers an empty list. */
  const collectAccounts = (accounts: object[], creds = CREDS) => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL) => {
        const url = String(input);
        if (url.includes("/oauth2/v2.0/token")) return new Response(JSON.stringify({ access_token: "arm-token-abc" }), { status: 200 });
        const value = url.includes("/Microsoft.CognitiveServices/accounts?")
          ? accounts.map((a, i) => ({ id: `/subscriptions/${SUB}/resourceGroups/rg-ai/providers/Microsoft.CognitiveServices/accounts/a${i}`, name: `a${i}`, kind: "OpenAI", location: "uksouth", ...a }))
          : [];
        return new Response(JSON.stringify({ value }), { status: 200 });
      }),
    );
    return azureOpenAIConnector.collect(creds, new Date("2026-12-21T00:00:00Z"));
  };

  it("reads disableLocalAuth and encryption left out of returned properties as Azure's defaults", async () => {
    const properties = { endpoint: "https://a0.openai.azure.com/", provisioningState: "Succeeded" };
    const { facts } = await collectAccounts([{ properties }, { properties: { ...properties, disableLocalAuth: null, encryption: null } }]);
    for (const account of facts.accounts!) {
      expect(account.disableLocalAuth).toBe(false);
      expect(account.encryptionKeySource).toBe("Microsoft.CognitiveServices");
    }
    const status = new Map(runChecks("azure-openai", facts).map((r) => [r.id, r.status]));
    expect([status.get("AZO-001"), status.get("AZO-003")]).toEqual(["fail", "fail"]);
  });

  it("assumes no default for an account that came back without properties", async () => {
    const { facts } = await collectAccounts([{}, { properties: null }]);
    for (const account of facts.accounts!) {
      expect(account.disableLocalAuth).toBeNull();
      expect(account.encryptionKeySource).toBeNull();
    }
    const status = new Map(runChecks("azure-openai", facts).map((r) => [r.id, r.status]));
    expect([status.get("AZO-001"), status.get("AZO-003")]).toEqual(["unverifiable", "unverifiable"]);
  });

  it("assumes no default for a value it cannot read", async () => {
    // The API specification gives an encryption object with no keySource the Key Vault default, not Microsoft's.
    const { facts } = await collectAccounts([{ properties: { disableLocalAuth: "true", encryption: {} } }]);
    expect(facts.accounts![0]).toMatchObject({ disableLocalAuth: null, encryptionKeySource: null });
  });

  it("records whether one resource group or the whole subscription was listed", async () => {
    expect((await collectAccounts([])).facts.scope).toBe("resource group");
    expect((await collectAccounts([], { ...CREDS, accountId: `${TENANT}/${SUB}` })).facts.scope).toBe("subscription");
  });
});

describe("the Azure resource group name", () => {
  it.each([".", "..", "rg-ai."])("is refused when it is %j", (name) => {
    expect(parseAzureCredentials({ ...CREDS, accountId: `${TENANT}/${SUB}/${name}` })).toEqual({ error: "Resource group name contains unsupported characters." });
  });

  it("can have a period inside", () => {
    expect(parseAzureCredentials({ ...CREDS, accountId: `${TENANT}/${SUB}/rg.ai` })).toMatchObject({ resourceGroup: "rg.ai" });
  });
});

describe("what a failed Azure sign-in reports", () => {
  const secret = "made~up+secret/value=";
  const creds = { ...CREDS, secret: `${CLIENT}:${secret}` };
  const inFormBody = "made%7Eup%2Bsecret%2Fvalue%3D";

  it("leaves out the client secret, as typed and as the request body writes it", async () => {
    vi.stubGlobal("fetch", async (_input: unknown, init?: RequestInit) => new Response(JSON.stringify({ message: `bad secret ${secret} in ${String(init?.body)}` }), { status: 401 }));
    const { errors } = await azureOpenAIConnector.collect(creds);
    expect(errors[0]!.message).toContain("bad secret [redacted] in ");
    expect(errors[0]!.message).toContain("client_secret=[redacted]");
    expect(errors[0]!.message).not.toContain(secret);
    expect(errors[0]!.message).not.toContain(inFormBody);
  });

  it("does not quote an answer that is not JSON", async () => {
    vi.stubGlobal("fetch", async () => new Response(`${secret} is not JSON`, { status: 200 }));
    const { errors } = await azureOpenAIConnector.collect(creds);
    expect(errors.map((e) => e.message)).toEqual(["The response was not valid JSON."]);
  });
});
