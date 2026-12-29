import { runChecks } from "@cloudaisecurity/checks";
import { afterEach, describe, expect, it, vi } from "vitest";
import { anthropicConnector, assertReadOnly, cloudflareAccountConnector, cloudflareAiGatewayConnector, getJson, openaiConnector, redact, readNothing } from "../src/index.js";

type Handler = (url: string, init?: RequestInit) => { status?: number; body: unknown } | undefined;

function mockFetch(handler: Handler) {
  const calls: { url: string; method: string }[] = [];
  vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, method: init?.method ?? "GET" });
    const r = handler(url, init) ?? { status: 404, body: { error: { message: "no route" } } };
    return new Response(JSON.stringify(r.body), { status: r.status ?? 200, headers: { "content-type": "application/json" } });
  });
  return calls;
}

afterEach(() => vi.unstubAllGlobals());

/** Runs `call` with the waits between retries skipped. */
async function withoutWaiting<T>(call: () => Promise<T>): Promise<T> {
  vi.useFakeTimers();
  try {
    const pending = call();
    await vi.runAllTimersAsync();
    return await pending;
  } finally {
    vi.useRealTimers();
  }
}

const NOW = new Date("2026-11-03T00:00:00Z");

describe("read-only allow-list", () => {
  it("allows the documented read calls", () => {
    assertReadOnly("https://api.openai.com/v1/organization/projects?limit=1");
    assertReadOnly("https://api.anthropic.com/v1/organizations/api_keys");
    assertReadOnly("https://api.cloudflare.com/client/v4/accounts/abc/ai-gateway/gateways");
    assertReadOnly("https://api.cloudflare.com/client/v4/zones?per_page=50");
    assertReadOnly("https://api.cloudflare.com/client/v4/graphql", "POST");
  });

  it("blocks writes, other hosts, inference endpoints and plain http", () => {
    for (const [url, method] of [
      ["https://api.openai.com/v1/organization/projects", "POST"],
      ["https://api.openai.com/v1/organization/projects/p/api_keys/k", "DELETE"],
      ["https://api.openai.com/v1/chat/completions", "GET"],
      ["https://api.anthropic.com/v1/messages", "POST"],
      ["https://api.cloudflare.com/client/v4/accounts/abc/ai-gateway/gateways/g", "PUT"],
      ["https://evil.example/v1/organization/projects", "GET"],
      ["http://api.openai.com/v1/organization/projects", "GET"],
      ["https://api.openai.com.evil.example/v1/organization/x", "GET"],
    ] as const)
      expect(() => assertReadOnly(url, method), `${method} ${url}`).toThrow(/Blocked request/);
  });

  it("getJson refuses a blocked request before any network call, and refuses GraphQL mutations", async () => {
    const calls = mockFetch(() => ({ body: {} }));
    await expect(getJson("https://api.openai.com/v1/organization/projects", {}, { method: "POST", body: "{}" })).rejects.toThrow(/Blocked request/);
    await expect(getJson("https://api.cloudflare.com/client/v4/graphql", {}, { method: "POST", body: JSON.stringify({ query: "mutation { x }" }) })).rejects.toThrow(/only GraphQL queries/);
    expect(calls).toEqual([]);
  });
});

describe("request deadline", () => {
  it("fails a response whose body never finishes, and the collection goes on", async () => {
    vi.useFakeTimers();
    try {
      vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes("/users")) return new Response(new ReadableStream(), { status: 200 });
        return new Response(JSON.stringify({ error: { message: "no route" } }), { status: 404 });
      });
      const pending = getJson("https://api.openai.com/v1/organization/users", { authorization: "Bearer sk-admin-test" }, undefined, 1000);
      const settled = expect(pending).rejects.toThrow(/No complete response within 1 seconds/);
      await vi.advanceTimersByTimeAsync(3000);
      await settled;
      const run = openaiConnector.collect({ secret: "sk-admin-test" }, NOW);
      await vi.advanceTimersByTimeAsync(62_000);
      const r = await run;
      expect(r.facts.users).toBeUndefined();
      expect(r.errors.find((e) => e.endpoint === "GET /users")?.message).toMatch(/No complete response/);
      expect(r.endpoints).toContain("GET /usage/embeddings");
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("cancellation", () => {
  it("does not send a request whose signal was aborted before the call", async () => {
    let sent = false;
    vi.stubGlobal("fetch", async (_input: RequestInfo | URL, init?: RequestInit) => {
      sent = !init?.signal?.aborted;
      if (init?.signal?.aborted) throw new DOMException("aborted", "AbortError");
      return new Response("{}", { status: 200 });
    });
    const signal = AbortSignal.abort();
    await expect(getJson("https://api.openai.com/v1/organization/users", {}, { signal })).rejects.toThrow();
    expect(sent).toBe(false);
  });
});

describe("redaction", () => {
  it("removes the credential and key-shaped strings from error text", async () => {
    expect(redact("Incorrect API key provided: sk-admin-abc123XYZ987.", "sk-admin-abc123XYZ987")).toBe("Incorrect API key provided: [redacted].");
    expect(redact("bad key sk-proj-****************wxyz")).toBe("bad key [redacted]");
    mockFetch(() => ({ status: 401, body: { error: { message: "Incorrect API key provided: sk-admin-SECRETSECRET" } } }));
    const err = await getJson("https://api.openai.com/v1/organization/projects?limit=1", { authorization: "Bearer sk-admin-SECRETSECRET" }).catch((e: Error) => e);
    expect(String((err as Error).message)).not.toContain("SECRETSECRET");
  });
});

describe("openai connector", () => {
  const routes: Handler = (url) => {
    if (url.includes("/projects?")) return { body: { data: [{ id: "p1", name: "prod", status: "active", created_at: 1700000000 }, { id: "p0", name: "old", status: "archived", created_at: 1600000000 }], has_more: false } };
    if (url.includes("/projects/p1/api_keys")) return { body: { data: [{ id: "k1", name: "api", created_at: 1750000000, last_used_at: 1762000000, owner: { type: "service_account" } }], has_more: false } };
    if (url.includes("/projects/p1/service_accounts")) return { body: { data: [{ id: "sa1" }], has_more: false } };
    if (url.includes("/projects/p1/rate_limits")) return { body: { data: [{ id: "rl-1", model: "gpt-5.5", max_requests_per_1_minute: 500, max_tokens_per_1_minute: 30000 }], has_more: false } };
    if (url.includes("/projects/p1/spend_alerts")) return { body: { data: [{ id: "a1", threshold_amount: 10000 }], has_more: false } };
    if (url.includes("/projects/p1/spend_limit")) return { body: { object: "project.spend_limit", threshold_amount: 0, enforcement: { status: "inactive" } } };
    if (url.includes("/projects/p1/data_retention")) return { body: { object: "project.data_retention", type: "zero_data_retention" } };
    if (url.includes("/projects/p1/model_permissions")) return { status: 403, body: { error: { message: "forbidden" } } };
    if (url.includes("/users")) return { body: { data: [{ id: "u1", email: "a@b.c", role: "owner", added_at: 1700000000 }], has_more: false } };
    if (url.includes("/invites")) return { body: { data: [], has_more: false } };
    if (url.includes("/audit_logs")) return { body: { data: [{ id: "e1", effective_at: 1762000000 }] } };
    if (url.endsWith("/organization/spend_limit")) return { body: { threshold_amount: 500000 } };
    if (url.includes("/usage/completions")) return { body: { data: [{ results: [{ model: "gpt-5.5" }, { model: "gpt-5.5" }] }] } };
    if (url.includes("/usage/embeddings")) return { body: { data: [{ results: [{ model: "text-embedding-3-large" }] }] } };
    return undefined;
  };

  it("collects settings from documented endpoints with GET only, and records what it could not read", async () => {
    const calls = mockFetch(routes);
    const r = await openaiConnector.collect({ secret: "sk-admin-test" }, NOW);
    const p = r.facts.projects!.find((x) => x.id === "p1")!;
    expect(p.apiKeys![0]!.ownerType).toBe("service_account");
    expect(p.rateLimits![0]).toEqual({ model: "gpt-5.5", maxRequestsPer1Minute: 500, maxTokensPer1Minute: 30000 });
    expect(p.spendAlertCount).toBe(1);
    expect(p.spendLimitCents).toBe(0);
    expect(p.dataRetention).toBe("zero_data_retention");
    expect(p.modelPermissions).toBeUndefined();
    expect(r.facts.auditLogEvents).toBe(1);
    expect(r.facts.orgSpendLimitCents).toBe(500000);
    expect(r.facts.modelsUsed30d).toEqual(["gpt-5.5", "text-embedding-3-large"]);
    expect(r.errors.map((e) => `${e.endpoint} ${e.status}`)).toEqual(["GET /projects/p1/model_permissions 403", "GET /spend_alerts 404"]);
    expect(r.facts.orgSpendAlertCount).toBeUndefined();
    expect(calls.every((c) => c.method === "GET" && c.url.startsWith("https://api.openai.com/v1/organization/"))).toBe(true);
  });

  it("reads a 404 'none configured' answer as none, not as an unreadable setting", async () => {
    mockFetch((url) => {
      if (url.includes("/projects/p1/spend_limit")) return { status: 404, body: { error: { message: "No project spend limit is configured." } } };
      if (url.includes("/projects/p1/model_permissions")) return { status: 404, body: { error: { message: "No model permissions found for project p1." } } };
      if (url.endsWith("/organization/spend_limit")) return { status: 404, body: { error: { message: "No organization spend limit is configured." } } };
      if (url.includes("/organization/spend_alerts")) return { body: { data: [{ id: "oa1" }, { id: "oa2" }], has_more: false } };
      return routes(url);
    });
    const r = await openaiConnector.collect({ secret: "sk-admin-test" }, NOW);
    const p = r.facts.projects!.find((x) => x.id === "p1")!;
    expect(p.spendLimitCents).toBe(0);
    expect(p.modelPermissions).toEqual({ mode: "none", modelCount: 0 });
    expect(r.facts.orgSpendLimitCents).toBe(0);
    expect(r.facts.orgSpendAlertCount).toBe(2);
    expect(r.errors).toEqual([]);
  });

  it("keeps any other 404 as an unreadable setting", async () => {
    mockFetch((url) => (url.includes("/projects/p1/spend_limit") ? { status: 404, body: { error: { message: "Unknown request URL" } } } : routes(url)));
    const r = await openaiConnector.collect({ secret: "sk-admin-test" }, NOW);
    expect(r.facts.projects!.find((x) => x.id === "p1")!.spendLimitCents).toBeUndefined();
    expect(r.errors.map((e) => e.endpoint)).toContain("GET /projects/p1/spend_limit");
  });

  it("does not read keys of archived projects", async () => {
    const calls = mockFetch(routes);
    const r = await openaiConnector.collect({ secret: "sk-admin-test" }, NOW);
    const old = r.facts.projects!.find((x) => x.id === "p0")!;
    expect(old.status).toBe("archived");
    expect(old.apiKeys).toBeUndefined();
    expect(calls.some((c) => c.url.includes("/projects/p0/"))).toBe(false);
  });

  it("follows pagination", async () => {
    const calls = mockFetch((url) => {
      if (url.includes("/users") && !url.includes("after=")) return { body: { data: [{ id: "u1", email: "a@b.c", role: "owner", added_at: 1 }], has_more: true, last_id: "u1" } };
      if (url.includes("/users") && url.includes("after=u1")) return { body: { data: [{ id: "u2", email: "d@e.f", role: "member", added_at: 1 }], has_more: false } };
      return undefined;
    });
    const r = await openaiConnector.collect({ secret: "sk-admin-test" }, NOW);
    expect(r.facts.users!.map((u) => u.id)).toEqual(["u1", "u2"]);
    expect(calls.filter((c) => c.url.includes("/users")).length).toBe(2);
  });

  it("a list longer than the bound is not read, rather than read in part", async () => {
    mockFetch((url) => (url.includes("/users") ? { body: { data: [{ id: "u", email: "a@b.c", role: "member", added_at: 1 }], has_more: true, last_id: "u" } } : undefined));
    const r = await openaiConnector.collect({ secret: "sk-admin-test" }, NOW);
    expect(r.facts.users).toBeUndefined();
    expect(r.errors.find((e) => e.endpoint === "GET /users")?.message).toMatch(/more items than this scan reads/);
  });

  it("a page that says more remain but gives no cursor is not read as the end", async () => {
    mockFetch((url) => (url.includes("/users") ? { body: { data: [{ id: "u", email: "a@b.c", role: "member", added_at: 1 }], has_more: true } } : undefined));
    const r = await openaiConnector.collect({ secret: "sk-admin-test" }, NOW);
    expect(r.facts.users).toBeUndefined();
  });

  it("names the usage type it could not read instead of publishing a partial model list as complete", async () => {
    mockFetch((url) => (url.includes("/usage/completions") ? { body: { data: [] } } : undefined));
    const r = await openaiConnector.collect({ secret: "sk-admin-test" }, NOW);
    expect(r.facts.modelsUsed30d).toEqual([]);
    expect(r.facts.modelsUsed30dUnread).toEqual(["embeddings"]);
    mockFetch((url) => (url.includes("/usage/embeddings") ? { body: { data: [{ results: [{ model: "text-embedding-3-large" }] }] } } : undefined));
    const e = await openaiConnector.collect({ secret: "sk-admin-test" }, NOW);
    expect(e.facts.modelsUsed30d).toEqual(["text-embedding-3-large"]);
    expect(e.facts.modelsUsed30dUnread).toEqual(["completions"]);
  });

  it("reads every page of model usage", async () => {
    mockFetch((url) => {
      if (!url.includes("/usage/completions")) return url.includes("/usage/") ? { body: { data: [] } } : undefined;
      if (url.endsWith("&page=second%2Fpage")) return { body: { data: [{ results: [{ model: "gpt-5.5-mini" }] }], has_more: false } };
      return { body: { data: [{ results: [{ model: "gpt-5.5" }] }], has_more: true, next_page: "second/page" } };
    });
    const r = await openaiConnector.collect({ secret: "sk-admin-test" }, NOW);
    expect(r.facts.modelsUsed30d).toEqual(["gpt-5.5", "gpt-5.5-mini"]);
    expect(r.facts.modelsUsed30dUnread).toBeUndefined();
  });

  it.each([
    ["gives no cursor for the next page", { has_more: true }, 1],
    ["never reaches the last page", { has_more: true, next_page: "again" }, 10],
  ])("names a usage type as unread when it %s", async (_name, more, requests) => {
    const calls = mockFetch((url) => {
      if (url.includes("/usage/completions")) return { body: { data: [{ results: [{ model: "gpt-5.5" }] }], ...more } };
      return url.includes("/usage/embeddings") ? { body: { data: [] } } : undefined;
    });
    const r = await openaiConnector.collect({ secret: "sk-admin-test" }, NOW);
    expect(r.facts.modelsUsed30d).toEqual([]);
    expect(r.facts.modelsUsed30dUnread).toEqual(["completions"]);
    expect(r.errors.find((e) => e.endpoint === "GET /usage/completions")?.message).toMatch(/has more items than this scan reads/);
    expect(calls.filter((c) => c.url.includes("/usage/completions"))).toHaveLength(requests);
  });

  it("missing permission leaves facts undefined, never empty", async () => {
    mockFetch(() => ({ status: 403, body: { error: { message: "insufficient permissions" } } }));
    const r = await openaiConnector.collect({ secret: "sk-admin-test" }, NOW);
    expect(r.facts.projects).toBeUndefined();
    expect(r.facts.users).toBeUndefined();
    expect(r.facts.auditLogEvents).toBeUndefined();
    expect(r.facts.modelsUsed30d).toBeUndefined();
  });

  it("an empty audit log is reported as zero events, not as an error", async () => {
    mockFetch((url) => (url.includes("/audit_logs") ? { body: { data: [] } } : undefined));
    const r = await openaiConnector.collect({ secret: "sk-admin-test" }, NOW);
    expect(r.facts.auditLogEvents).toBe(0);
  });

  it("verify maps 401 to a helpful message", async () => {
    mockFetch(() => ({ status: 401, body: { error: { message: "Incorrect API key" } } }));
    const v = await openaiConnector.verify({ secret: "bad-key-value" });
    expect(v.ok).toBe(false);
    expect(v.error).toMatch(/Admin API key/);
  });
});

describe("openai connector on a large organization", () => {
  /** `active` projects, each with `keys` API keys and `limits` models. `rpm` gives a project's request limit. */
  const organization = ({ active, keys = 1, limits = 1, rpm = () => 500 }: { active: number; keys?: number; limits?: number; rpm?: (project: number) => number }): Handler => {
    const list = (data: unknown[]) => ({ body: { data, has_more: false } });
    const yesterday = NOW.getTime() / 1000 - 86_400;
    return (url) => {
      const u = new URL(url);
      if (u.pathname.endsWith("/organization/projects")) {
        const from = Number(u.searchParams.get("after") ?? 0);
        const data = Array.from({ length: Math.min(100, active - from) }, (_, i) => ({ id: `proj_${from + i}`, name: `team-service-production-${from + i}`, status: "active", created_at: 1700000000 }));
        return { body: { data, has_more: from + data.length < active, last_id: String(from + data.length) } };
      }
      const [, n, endpoint] = u.pathname.match(/\/projects\/proj_(\d+)\/(\w+)$/) ?? [];
      if (endpoint === "api_keys") return list(Array.from({ length: keys }, (_, i) => ({ id: `key_${n}_${i}_abcdefghijklmnop`, name: `deploy key for the billing service ${i}`, created_at: yesterday, last_used_at: yesterday, owner: { type: "service_account" } })));
      if (endpoint === "rate_limits") return list(Array.from({ length: limits }, (_, i) => ({ model: `model-${i}-2026-01-01`, max_requests_per_1_minute: rpm(Number(n)), max_tokens_per_1_minute: 30000 })));
      if (endpoint === "spend_alerts") return list([{ id: "alert" }]);
      if (endpoint === "spend_limit") return { body: { threshold_amount: 100 } };
      if (endpoint === "data_retention") return { body: { type: "zero_data_retention" } };
      if (endpoint === "model_permissions") return { body: { mode: "allow_list", model_ids: ["model-0"] } };
      return list([]);
    };
  };
  const collect = () => openaiConnector.collect({ secret: "sk-admin-test" }, NOW);
  const messages = (r: Awaited<ReturnType<typeof collect>>) => r.errors.map((e) => e.message).join("\n");

  afterEach(() => vi.restoreAllMocks());

  it("reads the settings of one project a few at a time, to spare the admin API", async () => {
    const answer = organization({ active: 2 });
    let open = 0;
    let most = 0;
    vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
      most = Math.max(most, ++open);
      await new Promise((r) => setTimeout(r, 1));
      open--;
      return new Response(JSON.stringify(answer(String(input))!.body));
    });
    await collect();
    expect(most).toBe(4);
  });

  it("keeps one copy of a rate limit that several projects share, which changes no result", async () => {
    mockFetch(organization({ active: 3, limits: 2, rpm: (n) => (n === 2 ? 60 : 500) }));
    const r = await collect();
    expect(r.facts.projects!.map((p) => p.rateLimits!.length)).toEqual([2, 0, 2]);
    const oai009 = runChecks("openai", { ...r.facts, modelsUsed30d: undefined }).find((x) => x.id === "OAI-009")!;
    expect(oai009.observed[0]).toBe("model-0-2026-01-01: 60 to 500 requests per minute, 30,000 tokens per minute");
    expect(r.errors).toEqual([]);
  });

  const perProjectRules = ["OAI-002", "OAI-005", "OAI-006", "OAI-008", "OAI-011"];

  it("reads every project of an organization with a few hundred", async () => {
    mockFetch(organization({ active: 230 }));
    const r = await collect();
    expect(r.facts.projects!.filter((p) => p.apiKeys !== undefined)).toHaveLength(230);
    expect(r.errors).toEqual([]);
    const results = runChecks("openai", r.facts);
    for (const id of perProjectRules) expect(results.find((x) => x.id === id)!.status, id).not.toBe("unverifiable");
  });

  it("reads the settings of the first 500 active projects and says how many it left out", async () => {
    const calls = mockFetch(organization({ active: 530 }));
    const r = await collect();
    expect(r.facts.projects).toHaveLength(530);
    expect(r.facts.projects!.filter((p) => p.apiKeys !== undefined)).toHaveLength(500);
    expect(r.facts.projects![500]).toEqual({ id: "proj_500", name: "team-service-production-500", status: "active", createdAt: "2023-11-14T22:13:20.000Z" });
    expect(calls.some((c) => c.url.includes("/projects/proj_500/"))).toBe(false);
    expect(messages(r)).toContain("Settings were read for 500 of 530 active projects");
    const results = runChecks("openai", r.facts);
    for (const id of perProjectRules) expect(results.find((x) => x.id === id)!.status, id).toBe("unverifiable");
  });

  it("starts no further project once the time for project settings is used up", async () => {
    let clock = 0;
    vi.spyOn(Date, "now").mockImplementation(() => clock);
    const answer = organization({ active: 5 });
    mockFetch((url) => {
      if (url.endsWith("/api_keys?limit=100")) clock += 100_000;
      return answer(url);
    });
    const r = await collect();
    expect(r.facts.projects!.filter((p) => p.apiKeys !== undefined)).toHaveLength(2);
    expect(messages(r)).toContain("Settings were read for 2 of 5 active projects");
    expect(r.facts.users).toEqual([]);
  });

  it("leaves whole projects unread rather than keeping part of their keys or rate limits", async () => {
    // As many projects as one listing returns, so the size checked below is the largest there can be.
    mockFetch(organization({ active: 1000, keys: 40, limits: 100, rpm: (n) => n }));
    const r = await collect();
    const projects = r.facts.projects!;
    expect(new Set(projects.map((p) => p.apiKeys?.length))).toEqual(new Set([40, undefined]));
    expect(projects.flatMap((p) => p.apiKeys ?? [])).toHaveLength(3000);
    expect(new Set(projects.map((p) => p.rateLimits?.length))).toEqual(new Set([100, undefined]));
    expect(projects.flatMap((p) => p.rateLimits ?? [])).toHaveLength(3000);
    // D1, for one, refuses a row over 2 MB.
    expect(JSON.stringify(r.facts).length).toBeLessThan(1_500_000);
    expect(messages(r)).toContain("at most 3,000 API keys. Active projects whose keys were left out and count as not read: 425.");
    expect(messages(r)).toContain("at most 3,000 different model rate limits. Active projects whose rate limits were left out and count as not read: 470.");
    expect(runChecks("openai", r.facts).find((x) => x.id === "OAI-002")!.status).toBe("unverifiable");
  });
});

describe("anthropic connector", () => {
  it("collects members, workspaces, keys, spend limits and models with the right headers", async () => {
    const betas: string[] = [];
    mockFetch((url, init) => {
      const h = init?.headers as Record<string, string>;
      expect(h["x-api-key"]).toBe("sk-ant-admin-test");
      if (h["anthropic-beta"]) betas.push(`${new URL(url).pathname.split("/").pop()}:${h["anthropic-beta"]}`);
      if (url.includes("/users")) return { body: { data: [{ id: "u", email: "a@b.c", role: "admin", added_at: "2026-01-01T00:00:00Z" }], has_more: false } };
      if (url.includes("/invites")) return { body: { data: [], has_more: false } };
      if (url.includes("/workspaces")) return { body: { data: [{ id: "w1", name: "Default", archived_at: null }], has_more: false } };
      if (url.includes("/api_keys")) return { body: { data: [{ id: "k", name: "prod", status: "active", created_at: "2026-02-01T00:00:00Z", scope: { type: "workspace", workspace_id: "w1" } }, { id: "o", name: "org", status: "active", created_at: "2026-02-01T00:00:00Z", scope: { type: "organization" } }], has_more: false } };
      if (url.includes("/spend_limits")) return { body: { data: [{ id: "spl_1", amount: "50000", is_enabled: true, period: "monthly", scope: { type: "workspace", workspace_id: "w1" } }], next_page: null } };
      if (url.includes("/analytics/usage")) return { body: { data: [{ group: { model: "claude-sonnet-5-5" } }, { group: { model: null } }], has_more: false, next_page: null } };
      return undefined;
    });
    const r = await anthropicConnector.collect({ secret: "sk-ant-admin-test" }, NOW);
    expect(r.facts.workspaces![0]!.isDefault).toBe(true);
    expect(r.facts.apiKeys!.map((k) => k.workspaceId)).toEqual(["w1", null]);
    expect(r.facts.spendLimits).toEqual([{ scopeType: "workspace", hasAmount: true, enabled: true, period: "monthly" }]);
    expect(r.facts.modelsUsed30d).toEqual(["claude-sonnet-5-5"]);
    expect(betas).toEqual(["spend_limits:spend-limit-reads-2026-09-26", "usage:analytics-usage-cost-2026-08-24"]);
    expect(r.errors).toEqual([]);
  });

  it("refuses a key that passes /me but cannot read organization settings", async () => {
    mockFetch((url) => (url.endsWith("/me") ? { body: { id: "org" } } : { status: 403, body: { error: { message: "Missing permissions" } } }));
    const v = await anthropicConnector.verify({ secret: "sk-ant-api-ordinary" });
    expect(v.ok).toBe(false);
    expect(v.error).toMatch(/cannot read organization settings/);
    expect(v.error).toMatch(/Individual organizations/);
    const r = await anthropicConnector.collect({ secret: "sk-ant-api-ordinary" }, NOW);
    expect(readNothing(r)).toBe(true);
  });

  it("accepts a key that can read organization users", async () => {
    mockFetch((url) => (url.includes("/users") ? { body: { data: [], has_more: false } } : { status: 403, body: { error: { message: "no" } } }));
    expect((await anthropicConnector.verify({ secret: "sk-ant-admin-test" })).ok).toBe(true);
    expect(readNothing(await anthropicConnector.collect({ secret: "sk-ant-admin-test" }, NOW))).toBe(false);
  });

  it("a cursor list that says more remain but gives no cursor is not read as complete", async () => {
    mockFetch((url) => {
      if (url.includes("/spend_limits")) return { body: { data: [{ scope: { type: "organization" }, amount: 100 }], has_more: true, next_page: null } };
      return undefined;
    });
    const r = await anthropicConnector.collect({ secret: "sk-ant-admin-test" }, NOW);
    expect(r.facts.spendLimits).toBeUndefined();
  });

  it("an unreadable usage or spend endpoint stays undefined", async () => {
    mockFetch((url) => (url.includes("/users") ? { body: { data: [], has_more: false } } : { status: 403, body: { error: { message: "no access" } } }));
    const r = await anthropicConnector.collect({ secret: "sk-ant-admin-test" }, NOW);
    expect(r.facts.users).toEqual([]);
    expect(r.facts.apiKeys).toBeUndefined();
    expect(r.facts.spendLimits).toBeUndefined();
    expect(r.facts.modelsUsed30d).toBeUndefined();
  });
});

describe("what a failed verify says about the credential", () => {
  const creds = { secret: "a-credential-value", accountId: "acct" };
  const all = { openaiConnector, anthropicConnector, cloudflareAccountConnector, cloudflareAiGatewayConnector };

  for (const [name, connector] of Object.entries(all)) {
    for (const status of [400, 401, 403, 404])
      it(`${name}: ${status} is a refusal`, async () => {
        mockFetch(() => ({ status, body: { error: { message: "no" } } }));
        expect(await connector.verify(creds)).toMatchObject({ ok: false, reason: "refused" });
      });

    for (const status of [408, 429, 500, 502, 503, 529])
      it(`${name}: ${status} says nothing about the credential`, async () => {
        mockFetch(() => ({ status, body: { error: { message: "later" } } }));
        const v = await withoutWaiting(() => connector.verify(creds));
        expect(v).toMatchObject({ ok: false, reason: "unavailable" });
        expect(v.error).toContain(`it returned ${status}`);
        expect(v.error).not.toMatch(/reject|lacks|cannot read/i);
      });

    it(`${name}: a network error or an unreadable answer says nothing about the credential`, async () => {
      vi.stubGlobal("fetch", async () => {
        throw new TypeError("fetch failed");
      });
      expect(await withoutWaiting(() => connector.verify(creds))).toMatchObject({ ok: false, reason: "unavailable" });
      vi.stubGlobal("fetch", async () => new Response("<html>gateway</html>", { status: 200 }));
      expect(await connector.verify(creds)).toMatchObject({ ok: false, reason: "unavailable" });
    });

    it(`${name}: a timeout says nothing about the credential`, async () => {
      vi.useFakeTimers();
      try {
        vi.stubGlobal("fetch", () => new Promise(() => undefined));
        const pending = connector.verify(creds);
        await vi.advanceTimersByTimeAsync(62_000);
        expect(await pending).toMatchObject({ ok: false, reason: "unavailable" });
      } finally {
        vi.useRealTimers();
      }
    });
  }

  it("a missing Cloudflare account ID is a refusal that names it, and sends nothing", async () => {
    const calls = mockFetch(() => ({ body: {} }));
    for (const connector of [cloudflareAccountConnector, cloudflareAiGatewayConnector])
      expect(await connector.verify({ secret: "a-credential-value" })).toMatchObject({ ok: false, reason: "refused", error: "Account ID is required." });
    expect(calls).toEqual([]);
  });

  it("an inactive Cloudflare token is a refusal", async () => {
    mockFetch(() => ({ body: { result: { status: "disabled" } } }));
    expect(await cloudflareAiGatewayConnector.verify(creds)).toMatchObject({ ok: false, reason: "refused", error: "Token status is disabled." });
  });
});

describe("cloudflare ai gateway connector", () => {
  it("reads gateway settings, stored keys and analytics", async () => {
    const calls = mockFetch((url) => {
      if (url.endsWith("/user/tokens/verify")) return { body: { result: { status: "active" } } };
      if (url.includes("/ai-gateway/gateways/gw1/provider_configs")) return { body: { success: true, result: [{ id: "b" }], result_info: { total_count: 1 } } };
      if (url.includes("/ai-gateway/gateways"))
        return { body: { success: true, result: [{ id: "gw1", authentication: true, collect_logs: true, dlp: { enabled: false }, rate_limiting_limit: 100, rate_limiting_interval: 60, byok_only: false, guardrails: { prompt: { P1: "BLOCK" }, response: {} }, spend_limits: { enabled: true, rules: [{ id: "r", enabled: true, limit: 100 }] } }] } };
      if (url.endsWith("/graphql")) return { body: { data: { viewer: { accounts: [{ aiGatewayRequestsAdaptiveGroups: [{ count: 12, dimensions: { gateway: "gw1", provider: "openai", model: "gpt-5.5" } }] }] } } } };
      return undefined;
    });
    const v = await cloudflareAiGatewayConnector.verify({ secret: "cf-token-value", accountId: "acct" });
    expect(v.ok).toBe(true);
    const r = await cloudflareAiGatewayConnector.collect({ secret: "cf-token-value", accountId: "acct" }, NOW);
    expect(r.facts.gateways![0]).toEqual({ id: "gw1", authentication: true, collectLogs: true, dlpEnabled: false, rateLimitingLimit: 100, rateLimitingInterval: 60, byokOnly: false, hasByokKeys: true, guardrailsEnabled: true, spendLimitSet: true });
    expect(r.facts.usage30d?.[0]?.requests).toBe(12);
    expect(calls.filter((c) => c.method !== "GET").map((c) => c.url)).toEqual(["https://api.cloudflare.com/client/v4/graphql"]);
  });

  it("an unreadable gateway list is undefined, an empty one is empty", async () => {
    mockFetch(() => ({ status: 403, body: { errors: [{ message: "forbidden" }] } }));
    expect((await cloudflareAiGatewayConnector.collect({ secret: "cf-token-value", accountId: "acct" }, NOW)).facts.gateways).toBeUndefined();
    mockFetch((url) => (url.includes("/ai-gateway/gateways") ? { body: { success: true, result: [] } } : undefined));
    expect((await cloudflareAiGatewayConnector.collect({ secret: "cf-token-value", accountId: "acct" }, NOW)).facts.gateways).toEqual([]);
  });

  it("a gateway list longer than the page bound is not read, rather than read in part", async () => {
    mockFetch((url) => {
      if (url.includes("/ai-gateway/gateways?")) return { body: { success: true, result: [{ id: "gw" }], result_info: { per_page: 1, total_pages: 25 } } };
      return undefined;
    });
    const r = await cloudflareAiGatewayConnector.collect({ secret: "cf-token-value", accountId: "acct" }, NOW);
    expect(r.facts.gateways).toBeUndefined();
    expect(r.errors.find((e) => e.endpoint === "GET /ai-gateway/gateways")?.message).toMatch(/more items than this scan reads/);
  });

  it("reads every page of the gateway list", async () => {
    const calls = mockFetch((url) => {
      if (url.includes("/provider_configs")) return { body: { success: true, result: [] } };
      if (url.includes("/ai-gateway/gateways?page=1")) return { body: { success: true, result: [{ id: "gw1" }], result_info: { page: 1, per_page: 1, total_count: 2 } } };
      if (url.includes("/ai-gateway/gateways?page=2")) return { body: { success: true, result: [{ id: "gw2" }], result_info: { page: 2, per_page: 1, total_count: 2 } } };
      return undefined;
    });
    const r = await cloudflareAiGatewayConnector.collect({ secret: "cf-token-value", accountId: "acct" }, NOW);
    expect(r.facts.gateways!.map((g) => g.id)).toEqual(["gw1", "gw2"]);
    expect(calls.filter((c) => /\/ai-gateway\/gateways\?/.test(c.url)).length).toBe(2);
  });
});

describe("the Cloudflare account ID", () => {
  // Typed by a person, so it can hold characters that mean something in a URL.
  const creds = { secret: "cf-token-value", accountId: "ab/cd?e#f" };

  it("is sent as one part of each request path, and unchanged in the analytics query", async () => {
    const queried: string[] = [];
    const calls = mockFetch((url, init) => {
      if (url.endsWith("/user/tokens/verify")) return { body: { result: { status: "active" } } };
      if (url.endsWith("/graphql")) queried.push(JSON.parse(String(init?.body)).variables.acct);
      if (url.includes("/ai-gateway/gateways?page=")) return { body: { success: true, result: [{ id: "gw1" }] } };
      if (url.endsWith("/workers/scripts")) return { body: { success: true, result: [{ id: "api" }] } };
      return { body: { success: true, result: [] } };
    });
    for (const connector of [cloudflareAccountConnector, cloudflareAiGatewayConnector]) {
      await connector.verify(creds);
      await connector.collect(creds, NOW);
    }
    const paths = calls.map((c) => c.url.replace("https://api.cloudflare.com/client/v4", "")).filter((path) => path !== "/user/tokens/verify" && path !== "/graphql");
    const id = "ab%2Fcd%3Fe%23f";
    expect(paths).toEqual([
      `/accounts/${id}/workers/scripts`,
      `/accounts/${id}/workers/scripts`,
      `/accounts/${id}/workers/domains`,
      `/accounts/${id}/workers/scripts/api/settings`,
      `/accounts/${id}/workers/scripts/api/subdomain`,
      `/zones?account.id=${id}&page=1&per_page=50`,
      `/accounts/${id}/access/apps?page=1&per_page=100`,
      `/accounts/${id}/ai-gateway/gateways?per_page=1`,
      `/accounts/${id}/ai-gateway/gateways?page=1&per_page=50`,
      `/accounts/${id}/ai-gateway/gateways/gw1/provider_configs?per_page=1`,
    ]);
    expect(queried).toEqual([creds.accountId]);
  });

  it("is sent without the spaces and line break around it", async () => {
    const queried: string[] = [];
    const calls = mockFetch((url, init) => {
      if (url.endsWith("/user/tokens/verify")) return { body: { result: { status: "active" } } };
      if (url.endsWith("/graphql")) queried.push(JSON.parse(String(init?.body)).variables.acct);
      return { body: { success: true, result: [] } };
    });
    for (const connector of [cloudflareAccountConnector, cloudflareAiGatewayConnector]) {
      await connector.verify({ ...creds, accountId: " acct\r\n" });
      await connector.collect({ ...creds, accountId: " acct\r\n" }, NOW);
    }
    const scoped = calls.map((c) => c.url).filter((url) => !url.endsWith("/user/tokens/verify") && !url.endsWith("/graphql"));
    expect(scoped.length).toBeGreaterThan(0);
    for (const url of scoped) expect(url).toMatch(/\/accounts\/acct\/|\?account\.id=acct&/);
    expect(queried).toEqual(["acct"]);
  });

  it.each([undefined, "", " \n", ".", " .. ", "a\ud800"])("sends nothing when it is %j", async (accountId) => {
    const calls = mockFetch(() => ({ body: { result: { status: "active" } } }));
    for (const connector of [cloudflareAccountConnector, cloudflareAiGatewayConnector]) {
      expect(await connector.verify({ ...creds, accountId })).toMatchObject({ ok: false, reason: "refused", error: "Account ID is required." });
      const r = await connector.collect({ ...creds, accountId }, NOW);
      expect(r.errors).toEqual([{ endpoint: "credentials", status: 400, message: "Account ID is required." }]);
      expect(readNothing(r)).toBe(true);
    }
    expect(calls).toEqual([]);
  });
});

describe("the size of an answer", () => {
  const url = "https://api.openai.com/v1/organization/users";

  /** Answers with 64 KiB pieces of white space, 25 MiB of them unless the reader stops first. */
  function answerAtLength(status: number, statusText: string) {
    const seen = { requests: 0, pieces: 0, stopped: false };
    vi.stubGlobal("fetch", async () => {
      seen.requests++;
      const body = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (++seen.pieces > 400) return controller.close();
          controller.enqueue(new Uint8Array(64 * 1024).fill(32));
        },
        cancel() {
          seen.stopped = true;
        },
      });
      return new Response(body, { status, statusText });
    });
    return seen;
  }

  it("stops reading past 10 MiB, reports it with the status, and does not ask again", async () => {
    const seen = answerAtLength(200, "OK");
    await expect(getJson(url, {})).rejects.toMatchObject({ status: 200, message: "The response is larger than 10 MiB, so it was not read." });
    expect(seen.stopped).toBe(true);
    expect(seen.pieces).toBeLessThan(170);
    expect(seen.requests).toBe(1);
  });

  it("stops reading an error answer past 64 KiB and keeps its status", async () => {
    const seen = answerAtLength(403, "Forbidden");
    await expect(getJson(url, {})).rejects.toMatchObject({ status: 403, message: "Forbidden" });
    expect(seen.stopped).toBe(true);
    expect(seen.pieces).toBeLessThan(5);
  });

  it("reads a long answer whole, with a character split between two pieces", async () => {
    const value = { name: "é".repeat(100_000) };
    const bytes = new TextEncoder().encode(JSON.stringify(value));
    // An odd piece length cuts some of the two-byte characters in half.
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        for (let at = 0; at < bytes.length; at += 999) controller.enqueue(bytes.slice(at, at + 999));
        controller.close();
      },
    });
    vi.stubGlobal("fetch", async () => new Response(body, { status: 200 }));
    expect(await getJson(url, {})).toEqual(value);
  });
});

describe("cloudflare account connector", () => {
  it("counts only endpoints Cloudflare labelled cf-llm, and treats a missing ruleset as empty", async () => {
    mockFetch((url) => {
      if (url.includes("/workers/scripts/api/settings")) return { body: { success: true, result: { bindings: [{ type: "ai", name: "AI" }, { type: "secret_text", name: "OPENAI_API_KEY" }], observability: { enabled: true } } } };
      if (url.includes("/workers/scripts/api/subdomain")) return { body: { success: true, result: { enabled: false } } };
      if (url.includes("/workers/scripts")) return { body: { success: true, result: [{ id: "api" }] } };
      if (url.includes("/workers/domains")) return { body: { success: true, result: [] } };
      if (url.includes("/workers/routes")) return { body: { success: true, result: [{ script: "api", pattern: "app.example.com/api/*" }] } };
      if (url.includes("/api_gateway/labels/managed/cf-llm")) return { body: { success: true, result: { name: "cf-llm", mapped_resources: { operations: 1 } } } };
      if (url.includes("/api_gateway/operations")) return { body: { success: true, result: [{ method: "POST", host: "app.example.com", endpoint: "/api/chat", features: { label: { labels: ["cf-llm"] } } }, { method: "GET", host: "app.example.com", endpoint: "/health", features: { label: { labels: [] } } }] } };
      if (url.includes("/http_ratelimit/")) return { status: 404, body: { errors: [{ message: "not found" }] } };
      if (url.includes("/http_request_firewall_custom/")) return { body: { success: true, result: { rules: [{ expression: "true", enabled: false }] } } };
      if (url.includes("/bot_management")) return { body: { success: true, result: { fight_mode: true } } };
      if (url.includes("/zones?")) return { body: { success: true, result: [{ id: "z1", name: "example.com" }] } };
      if (url.includes("/access/apps")) return { body: { success: true, result: [{ domain: "admin.example.com/path" }] } };
      return undefined;
    });
    const r = await cloudflareAccountConnector.collect({ secret: "cf-token-value", accountId: "acct" }, NOW);
    expect(r.facts.workers![0]).toMatchObject({ name: "api", secretNames: ["OPENAI_API_KEY"], routes: ["app.example.com/api/*"], observabilityEnabled: true, workersDevEnabled: false });
    expect(r.facts.zones![0]!.llmOperationCount).toBe(1);
    expect(r.facts.zones![0]!.llmOperations).toEqual([{ method: "POST", host: "app.example.com", endpoint: "/api/chat" }]);
    expect(r.facts.zones![0]!.rateLimitExpressions).toEqual([]);
    expect(r.facts.zones![0]!.customRuleExpressions).toEqual([]);
    expect(r.facts.accessHostnames).toEqual(["admin.example.com/path"]);
    expect(r.errors).toEqual([]);
  });

  it("does not count rules that only log or skip as rate limiting or protection", async () => {
    const collect = async (rateLimit: string, custom: string[]) => {
      mockFetch((url) => {
        if (url.includes("/workers/")) return { body: { success: true, result: [] } };
        if (url.includes("/api_gateway/labels/managed/cf-llm")) return { body: { success: true, result: { name: "cf-llm", mapped_resources: { operations: 1 } } } };
        if (url.includes("/api_gateway/operations")) return { body: { success: true, result: [{ method: "POST", host: "app.example.com", endpoint: "/api/chat", labels: ["cf-llm"] }] } };
        if (url.includes("/http_ratelimit/")) return { body: { success: true, result: { rules: [{ action: rateLimit, expression: 'http.request.uri.path eq "/api/chat"', enabled: true }] } } };
        if (url.includes("/http_request_firewall_custom/")) return { body: { success: true, result: { rules: custom.map((action) => ({ action, expression: "true", enabled: true })) } } };
        if (url.includes("/bot_management")) return { body: { success: true, result: { fight_mode: false } } };
        if (url.includes("/zones?")) return { body: { success: true, result: [{ id: "z1", name: "example.com" }] } };
        if (url.includes("/access/apps")) return { body: { success: true, result: [] } };
        return undefined;
      });
      const results = runChecks("cloudflare-account", (await cloudflareAccountConnector.collect({ secret: "cf-token-value", accountId: "acct" }, NOW)).facts);
      return (id: string) => results.find((x) => x.id === id)!;
    };

    const idle = await collect("log", ["skip", "log"]);
    expect(idle("ZONE-001")).toMatchObject({ status: "fail", summary: "1 LLM endpoint is not matched by a rate limiting rule that blocks or challenges.", observed: ["0 of 1 labelled LLM endpoint matched by a rate limiting rule that blocks or challenges"] });
    expect(idle("ZONE-002")).toMatchObject({ status: "fail", summary: "1 zone with LLM endpoints has neither bot protection nor a custom rule that blocks or challenges." });

    for (const action of ["block", "challenge", "js_challenge", "managed_challenge"]) {
      const enforcing = await collect(action, ["skip", action]);
      expect(enforcing("ZONE-001"), action).toMatchObject({ status: "pass", summary: "Every labelled LLM endpoint is matched by a rate limiting rule that blocks or challenges." });
      expect(enforcing("ZONE-002").status, action).toBe("pass");
    }
  });

  it("reads every page of the operations list, up to the 10,000 a zone can save, and records a list it could not read in full", async () => {
    const collect = async (pages: number, refused?: number) => {
      const calls = mockFetch((url) => {
        if (url.includes("/workers/")) return { body: { success: true, result: [] } };
        if (url.includes("/api_gateway/labels/managed/cf-llm")) return { body: { success: true, result: { name: "cf-llm", mapped_resources: { operations: 1 } } } };
        if (url.includes("/api_gateway/operations")) {
          const page = Number(new URL(url).searchParams.get("page") ?? 1);
          if (page === refused) return { status: 403, body: { errors: [{ message: "forbidden" }] } };
          // The labelled operation is the last one of the list.
          return { body: { success: true, result: [{ method: "POST", host: "app.example.com", endpoint: `/api/${page}`, labels: page === pages ? ["cf-llm"] : [] }], result_info: { page, per_page: 50, total_pages: pages } } };
        }
        if (url.includes("/rulesets/")) return { status: 404, body: { errors: [{ message: "not found" }] } };
        if (url.includes("/bot_management")) return { body: { success: true, result: { fight_mode: false } } };
        if (url.includes("/zones?")) return { body: { success: true, result: [{ id: "z1", name: "example.com" }] } };
        if (url.includes("/access/apps")) return { body: { success: true, result: [] } };
        return undefined;
      });
      const r = await cloudflareAccountConnector.collect({ secret: "cf-token-value", accountId: "acct" }, NOW);
      return { ...r, asked: calls.filter((c) => c.url.includes("/api_gateway/operations")) };
    };

    for (const pages of [3, 200]) {
      const whole = await collect(pages);
      expect(whole.facts.zones![0]!.llmOperations).toEqual([{ method: "POST", host: "app.example.com", endpoint: `/api/${pages}` }]);
      expect(whole.asked).toHaveLength(pages);
      expect(whole.asked[0]!.url).toContain("page=1&per_page=50");
      expect(whole.errors).toEqual([]);
    }

    for (const part of [await collect(3, 2), await collect(201)]) {
      expect(part.facts.zones![0]!.llmOperations).toBeUndefined();
      expect(part.errors.map((e) => e.endpoint)).toEqual(["GET /zones/z1/api_gateway/operations"]);
    }
  });

  it("leaves the LLM endpoint count unread when the label request fails, and never sends an unsupported parameter", async () => {
    const calls = mockFetch((url) => {
      if (url.includes("/workers/scripts")) return { body: { success: true, result: [] } };
      if (url.includes("/workers/domains")) return { body: { success: true, result: [] } };
      if (url.includes("/workers/routes")) return { body: { success: true, result: [] } };
      if (url.includes("/api_gateway/labels/managed/cf-llm")) return { status: 403, body: { errors: [{ message: "Authentication error" }] } };
      if (url.includes("/rulesets/")) return { status: 404, body: { errors: [{ message: "not found" }] } };
      if (url.includes("/bot_management")) return { body: { success: true, result: { fight_mode: false } } };
      if (url.includes("/zones?")) return { body: { success: true, result: [{ id: "z1", name: "example.com" }] } };
      if (url.includes("/access/apps")) return { body: { success: true, result: [] } };
      return undefined;
    });
    const r = await cloudflareAccountConnector.collect({ secret: "cf-token-value", accountId: "acct" }, NOW);
    expect(r.facts.zones![0]!.llmOperationCount).toBeUndefined();
    expect(r.facts.zones![0]!.llmOperations).toBeUndefined();
    expect(r.errors.map((e) => e.endpoint)).toEqual(["GET /zones/z1/api_gateway/labels/managed/cf-llm"]);
    expect(calls.some((c) => c.url.includes("feature=label") || c.url.includes("per_page=200"))).toBe(false);
  });

  it("lists every Worker, and marks those whose settings were not read instead of reading them as empty", async () => {
    const ids = Array.from({ length: 201 }, (_, i) => ({ id: `w${i}` }));
    mockFetch((url) => {
      if (url.includes("/workers/scripts/w0/settings")) return { status: 403, body: { errors: [{ message: "forbidden" }] } };
      if (/\/workers\/scripts\/w\d+\/settings/.test(url)) return { body: { success: true, result: { bindings: [] } } };
      if (url.includes("/subdomain")) return { body: { success: true, result: { enabled: false } } };
      if (url.includes("/workers/scripts")) return { body: { success: true, result: ids } };
      if (url.includes("/workers/domains")) return { body: { success: true, result: [] } };
      if (url.includes("/zones?")) return { body: { success: true, result: [] } };
      if (url.includes("/access/apps")) return { body: { success: true, result: [] } };
      return undefined;
    });
    const r = await cloudflareAccountConnector.collect({ secret: "cf-token-value", accountId: "acct" }, NOW);
    expect(r.facts.workers).toHaveLength(201);
    expect(r.facts.workers![0]!.settingsReadable).toBe(false);
    expect(r.facts.workers![1]!.settingsReadable).toBeUndefined();
    expect(r.facts.workers![200]).toMatchObject({ name: "w200", settingsReadable: false });
    expect(r.errors.some((e) => /first 200 of 201 Workers/.test(e.message))).toBe(true);
  });

  it.each([
    ["routes", "/workers/routes"],
    ["custom domains", "/workers/domains"],
    ["zones", "/zones?"],
  ])("marks a Worker's hostnames unread when the %s request fails, instead of reading them as none", async (_what, failing) => {
    const collect = async (refuse?: string) => {
      mockFetch((url) => {
        if (refuse && url.includes(refuse)) return { status: 403, body: { errors: [{ message: "forbidden" }] } };
        if (url.includes("/settings")) return { body: { success: true, result: { bindings: [] } } };
        if (url.includes("/subdomain")) return { body: { success: true, result: { enabled: false } } };
        if (url.includes("/workers/scripts")) return { body: { success: true, result: [{ id: "api" }] } };
        if (url.includes("/workers/domains")) return { body: { success: true, result: [{ service: "api", hostname: "api.example.com" }] } };
        if (url.includes("/workers/routes")) return { body: { success: true, result: [{ script: "api", pattern: "app.example.com/api/*" }] } };
        if (url.includes("/api_gateway/labels/managed/cf-llm")) return { body: { success: true, result: { name: "cf-llm", mapped_resources: { operations: 0 } } } };
        if (url.includes("/rulesets/")) return { status: 404, body: { errors: [{ message: "not found" }] } };
        if (url.includes("/bot_management")) return { body: { success: true, result: { fight_mode: false } } };
        if (url.includes("/zones?")) return { body: { success: true, result: [{ id: "z1", name: "example.com" }] } };
        if (url.includes("/access/apps")) return { body: { success: true, result: [] } };
        return undefined;
      });
      return cloudflareAccountConnector.collect({ secret: "cf-token-value", accountId: "acct" }, NOW);
    };
    const refused = await collect(failing);
    expect(refused.facts.workers![0]!.hostnamesReadable).toBe(false);
    expect(refused.errors).toHaveLength(1);
    const read = await collect();
    expect(read.facts.workers![0]).toMatchObject({ routes: ["app.example.com/api/*"], customDomains: ["api.example.com"] });
    expect(read.facts.workers![0]!.hostnamesReadable).toBeUndefined();
  });

  it.each([
    ["the documented name", { operations: 0 }, 0],
    ["the singular name a live account was sent", { operation: 0 }, 0],
    ["a singular count above zero", { operation: 2 }, 2],
    ["the documented name when both are there", { operations: 3, operation: 0 }, 3],
    ["no count", {}, undefined],
    ["a count that is not a number", { operation: "0" }, undefined],
  ])("reads the cf-llm count from %s", async (_what, mapped_resources, expected) => {
    mockFetch((url) => {
      if (url.includes("/workers/")) return { body: { success: true, result: [] } };
      if (url.includes("/api_gateway/labels/managed/cf-llm")) return { body: { success: true, result: { name: "cf-llm", mapped_resources } } };
      if (url.includes("/api_gateway/operations")) return { body: { success: true, result: [] } };
      if (url.includes("/rulesets/")) return { status: 404, body: { errors: [{ message: "not found" }] } };
      if (url.includes("/bot_management")) return { body: { success: true, result: { fight_mode: false } } };
      if (url.includes("/zones?")) return { body: { success: true, result: [{ id: "z1", name: "example.com" }] } };
      if (url.includes("/access/apps")) return { body: { success: true, result: [] } };
      return undefined;
    });
    const r = await cloudflareAccountConnector.collect({ secret: "cf-token-value", accountId: "acct" }, NOW);
    expect(r.facts.zones![0]!.llmOperationCount).toBe(expected);
    expect(r.errors.map((e) => e.message).join()).toMatch(expected === undefined ? /no operation count/ : /^$/);
    const zone = runChecks("cloudflare-account", r.facts).find((x) => x.id === "ZONE-001")!;
    expect(zone.status).toBe(expected === undefined ? "unverifiable" : expected === 0 ? "not_applicable" : "needs_review");
  });

  it("reads zero labelled endpoints as zero", async () => {
    mockFetch((url) => {
      if (url.includes("/workers/")) return { body: { success: true, result: [] } };
      if (url.includes("/api_gateway/labels/managed/cf-llm")) return { body: { success: true, result: { name: "cf-llm", mapped_resources: { operations: 0 } } } };
      if (url.includes("/rulesets/")) return { status: 404, body: { errors: [{ message: "not found" }] } };
      if (url.includes("/bot_management")) return { body: { success: true, result: { fight_mode: false } } };
      if (url.includes("/zones?")) return { body: { success: true, result: [{ id: "z1", name: "example.com" }] } };
      if (url.includes("/access/apps")) return { body: { success: true, result: [] } };
      return undefined;
    });
    const r = await cloudflareAccountConnector.collect({ secret: "cf-token-value", accountId: "acct" }, NOW);
    expect(r.facts.zones![0]!.llmOperationCount).toBe(0);
    expect(r.facts.zones![0]!.llmOperations).toEqual([]);
  });
});
