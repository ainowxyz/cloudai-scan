import { runChecks } from "@cloudaisecurity/checks";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  anthropicConnector,
  awsBedrockConnector,
  azureOpenAIConnector,
  cloudflareAccountConnector,
  cloudflareAiGatewayConnector,
  type Credentials,
  getJson,
  openaiConnector,
  retryBudget,
  type RetryBudget,
  UnsendableCredentialError,
} from "../src/index.js";

const NOW = new Date("2026-11-03T00:00:00Z");
const URL_USERS = "https://api.openai.com/v1/organization/users";

beforeEach(() => vi.useFakeTimers({ now: NOW }));
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

type Answer = Response | Error | "hang";

const ok = () => new Response("{}", { status: 200 });
const failed = (status: number, headers?: Record<string, string>) => new Response(JSON.stringify({ error: { message: `status ${status}` } }), { status, headers });

/** Gives each of `answers` in turn, then 200. Returns the seconds after the start at which each request was sent. */
function answerInTurn(...answers: Answer[]) {
  const sent: number[] = [];
  vi.stubGlobal("fetch", async () => {
    sent.push((Date.now() - NOW.getTime()) / 1000);
    const answer = answers[sent.length - 1] ?? ok();
    if (answer === "hang") return new Promise<Response>(() => {});
    if (answer instanceof Error) throw answer;
    return answer;
  });
  return sent;
}

/** Runs every wait to its end, and returns the error instead of throwing it. */
async function settle<T>(pending: Promise<T>): Promise<T | Error> {
  let done = false;
  const settled = pending.catch((e: Error) => e).finally(() => (done = true));
  // One timer at a time: request signing is real asynchronous work, so the next timer may not be set yet.
  while (!done) await vi.advanceTimersToNextTimerAsync();
  return settled;
}

describe("a request that fails for a passing reason", () => {
  it.each([408, 425, 429, 500, 502, 503, 529])("is sent again after %i", async (status) => {
    const sent = answerInTurn(failed(status));
    expect(await settle(getJson(URL_USERS, {}))).toEqual({});
    expect(sent).toEqual([0, 1]);
  });

  // Node reports a lost connection as a TypeError, Cloudflare Workers as a plain Error.
  it.each([new TypeError("fetch failed"), new Error("Network connection lost.")])("is sent again after a broken connection (%s)", async (lost) => {
    const sent = answerInTurn(lost);
    expect(await settle(getJson(URL_USERS, {}))).toEqual({});
    expect(sent).toEqual([0, 1]);
  });

  it("is not sent again when the answer arrived but is not JSON", async () => {
    const sent = answerInTurn(new Response("<html>gateway</html>", { status: 200 }));
    expect(await settle(getJson(URL_USERS, {}))).toBeInstanceOf(SyntaxError);
    expect(sent).toEqual([0]);
  });

  it("is given up after three tries, with the last answer", async () => {
    const sent = answerInTurn(failed(503), failed(502), failed(500), ok());
    expect(await settle(getJson(URL_USERS, {}))).toMatchObject({ status: 500, message: "status 500" });
    expect(sent).toEqual([0, 1, 3]);
  });

  it("is sent only once more after a timeout, so a hanging endpoint costs two deadlines at most", async () => {
    const sent = answerInTurn("hang", "hang", ok());
    expect(await settle(getJson(URL_USERS, {}))).toMatchObject({ status: 0, message: "No complete response within 30 seconds." });
    expect(sent).toEqual([0, 31]);
  });

  it.each([
    ["in seconds", "7"],
    ["as a date", new Date(NOW.getTime() + 7000).toUTCString()],
  ])("waits as long as Retry-After asks, %s", async (_how, value) => {
    const sent = answerInTurn(failed(429, { "retry-after": value }));
    expect(await settle(getJson(URL_USERS, {}))).toEqual({});
    expect(sent).toEqual([0, 7]);
  });

  it("is not sent again when Retry-After asks for more than 30 seconds", async () => {
    const sent = answerInTurn(failed(429, { "retry-after": "31" }));
    expect(await settle(getJson(URL_USERS, {}))).toMatchObject({ status: 429 });
    expect(sent).toEqual([0]);
  });

  it.each([400, 401, 403, 404])("is not sent again after %i, which will not change", async (status) => {
    const sent = answerInTurn(failed(status));
    expect(await settle(getJson(URL_USERS, {}))).toMatchObject({ status });
    expect(sent).toEqual([0]);
  });

  // Such a value fails the same way every time, and the runtime's own message can repeat the whole of it. `Headers`
  // cannot hold the first two. It takes the other three, and fetch then refuses to send them.
  it.each(["sk-admin-\u20ac-test", "sk-admin-line\nbreak", "sk-admin-soft\x0bbreak", "sk-admin-\x1b[0m", "sk-admin-del\x7f"])("is not sent at all when the key cannot go in a header (%j)", async (key) => {
    const sent = answerInTurn();
    const err = await settle(getJson(URL_USERS, { authorization: `Bearer ${key}` }));
    expect(err).toBeInstanceOf(UnsendableCredentialError);
    expect((err as Error).message).not.toContain("sk-admin");
    expect(sent).toEqual([]);
  });

  // `init.headers` go over the `headers` argument, so a key can arrive that way too.
  it.each(["sk-admin-line\nbreak", "sk-admin-soft\x0bbreak"])("is not sent at all when a key in init.headers cannot go in a header (%j)", async (key) => {
    const sent = answerInTurn();
    const err = await settle(getJson(URL_USERS, {}, { headers: { authorization: `Bearer ${key}` } }));
    expect(err).toBeInstanceOf(UnsendableCredentialError);
    expect((err as Error).message).not.toContain("sk-admin");
    expect(sent).toEqual([]);
  });

  // A provider's message can repeat what it was sent. The stand-in here repeats every header but `accept`, without the
  // word "Bearer", so that only the key itself can give it away.
  it.each<[string, Record<string, string>, HeadersInit, string]>([
    ["in init.headers", {}, { authorization: "Bearer plain-token-one" }, "got [redacted]"],
    ["in init.headers, capitalised", {}, { Authorization: "Bearer plain-token-one" }, "got [redacted]"],
    ["in init.headers as x-api-key", {}, { "x-api-key": "plain-token-one" }, "got [redacted]"],
    ["in init.headers, a Headers", {}, new Headers({ authorization: "Bearer plain-token-one" }), "got [redacted]"],
    ["in init.headers, a list of pairs", {}, [["authorization", "Bearer plain-token-one"]], "got [redacted]"],
    ["as x-api-key, with authorization in init.headers", { "x-api-key": "plain-token-one" }, { authorization: "Bearer plain-token-two" }, "got [redacted] and [redacted]"],
    ["as authorization, with x-api-key in init.headers", { authorization: "Bearer plain-token-one" }, { "x-api-key": "plain-token-two" }, "got [redacted] and [redacted]"],
    // One header, so the one in init.headers replaces the other instead of being added to it.
    ["twice, in names that differ in case", { authorization: "Bearer plain-token-one" }, { Authorization: "Bearer plain-token-two" }, "got [redacted]"],
    ["as an AWS session token", { authorization: "AWS4-HMAC-SHA256 plain-signature", "x-amz-security-token": "plain-token-one" }, {}, "got [redacted] and [redacted]"],
  ])("takes every key that was sent out of the provider's message: one given %s", async (_how, headers, initHeaders, message) => {
    vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
      const got: string[] = [];
      new Headers(init.headers).forEach((value, name) => name === "accept" || got.push(value.replaceAll("Bearer ", "")));
      return new Response(JSON.stringify({ error: { message: `got ${got.join(" and ")}` } }), { status: 401 });
    });
    const err = await settle(getJson(URL_USERS, headers, { headers: initHeaders }));
    expect(err).toMatchObject({ status: 401, message });
  });

  it.each(["sk-admin-line\nbreak", "sk-admin-soft\x0bbreak"])("is refused, not called unavailable, when a credential check cannot send the key (%j)", async (secret) => {
    const sent = answerInTurn();
    const result = await settle(openaiConnector.verify({ secret }));
    expect(result).toMatchObject({ ok: false, reason: "refused", error: expect.stringContaining("cannot be sent") });
    expect(JSON.stringify(result)).not.toContain("sk-admin");
    expect(sent).toEqual([]);
  });

  it("gives a repeat only what is left of the time for sending again, and reports the failure before it", async () => {
    const sent = answerInTurn(failed(429, { "retry-after": "20" }), "hang");
    const budget = retryBudget();
    expect(await settle(getJson(URL_USERS, {}, { budget }))).toMatchObject({ status: 429, message: "status 429" });
    expect(sent).toEqual([0, 20]);
    expect(Date.now() - NOW.getTime()).toBe(30_000);
    expect(budget.leftMs).toBe(0);
  });

  it("does not wait when the wait would leave no time to send again", async () => {
    const sent = answerInTurn(failed(429, { "retry-after": "30" }), "hang");
    expect(await settle(getJson(URL_USERS, {}, { budget: retryBudget() }))).toMatchObject({ status: 429 });
    expect(Date.now() - NOW.getTime()).toBe(0);
    expect(sent).toEqual([0]);
  });

  // Requests that share a budget can run side by side: one repeat may use up the time while another still waits.
  it("does not send again once a request running beside it has used up the time", async () => {
    const sent = answerInTurn(failed(429), failed(429, { "retry-after": "5" }), "hang");
    const budget: RetryBudget = { leftMs: 8000 };
    const both = await settle(Promise.allSettled([getJson(URL_USERS, {}, { budget }), getJson(URL_USERS, {}, { budget })]));
    expect(both).toMatchObject([{ reason: { status: 429 } }, { reason: { status: 429 } }]);
    expect(sent).toEqual([0, 0, 1]);
  });

  it("stops waiting when the caller cancels", async () => {
    const sent = answerInTurn(failed(429, { "retry-after": "20" }));
    const controller = new AbortController();
    const pending = getJson(URL_USERS, {}, { signal: controller.signal }).catch((e: Error) => e);
    await vi.advanceTimersByTimeAsync(2000);
    controller.abort();
    expect(await pending).toMatchObject({ status: 429 });
    expect(sent).toEqual([0]);
  });

  it("does not turn one rate limit during a collection into a setting that could not be read", async () => {
    let auditCalls = 0;
    vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
      const url = String(input);
      if (!url.includes("/audit_logs")) return new Response(JSON.stringify({ data: [], has_more: false }), { status: 200 });
      return ++auditCalls === 1 ? failed(429) : new Response(JSON.stringify({ data: [{ effective_at: 1762000000 }] }), { status: 200 });
    });
    const r = await settle(openaiConnector.collect({ secret: "sk-admin-test" }, NOW));
    if (r instanceof Error) throw r;
    expect(r.errors).toEqual([]);
    expect(r.facts.auditLogEvents).toBe(1);
    expect(runChecks("openai", r.facts).find((x) => x.id === "OAI-001")?.status).toBe("pass");
  });
});

describe("a whole collection against a provider that keeps failing", () => {
  const seconds = () => (Date.now() - NOW.getTime()) / 1000;
  const list = (data: unknown[]) => new Response(JSON.stringify({ data, has_more: false }), { status: 200 });
  const projects = (count: number) => list(Array.from({ length: count }, (_, i) => ({ id: `proj_${i}`, name: `p${i}`, status: "active" })));

  it("adds no more than the time for sending again when nothing answers", async () => {
    vi.stubGlobal("fetch", () => new Promise<Response>(() => {}));
    const r = await settle(openaiConnector.collect({ secret: "sk-admin-test" }, NOW));
    if (r instanceof Error) throw r;
    expect(r.errors).toHaveLength(8);
    // Eight requests of 30 seconds each, and 30 seconds to send the first of them again: 1 of waiting, 29 for the repeat.
    expect(seconds()).toBe(270);
    expect(r.errors[0]).toMatchObject({ status: 0, message: "No complete response within 30 seconds." });
  });

  it.each([
    [20, undefined, 30],
    [5, "20", 20],
  ])("stops sending again once its time for that is used, with %i projects and Retry-After %s", async (count, retryAfter, atMost) => {
    vi.stubGlobal("fetch", async (input: RequestInfo | URL) =>
      String(input).includes("/projects?") ? projects(count) : failed(429, retryAfter ? { "retry-after": retryAfter } : undefined),
    );
    const r = await settle(openaiConnector.collect({ secret: "sk-admin-test" }, NOW));
    if (r instanceof Error) throw r;
    expect(r.errors.length).toBeGreaterThan(count * 7);
    expect(seconds()).toBeLessThanOrEqual(atMost);
  });

  // These three are single requests, not lists. Each project's must draw on the collection's time too.
  it.each(["spend_limit", "data_retention", "model_permissions"])("takes the repeats of a project's %s from the same time", async (setting) => {
    vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/projects?")) return projects(2);
      return url.includes("/projects/") && url.endsWith(`/${setting}`) ? failed(429, { "retry-after": "20" }) : list([]);
    });
    const r = await settle(openaiConnector.collect({ secret: "sk-admin-test" }, NOW));
    if (r instanceof Error) throw r;
    expect(r.errors.map((e) => e.endpoint)).toEqual([`GET /projects/proj_0/${setting}`, `GET /projects/proj_1/${setting}`]);
    // One wait of 20 seconds fits in that time. With a count of its own, each project would wait twice.
    expect(seconds()).toBe(20);
  });

  const UUID = "11111111-1111-1111-1111-111111111111";
  const cf = (result: unknown) => new Response(JSON.stringify({ result }), { status: 200 });

  // Each connector gets the lists that lead to further requests; everything else asks it to wait 20 seconds. The time
  // allowed covers one such wait, so a request that keeps its own count shows up.
  it.each<[string, { collect(c: Credentials, now: Date): Promise<{ errors: unknown[] }> }, Credentials, (url: string) => Response | undefined]>([
    ["OpenAI", openaiConnector, { secret: "sk-admin-test" }, (url) => (url.includes("/projects?") ? projects(2) : undefined)],
    ["Anthropic", anthropicConnector, { secret: "sk-ant-admin-test" }, () => undefined],
    [
      "Cloudflare account",
      cloudflareAccountConnector,
      { secret: "token", accountId: "acct" },
      (url) => {
        if (url.endsWith("/workers/scripts")) return cf([{ id: "w1" }, { id: "w2" }]);
        if (url.includes("/zones?")) return cf([{ id: "z1", name: "example.com" }, { id: "z2", name: "example.org" }]);
        if (url.includes("/labels/managed/cf-llm")) return cf({ mapped_resources: { operations: 1 } });
        return undefined;
      },
    ],
    ["Cloudflare AI Gateway", cloudflareAiGatewayConnector, { secret: "token", accountId: "acct" }, (url) => (url.includes("/gateways?") ? cf([{ id: "g1" }, { id: "g2" }]) : undefined)],
    [
      "Azure OpenAI",
      azureOpenAIConnector,
      { secret: `${UUID}:client-secret`, accountId: `${UUID}/${UUID}` },
      (url) => {
        if (url.includes("/oauth2/")) return new Response(JSON.stringify({ access_token: "t" }), { status: 200 });
        if (url.includes("/accounts?")) return new Response(JSON.stringify({ value: ["a", "b"].map((name) => ({ id: `/subscriptions/${UUID}/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/${name}`, name, kind: "OpenAI" })) }), { status: 200 });
        return undefined;
      },
    ],
    [
      "AWS Bedrock",
      awsBedrockConnector,
      { secret: "AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", accountId: "us-east-1" },
      (url) => (url.endsWith("/guardrails") ? new Response(JSON.stringify({ guardrails: [{ id: "gr-1" }, { id: "gr-2" }] }), { status: 200 }) : undefined),
    ],
  ])("has one time for sending again across every request: %s", async (_name, connector, creds, answer) => {
    vi.stubGlobal("fetch", async (input: RequestInfo | URL) => answer(String(input)) ?? failed(429, { "retry-after": "20" }));
    const first = await settle(connector.collect(creds, NOW));
    if (first instanceof Error) throw first;
    expect(first.errors.length).toBeGreaterThan(1);
    expect(seconds()).toBe(20);
    // The next collection has its own.
    await settle(connector.collect(creds, NOW));
    expect(seconds()).toBe(40);
  });
});
