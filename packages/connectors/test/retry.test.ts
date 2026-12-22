import { runChecks } from "@cloudaisecurity/checks";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { getJson, openaiConnector } from "../src/index.js";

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
  const settled = pending.catch((e: Error) => e);
  await vi.runAllTimersAsync();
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

  // Such a value fails the same way every time, and the runtime's own message can repeat the whole of it.
  it.each(["sk-admin-\u20ac-test", "sk-admin-line\nbreak"])("is not sent at all when the key cannot go in a header (%j)", async (key) => {
    let sent = 0;
    vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
      sent++;
      new Headers(init.headers);
      return ok();
    });
    const err = await settle(getJson(URL_USERS, { authorization: `Bearer ${key}` }));
    expect(err).toBeInstanceOf(TypeError);
    expect((err as Error).message).not.toContain("sk-admin");
    expect(sent).toBe(0);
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
