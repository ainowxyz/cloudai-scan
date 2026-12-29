import type { FactsFor, Provider } from "@cloudaisecurity/checks";

export interface Credentials {
  /** The secret: an OpenAI admin key, an Anthropic admin key, or a Cloudflare API token. */
  secret: string;
  /** Cloudflare only. */
  accountId?: string;
}

export interface VerifyResult {
  ok: boolean;
  /** Human-readable capabilities confirmed (used to show coverage in the UI). */
  permissions: string[];
  /**
   * Set when ok is false. "refused": asking again with the same input will not help. Either the provider answered that
   * this credential will not do, or nothing was sent because the Cloudflare account ID is missing or the credential
   * cannot be put in a request; `error` says what to change. "unavailable": the provider did not give a usable answer
   * (no response, 429, 5xx), which says nothing about the credential.
   */
  reason?: "refused" | "unavailable";
  /** Hint shown when ok is false. Never includes the secret. */
  error?: string;
}

export interface CollectResult<P extends Provider> {
  facts: FactsFor<P>;
  /** Endpoints that failed, with status codes. Facts those endpoints feed stay undefined => checks report `unverifiable`. */
  errors: { endpoint: string; status: number; message: string }[];
  /** Endpoints called, for provenance. A sign-in that succeeded is not one: it reads nothing from the account. */
  endpoints: string[];
}

/**
 * true when every request of a collection failed: the credential was accepted but read nothing.
 * Such a run must not be reported as a successful read of the account.
 */
export function readNothing(result: { errors: { endpoint: string }[]; endpoints: string[] }): boolean {
  if (result.endpoints.length === 0) return false;
  const failed = new Set(result.errors.map((e) => e.endpoint));
  return result.endpoints.every((e) => failed.has(e));
}

export interface CredentialGuide {
  /** The credential type, in the provider's words. */
  label: string;
  docsUrl: string;
  /**
   * true: the provider can restrict this credential to read-only, and the scope below does so.
   * false: the credential may have write access; it is only used read-only by this code. See `readOnlyOption`.
   */
  readOnlyByProvider: boolean;
  /**
   * Set when the provider lets this credential be created read-only, but does not require it: the name of the option
   * to choose, in the provider's words. A credential created without it keeps write access, so `readOnlyByProvider`
   * stays false: nothing here can tell which kind was pasted.
   */
  readOnlyOption?: string;
  /** The scope to grant, or what the credential can do when it cannot be restricted. */
  scope: string;
  /** What this code does with it. */
  use: string;
}

export interface Connector<P extends Provider> {
  provider: P;
  /** What the customer must create, shown wherever a credential is asked for. */
  credentialGuide: CredentialGuide;
  verify(creds: Credentials): Promise<VerifyResult>;
  collect(creds: Credentials, now?: Date): Promise<CollectResult<P>>;
}

export class ProviderHttpError extends Error {
  endpoint: string;
  status: number;
  /** How long the provider asked us to wait (Retry-After), when it did. */
  retryAfterMs?: number;
  constructor(endpoint: string, status: number, message: string, retryAfterMs?: number) {
    super(message);
    this.endpoint = endpoint;
    this.status = status;
    this.retryAfterMs = retryAfterMs;
  }
}

/** The credential has a character that no request header can carry, so nothing was sent. */
export class UnsendableCredentialError extends TypeError {
  constructor() {
    super("The credential has a character that cannot be sent in a request header. Copy it again, as one line.");
  }
}

/** Client errors that say "not now" instead of "not with this credential". */
const TRY_LATER = new Set([408, 425, 429]);

/**
 * What a failed verify request says about the credential. Only a client error is the provider's answer about it; a
 * timeout, a network error, rate limiting or a server error is not, and must not be shown as a rejected credential.
 * `refusedHint` gives the advice for a refusal with that status; without one, the status is reported.
 */
export function verifyFailure(providerName: string, err: unknown, refusedHint: (status: number) => string | undefined): VerifyResult {
  if (err instanceof UnsendableCredentialError) return { ok: false, permissions: [], reason: "refused", error: err.message };
  const status = err instanceof ProviderHttpError ? err.status : 0;
  if (status >= 400 && status < 500 && !TRY_LATER.has(status))
    return { ok: false, permissions: [], reason: "refused", error: refusedHint(status) ?? `${providerName} returned ${status}.` };
  return { ok: false, permissions: [], reason: "unavailable", error: `${providerName} could not check this credential just now (${status ? `it returned ${status}` : "no usable response"}). Try again in a few minutes.` };
}

/**
 * The only requests this package can send. Everything is a GET to one of five provider API hosts
 * (OpenAI, Anthropic, Cloudflare, Azure Resource Manager, and AWS Bedrock control plane
 * `bedrock.<region>.amazonaws.com`), plus two restricted POSTs: Cloudflare's read-only GraphQL
 * analytics query and Microsoft Entra ID's client_credentials token exchange for
 * management.azure.com. A request outside this list throws before it leaves, so "used read-only" is
 * enforced here, not just promised.
 */
const ALLOWED: { host?: string; hostPattern?: RegExp; method: "GET" | "POST"; path: RegExp }[] = [
  { host: "api.openai.com", method: "GET", path: /^\/v1\/organization\// },
  { host: "api.anthropic.com", method: "GET", path: /^\/v1\/organizations\// },
  { host: "api.cloudflare.com", method: "GET", path: /^\/client\/v4\/(accounts|zones|user\/tokens\/verify)(\/|\?|$)/ },
  { host: "api.cloudflare.com", method: "POST", path: /^\/client\/v4\/graphql$/ },
  {
    host: "management.azure.com",
    method: "GET",
    path: /^\/subscriptions\/[0-9a-f-]{36}(?:\/resourceGroups\/[^/?#]+)?\/providers\/Microsoft\.CognitiveServices\/accounts(?:\/[^/?#]+(?:\/(?:deployments|raiPolicies|providers\/Microsoft\.Insights\/diagnosticSettings))?)?$/i,
  },
  {
    host: "login.microsoftonline.com",
    method: "POST",
    path: /^\/[0-9a-f-]{36}\/oauth2\/v2\.0\/token$/i,
  },
  {
    hostPattern: /^bedrock\.[a-z]{2}(?:-[a-z]+)+-\d+\.amazonaws\.com$/,
    method: "GET",
    path: /^\/(logging\/modelinvocations|guardrails(?:\/[^/?#]+)?|custom-models(?:\/[^/?#]+)?|model-customization-jobs(?:\/[^/?#]+)?|inference-profiles|provisioned-model-throughputs)$/,
  },
];

export function assertReadOnly(url: string, method = "GET"): void {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new Error("Blocked request: not a valid URL.");
  }
  const m = method.toUpperCase();
  const ok =
    u.protocol === "https:" &&
    ALLOWED.some((a) => (a.host ? a.host === u.hostname : Boolean(a.hostPattern?.test(u.hostname))) && a.method === m && a.path.test(u.pathname));
  if (!ok) throw new Error(`Blocked request: ${m} ${u.hostname}${u.pathname} is not on the read-only allow-list.`);
  if (m === "POST" && (u.hostname === "api.cloudflare.com" || u.hostname === "login.microsoftonline.com") && u.search !== "") {
    throw new Error("Blocked request: unexpected query string.");
  }
}

/** A GraphQL body is only sent if it is a query; mutations are refused. */
function assertQueryOnly(body: unknown): void {
  const text = typeof body === "string" ? body : "";
  let query = "";
  try {
    query = String((JSON.parse(text) as { query?: unknown }).query ?? "");
  } catch {
    throw new Error("Blocked request: unreadable GraphQL body.");
  }
  if (!/^\s*query\b/.test(query) || /\bmutation\b/.test(query)) throw new Error("Blocked request: only GraphQL queries are allowed.");
}

/** An Entra ID token request may only use client_credentials for management.azure.com. */
function assertAzureTokenOnly(body: unknown): void {
  const text = typeof body === "string" ? body : "";
  const params = new URLSearchParams(text);
  if (params.get("grant_type") !== "client_credentials" || params.get("scope") !== "https://management.azure.com/.default") {
    throw new Error("Blocked request: only Azure Resource Manager client_credentials token requests are allowed.");
  }
}

const SECRET_SHAPES = /\b(sk-[A-Za-z0-9_*.-]{6,}|sk-ant-[A-Za-z0-9_*.-]{6,}|Bearer\s+[A-Za-z0-9._~+/-]{8,}=*|(?:AKIA|ASIA)[A-Z0-9]{16}|Signature=[a-f0-9]{32,})/g;

/** Removes the given secrets, and anything that looks like a credential, from text that will be stored or shown. */
export function redact(text: string, ...secrets: (string | undefined)[]): string {
  let out = text;
  // The given ones first: replacing by shape could cut into one of them, and the rest of it would then stay.
  for (const secret of secrets) if (secret && secret.length >= 6) out = out.split(secret).join("[redacted]");
  return out.replace(SECRET_SHAPES, "[redacted]");
}

/** The request headers that carry a credential. */
const CREDENTIAL_HEADERS = ["authorization", "x-api-key", "x-amz-security-token"];

/** A character fetch refuses to send in a header value. `Headers` itself takes most control characters. */
const UNSENDABLE = /[^\t\x20-\x7e\x80-\xff]/;

/** The most of an answer, and of an error answer, that is read. */
const MAX_RESPONSE_BYTES = 10 * 1024 * 1024;
const MAX_ERROR_BYTES = 64 * 1024;

/** The body as text, or undefined once it runs past `maxBytes`. The rest is then not read. */
async function readCapped(res: Response, maxBytes: number): Promise<string | undefined> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let text = "";
  let bytes = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return text + decoder.decode();
    bytes += value.byteLength;
    if (bytes > maxBytes) {
      void reader.cancel().catch(() => {});
      return undefined;
    }
    text += decoder.decode(value, { stream: true });
  }
}

/** How long one try of a request may take, from sending it to the end of its body. */
export const REQUEST_TIMEOUT_MS = 30_000;

/** The waits before a request that failed for a passing reason is sent again: two more tries at most. */
const RETRY_DELAYS_MS = [1_000, 2_000];
/** A provider that asks for a longer wait than this is not waited for. */
const MAX_RETRY_AFTER_MS = 30_000;

/**
 * The time one collection may spend on sending requests again, waits and repeated tries together. Without it the run
 * grows with every request that fails. A repeat gets only what is left of it. Once used up, a failure is reported as
 * it is.
 */
export const RETRY_BUDGET_MS = 30_000;

/** What is left of RETRY_BUDGET_MS. Each collection makes its own and passes it to all of its requests. */
export interface RetryBudget {
  leftMs: number;
}

export function retryBudget(): RetryBudget {
  return { leftMs: RETRY_BUDGET_MS };
}

/** Retry-After, given in seconds or as an HTTP date. */
function retryAfterMs(value: string | null): number | undefined {
  if (!value) return undefined;
  const seconds = Number(value);
  const ms = Number.isFinite(seconds) ? seconds * 1000 : Date.parse(value) - Date.now();
  return Number.isNaN(ms) ? undefined : Math.max(0, ms);
}

/** How long to wait before sending a request again, or undefined when its failure is to be reported as it is. */
function retryDelay(err: unknown, attempt: number): number | undefined {
  const backoff = RETRY_DELAYS_MS[attempt];
  if (backoff === undefined) return undefined;
  // No HTTP answer: the connection failed or broke off (a TypeError in Node, a plain Error in Workers). A body that
  // is not JSON did arrive, so it is not asked for again.
  if (!(err instanceof ProviderHttpError)) return err instanceof SyntaxError ? undefined : backoff;
  // Status 0 is our own deadline. A request that hangs gets one more try only: each one costs the whole deadline.
  if (err.status === 0) return attempt === 0 ? backoff : undefined;
  if (!TRY_LATER.has(err.status) && err.status < 500) return undefined;
  const asked = err.retryAfterMs ?? 0;
  return asked > MAX_RETRY_AFTER_MS ? undefined : Math.max(backoff, asked);
}

/** Resolves after `ms`, or at once when the caller cancels. */
function pause(ms: number, signal?: AbortSignal | null): Promise<void> {
  return new Promise((resolve) => {
    const done = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal?.addEventListener("abort", done, { once: true });
  });
}

/**
 * fetch wrapper: JSON in/out, allow-listed and read-only, never logs headers, maps non-2xx to ProviderHttpError with redacted text.
 * The response and its body must both arrive within `timeoutMs`. A rate limit, a server error, a broken connection or
 * a timeout is tried again after a short wait (see retryDelay), within `init.budget` when one is given; what still fails
 * is an unreadable endpoint like any other. `init.secrets` names credentials sent in the body, to be removed from error
 * text like those in the headers.
 */
export async function getJson<T>(url: string, headers: Record<string, string>, init?: RequestInit & { budget?: RetryBudget; secrets?: string[] }, timeoutMs = REQUEST_TIMEOUT_MS): Promise<T> {
  const { budget, secrets: bodySecrets = [], ...options } = init ?? {};
  const method = (init?.method ?? "GET").toUpperCase();
  assertReadOnly(url, method);
  if (method === "POST") {
    const host = new URL(url).hostname;
    if (host === "login.microsoftonline.com") assertAzureTokenOnly(init?.body);
    else assertQueryOnly(init?.body);
  }
  // Exactly what is sent: `init.headers` go over `headers`, whatever the case of a name. A credential that cannot go in
  // a header is not a broken connection, so it fails here, once. The runtime's own message can repeat the whole value,
  // so it is not passed on.
  const sent: Record<string, string> = {};
  try {
    const merged = new Headers({ accept: "application/json", ...headers });
    new Headers(init?.headers).forEach((value, name) => merged.set(name, value));
    merged.forEach((value, name) => (sent[name] = value));
  } catch {
    throw new UnsendableCredentialError();
  }
  // Left to fetch, this would look like a broken connection and be tried again.
  if (Object.values(sent).some((value) => UNSENDABLE.test(value))) throw new UnsendableCredentialError();
  const secrets = [...CREDENTIAL_HEADERS.map((name) => sent[name]?.replace(/^Bearer\s+/i, "")), ...bodySecrets];
  const endpoint = redact(url.split("?")[0]!, ...secrets);
  const send = async (limitMs: number): Promise<T> => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    // The race settles even when fetch or the body ignores the abort signal.
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(new ProviderHttpError(endpoint, 0, `No complete response within ${limitMs / 1000} seconds.`));
      }, limitMs);
    });
    // The caller's signal still cancels, whether it was aborted before this call or later.
    if (init?.signal?.aborted) controller.abort(init.signal.reason);
    else init?.signal?.addEventListener("abort", () => controller.abort(init.signal?.reason), { once: true });
    const request = async (): Promise<T> => {
      const res = await fetch(url, { ...options, method, signal: controller.signal, redirect: "manual", headers: sent });
      if (!res.ok) {
        let msg = res.statusText;
        try {
          const body = JSON.parse((await readCapped(res, MAX_ERROR_BYTES)) ?? "") as any;
          msg = body?.error?.message ?? body?.errors?.[0]?.message ?? body?.message ?? msg;
        } catch {
          /* ignore */
        }
        throw new ProviderHttpError(endpoint, res.status, redact(String(msg), ...secrets).slice(0, 300), retryAfterMs(res.headers.get("retry-after")));
      }
      const text = await readCapped(res, MAX_RESPONSE_BYTES);
      if (text === undefined) throw new ProviderHttpError(endpoint, res.status, `The response is larger than ${MAX_RESPONSE_BYTES / 1024 / 1024} MiB, so it was not read.`);
      try {
        return JSON.parse(text) as T;
      } catch {
        // The parser's message quotes the answer, which can carry a credential. Still a SyntaxError: retryDelay does not
        // ask again for one.
        throw new SyntaxError("The response was not valid JSON.");
      }
    };
    try {
      return await Promise.race([request(), deadline]);
    } finally {
      clearTimeout(timer);
    }
  };
  // A repeat gets no longer than what is left of the budget. When that cuts it off, the failure before it is reported:
  // the shortened try says nothing about the provider.
  const sendAgain = async (earlier: unknown): Promise<T> => {
    // A request running beside this one can use up a shared budget while this one waits.
    if (budget && budget.leftMs <= 0) throw earlier;
    const limitMs = budget ? Math.min(timeoutMs, budget.leftMs) : timeoutMs;
    const started = Date.now();
    try {
      return await send(limitMs);
    } catch (e) {
      throw limitMs < timeoutMs && e instanceof ProviderHttpError && e.status === 0 ? earlier : e;
    } finally {
      if (budget) budget.leftMs -= Date.now() - started;
    }
  };
  let earlier: unknown;
  for (let attempt = 0; ; attempt++) {
    try {
      return await (attempt === 0 ? send(timeoutMs) : sendAgain(earlier));
    } catch (e) {
      const wait = init?.signal?.aborted ? undefined : retryDelay(e, attempt);
      // A wait that would use all that is left leaves no time to send the request, so it is not started.
      if (wait === undefined || (budget && wait >= budget.leftMs)) throw e;
      if (budget) budget.leftMs -= wait;
      await pause(wait, init?.signal);
      if (init?.signal?.aborted) throw e;
      earlier = e;
    }
  }
}

/** A list endpoint had more items than this code reads. Returning the part read would look like the whole list. */
export function incompleteList(what: string): Error {
  return new Error(`${what} has more items than this scan reads; the list was not read rather than read in part.`);
}

/**
 * Every page of a Cloudflare v4 list endpoint (page / per_page pagination). One page is not the whole list:
 * stopping early would evaluate rules on part of the account. Stops at the last page. If more pages remain after
 * `maxPages`, or a page comes back empty before the last, it throws instead of returning part of the list.
 */
export async function cloudflareListAll<T>(url: string, headers: Record<string, string>, perPage = 50, maxPages = 20, budget?: RetryBudget): Promise<T[]> {
  const out: T[] = [];
  for (let page = 1; page <= maxPages; page++) {
    const res = await getJson<{ result?: T[]; result_info?: { total_pages?: number; total_count?: number } }>(`${url}${url.includes("?") ? "&" : "?"}page=${page}&per_page=${perPage}`, headers, { budget });
    const items = res.result ?? [];
    out.push(...items);
    const info = res.result_info;
    const last = info?.total_pages !== undefined ? page >= info.total_pages : info?.total_count !== undefined ? out.length >= info.total_count : items.length < perPage;
    if (last) return out;
    if (items.length === 0) break;
  }
  throw incompleteList(url.replace(/^https:\/\/api\.cloudflare\.com\/client\/v4/, "").split("?")[0]!);
}

export function isoFromUnix(seconds: number | null | undefined): string | null {
  return seconds ? new Date(seconds * 1000).toISOString() : null;
}

export function daysAgoUnix(days: number, now: Date): number {
  return Math.floor((now.getTime() - days * 86_400_000) / 1000);
}
