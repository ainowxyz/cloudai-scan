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
   * this credential will not do, or the Cloudflare account ID is missing, in which case nothing was sent; `error` says
   * what to change. "unavailable": the provider did not give a usable answer (no response, 429, 5xx), which says nothing
   * about the credential.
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
  constructor(endpoint: string, status: number, message: string) {
    super(message);
    this.endpoint = endpoint;
    this.status = status;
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

/** Removes anything that looks like a credential from text that will be stored or shown. */
export function redact(text: string, secret?: string): string {
  let out = text;
  if (secret && secret.length >= 6) out = out.split(secret).join("[redacted]");
  return out.replace(SECRET_SHAPES, "[redacted]");
}

/** How long one request may take, from sending it to the end of its body. */
export const REQUEST_TIMEOUT_MS = 30_000;

/**
 * fetch wrapper: JSON in/out, allow-listed and read-only, never logs headers, maps non-2xx to ProviderHttpError with redacted text.
 * The response and its body must both arrive within `timeoutMs`; a request that takes longer fails like any other unreadable endpoint.
 */
export async function getJson<T>(url: string, headers: Record<string, string>, init?: RequestInit, timeoutMs = REQUEST_TIMEOUT_MS): Promise<T> {
  const method = (init?.method ?? "GET").toUpperCase();
  assertReadOnly(url, method);
  if (method === "POST") {
    const host = new URL(url).hostname;
    if (host === "login.microsoftonline.com") assertAzureTokenOnly(init?.body);
    else assertQueryOnly(init?.body);
  }
  const secret = (headers.authorization ?? headers["x-api-key"] ?? "").replace(/^Bearer\s+/i, "");
  const endpoint = redact(url.split("?")[0]!, secret);
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  // The race settles even when fetch or the body ignores the abort signal.
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new ProviderHttpError(endpoint, 0, `No complete response within ${timeoutMs / 1000} seconds.`));
    }, timeoutMs);
  });
  // The caller's signal still cancels, whether it was aborted before this call or later.
  if (init?.signal?.aborted) controller.abort(init.signal.reason);
  else init?.signal?.addEventListener("abort", () => controller.abort(init.signal?.reason), { once: true });
  const request = async (): Promise<T> => {
    const res = await fetch(url, { ...init, method, signal: controller.signal, redirect: "manual", headers: { accept: "application/json", ...headers, ...(init?.headers as Record<string, string> | undefined) } });
    if (!res.ok) {
      let msg = res.statusText;
      try {
        const body = (await res.json()) as any;
        msg = body?.error?.message ?? body?.errors?.[0]?.message ?? body?.message ?? msg;
      } catch {
        /* ignore */
      }
      throw new ProviderHttpError(endpoint, res.status, redact(String(msg), secret).slice(0, 300));
    }
    return (await res.json()) as T;
  };
  try {
    return await Promise.race([request(), deadline]);
  } finally {
    clearTimeout(timer);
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
export async function cloudflareListAll<T>(url: string, headers: Record<string, string>, perPage = 50, maxPages = 20): Promise<T[]> {
  const out: T[] = [];
  for (let page = 1; page <= maxPages; page++) {
    const res = await getJson<{ result?: T[]; result_info?: { total_pages?: number; total_count?: number } }>(`${url}${url.includes("?") ? "&" : "?"}page=${page}&per_page=${perPage}`, headers);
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
