import type { OpenAIFacts, OpenAIProjectFact } from "@cloudaisecurity/checks";
import { daysAgoUnix, getJson, incompleteList, isoFromUnix, ProviderHttpError, retryBudget, type CollectResult, type Connector, type Credentials, type RetryBudget, type VerifyResult, verifyFailure } from "./types.js";

const BASE = "https://api.openai.com/v1/organization";

type Page<T> = { data: T[]; has_more?: boolean; last_id?: string };

/*
 * Bounds for a large organization, so that a collection ends and its facts stay small enough to store in one row.
 * What falls outside them is left unread, never kept in part (which would read as the whole), and one error per bound
 * says what was left out.
 */
/** Active projects whose settings are read, seven requests each. */
const MAX_PROJECTS_READ = 500;
/** No further project is started once the collection has run this long. */
const PROJECT_START_MS = 180_000;
const MAX_API_KEYS = 3000;
/** Different combinations of model and limits kept, across all projects. */
const MAX_RATE_LIMITS = 3000;

/** Every page, up to `maxPages` of 100. A list with more, or one that says it has more but gives no cursor, throws instead of returning part. */
async function listAll<T>(path: string, headers: Record<string, string>, budget: RetryBudget, maxPages = 10): Promise<T[]> {
  const out: T[] = [];
  let after: string | undefined;
  for (let i = 0; i < maxPages; i++) {
    const url = `${BASE}${path}${path.includes("?") ? "&" : "?"}limit=100${after ? `&after=${encodeURIComponent(after)}` : ""}`;
    const page = await getJson<Page<T>>(url, headers, { budget });
    out.push(...page.data);
    if (!page.has_more) return out;
    if (!page.last_id) break;
    after = page.last_id;
  }
  throw incompleteList(path.split("?")[0]!);
}

type UsageBucket = { results: { model?: string | null }[] };

/** The usage endpoints page by `next_page`. Throws like listAll when it stops before the end. */
async function listBuckets(path: string, headers: Record<string, string>, budget: RetryBudget, maxPages = 10): Promise<UsageBucket[]> {
  const out: UsageBucket[] = [];
  let page: string | null | undefined;
  for (let i = 0; i < maxPages; i++) {
    const res = await getJson<{ data?: UsageBucket[]; next_page?: string | null; has_more?: boolean }>(`${BASE}${path}${page ? `&page=${encodeURIComponent(page)}` : ""}`, headers, { budget });
    out.push(...(res.data ?? []));
    if (res.has_more === false || (!res.next_page && res.has_more !== true)) return out;
    if (!res.next_page) break;
    page = res.next_page;
  }
  throw incompleteList(path.split("?")[0]!);
}

export const openaiConnector: Connector<"openai"> = {
  provider: "openai",
  credentialGuide: {
    label: "OpenAI Admin API key",
    docsUrl: "https://platform.openai.com/settings/organization/admin-keys",
    readOnlyByProvider: false,
    readOnlyOption: "Read only",
    scope: "OpenAI admin keys cover the whole organization. Create this one with Permissions set to “Read only”. A key created with “All” could also create or delete projects, API keys and users.",
    use: "We send only GET requests to api.openai.com/v1/organization. Delete the key on the same page at any time.",
  },

  async verify(creds: Credentials): Promise<VerifyResult> {
    const headers = { authorization: `Bearer ${creds.secret}` };
    try {
      await getJson<Page<unknown>>(`${BASE}/projects?limit=1`, headers);
      return { ok: true, permissions: ["organization.projects:read", "organization.users:read", "organization.api_keys:read"] };
    } catch (e) {
      return verifyFailure("OpenAI", e, (status) => (status === 401 ? "Key rejected. Use an Admin API key created by an organization owner." : undefined));
    }
  },

  async collect(creds: Credentials, now = new Date()): Promise<CollectResult<"openai">> {
    const headers = { authorization: `Bearer ${creds.secret}` };
    const startedAt = Date.now();
    const errors: CollectResult<"openai">["errors"] = [];
    const endpoints: string[] = [];
    const budget = retryBudget();
    const attempt = async <T>(endpoint: string, fn: () => Promise<T>): Promise<T | undefined> => {
      endpoints.push(endpoint);
      try {
        return await fn();
      } catch (e) {
        errors.push({ endpoint, status: e instanceof ProviderHttpError ? e.status : 0, message: e instanceof Error ? e.message : String(e) });
        return undefined;
      }
    };

    /**
     * OpenAI answers 404 with "No … is configured" / "No … found" when a setting simply does not exist.
     * That is a readable answer ("none"), not a failed read, so it is returned as `none` and not recorded as an error.
     */
    const NONE = Symbol("none");
    const attemptOrNone = async <T>(endpoint: string, absent: RegExp, fn: () => Promise<T>): Promise<T | typeof NONE | undefined> => {
      endpoints.push(endpoint);
      try {
        return await fn();
      } catch (e) {
        if (e instanceof ProviderHttpError && e.status === 404 && absent.test(e.message)) return NONE;
        errors.push({ endpoint, status: e instanceof ProviderHttpError ? e.status : 0, message: e instanceof Error ? e.message : String(e) });
        return undefined;
      }
    };
    const NO_SPEND_LIMIT = /no (project|organization)?\s*spend limit/i;
    const NO_MODEL_PERMISSIONS = /no model permissions/i;
    const NO_SPEND_ALERTS = /no (project|organization)?\s*spend alerts?/i;

    const projectsRaw = await attempt("GET /projects", () => listAll<any>("/projects?include_archived=true", headers, budget));
    let projects: OpenAIProjectFact[] | undefined;
    if (projectsRaw) {
      projects = [];
      let active = 0;
      let read = 0;
      let keysKept = 0;
      let keysLeftOut = 0;
      let rateLimitsLeftOut = 0;
      const rateLimitsKept = new Set<string>();
      for (const p of projectsRaw) {
        const status = p.status === "archived" || p.archived_at ? "archived" : "active";
        const base = { id: String(p.id), name: String(p.name), status, createdAt: isoFromUnix(p.created_at) ?? now.toISOString() } as const;
        // Archived projects are listed for the record but not read further: their keys no longer work.
        if (status === "archived") {
          projects.push(base);
          continue;
        }
        active++;
        if (read >= MAX_PROJECTS_READ || Date.now() - startedAt >= PROJECT_START_MS) {
          projects.push(base);
          continue;
        }
        read++;
        const at = `/projects/${p.id}`;
        // At most four requests at once: a burst of all seven is more likely to be rate limited, which leaves a setting unread.
        const [keys, sas, rl, alerts] = await Promise.all([
          attempt(`GET ${at}/api_keys`, () => listAll<any>(`${at}/api_keys`, headers, budget)),
          attempt(`GET ${at}/service_accounts`, () => listAll<any>(`${at}/service_accounts`, headers, budget)),
          attempt(`GET ${at}/rate_limits`, () => listAll<any>(`${at}/rate_limits`, headers, budget)),
          attempt(`GET ${at}/spend_alerts`, () => listAll<any>(`${at}/spend_alerts`, headers, budget)),
        ]);
        const [limit, retention, perms] = await Promise.all([
          attemptOrNone(`GET ${at}/spend_limit`, NO_SPEND_LIMIT, () => getJson<{ threshold_amount?: number }>(`${BASE}${at}/spend_limit`, headers, { budget })),
          attempt(`GET ${at}/data_retention`, () => getJson<{ type?: string }>(`${BASE}${at}/data_retention`, headers, { budget })),
          attemptOrNone(`GET ${at}/model_permissions`, NO_MODEL_PERMISSIONS, () => getJson<{ mode?: string; model_ids?: unknown[] }>(`${BASE}${at}/model_permissions`, headers, { budget })),
        ]);
        const keysFit = keysKept + (keys?.length ?? 0) <= MAX_API_KEYS;
        if (keysFit) keysKept += keys?.length ?? 0;
        else keysLeftOut++;
        // The rules read each model's range of limits across projects, so repeating an entry already kept adds nothing.
        const newRateLimits = new Map<string, NonNullable<OpenAIProjectFact["rateLimits"]>[number]>();
        for (const r of rl ?? []) {
          const entry = {
            model: String(r.model),
            maxRequestsPer1Minute: typeof r.max_requests_per_1_minute === "number" ? r.max_requests_per_1_minute : undefined,
            maxTokensPer1Minute: typeof r.max_tokens_per_1_minute === "number" ? r.max_tokens_per_1_minute : undefined,
          };
          const same = JSON.stringify(entry);
          if (!rateLimitsKept.has(same)) newRateLimits.set(same, entry);
        }
        const rateLimitsFit = rateLimitsKept.size + newRateLimits.size <= MAX_RATE_LIMITS;
        if (rateLimitsFit) for (const same of newRateLimits.keys()) rateLimitsKept.add(same);
        else rateLimitsLeftOut++;
        projects.push({
          ...base,
          apiKeys: keysFit
            ? keys?.map((k: any) => ({
                id: String(k.id),
                name: k.name ?? null,
                createdAt: isoFromUnix(k.created_at) ?? now.toISOString(),
                lastUsedAt: isoFromUnix(k.last_used_at),
                ownerType: k.owner?.type === "service_account" ? "service_account" : k.owner?.type === "user" ? "user" : "unknown",
              }))
            : undefined,
          serviceAccountCount: sas?.length,
          rateLimits: rl && rateLimitsFit ? [...newRateLimits.values()] : undefined,
          spendAlertCount: alerts?.length,
          spendLimitCents: limit === NONE ? 0 : typeof limit?.threshold_amount === "number" ? limit.threshold_amount : undefined,
          dataRetention: typeof retention?.type === "string" ? retention.type : undefined,
          modelPermissions: perms === NONE ? { mode: "none", modelCount: 0 } : typeof perms?.mode === "string" ? { mode: perms.mode, modelCount: Array.isArray(perms.model_ids) ? perms.model_ids.length : 0 } : undefined,
        });
      }
      const leftOut = (what: string, message: string) => errors.push({ endpoint: `GET /projects/{project_id}/${what}`, status: 0, message });
      if (read < active)
        leftOut("*", `Settings were read for ${read} of ${active} active projects. Keys, service accounts, limits, alerts, data retention and model permissions were not read for the rest: one collection reads at most ${MAX_PROJECTS_READ} projects and starts none after ${PROJECT_START_MS / 60_000} minutes.`);
      if (keysLeftOut > 0) leftOut("api_keys", `One collection keeps at most ${MAX_API_KEYS.toLocaleString("en-US")} API keys. Active projects whose keys were left out and count as not read: ${keysLeftOut}.`);
      if (rateLimitsLeftOut > 0)
        leftOut("rate_limits", `One collection keeps at most ${MAX_RATE_LIMITS.toLocaleString("en-US")} different model rate limits. Active projects whose rate limits were left out and count as not read: ${rateLimitsLeftOut}.`);
    }

    const users = (await attempt("GET /users", () => listAll<any>("/users", headers, budget)))?.map((u: any) => ({
      id: String(u.id),
      email: String(u.email),
      role: String(u.role),
      addedAt: isoFromUnix(u.added_at) ?? now.toISOString(),
    }));
    const invites = (await attempt("GET /invites", () => listAll<any>("/invites", headers, budget)))?.map((i: any) => ({
      email: String(i.email),
      status: String(i.status),
      invitedAt: isoFromUnix(i.invited_at) ?? now.toISOString(),
    }));

    // One event is enough to know the log is recording. An empty list is reported as such, not as "disabled".
    const audit = await attempt("GET /audit_logs", () => getJson<Page<{ effective_at?: number }>>(`${BASE}/audit_logs?limit=1`, headers, { budget }));
    const orgLimit = await attemptOrNone("GET /spend_limit", NO_SPEND_LIMIT, () => getJson<{ threshold_amount?: number }>(`${BASE}/spend_limit`, headers, { budget }));
    // Organization-level alerts cover every project. The dashboard offers them; the endpoint mirrors the project one.
    const orgAlerts = await attemptOrNone("GET /spend_alerts", NO_SPEND_ALERTS, () => listAll<any>("/spend_alerts", headers, budget));

    const usageOf = (kind: "completions" | "embeddings") =>
      attempt(`GET /usage/${kind}`, () => listBuckets(`/usage/${kind}?start_time=${daysAgoUnix(30, now)}&bucket_width=1d&group_by=model&limit=31`, headers, budget));
    const completions = await usageOf("completions");
    const embeddings = await usageOf("embeddings");
    const models = (buckets: typeof completions) => (buckets ?? []).flatMap((b) => (b.results ?? []).map((r) => r.model).filter((m): m is string => !!m));
    // Each usage type read adds its models. One that could not be read is named, so the list is not taken as complete.
    const modelsUsed30d = completions || embeddings ? [...new Set([...models(completions), ...models(embeddings)])] : undefined;
    const modelsUsed30dUnread = modelsUsed30d && (!completions || !embeddings) ? [...(completions ? [] : ["completions"]), ...(embeddings ? [] : ["embeddings"])] : undefined;

    return {
      facts: {
        auditLogEvents: audit ? (audit.data ?? []).length : undefined,
        auditLogLatestAt: audit ? isoFromUnix(audit.data?.[0]?.effective_at) : undefined,
        orgSpendLimitCents: orgLimit === NONE ? 0 : typeof orgLimit?.threshold_amount === "number" ? orgLimit.threshold_amount : undefined,
        orgSpendAlertCount: orgAlerts === NONE ? 0 : orgAlerts?.length,
        projects,
        users,
        invites,
        modelsUsed30d,
        modelsUsed30dUnread,
        collectedAt: now.toISOString(),
      },
      errors,
      endpoints,
    };
  },
};
