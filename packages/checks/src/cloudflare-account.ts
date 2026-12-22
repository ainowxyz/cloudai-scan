import { looksLikeMcp, PROVIDER_KEY_NAME } from "./patterns.js";
import type { CheckDefinition, CloudflareAccountFacts, WorkerFact, ZoneFact } from "./types.js";
import { agree, notApplicable, notReadable, pluralise, ofTotal } from "./util.js";

const AI_BINDING_TYPES = new Set(["ai", "vectorize", "ai_search", "autorag"]);
const SETTINGS = "GET /accounts/{account_id}/workers/scripts/{script_name}/settings";

function isAiWorker(w: WorkerFact): boolean {
  return w.bindings.some((b) => AI_BINDING_TYPES.has(b.type)) || w.secretNames.some((n) => PROVIDER_KEY_NAME.test(n));
}

/** A route's hostname with its wildcard, lower case: app.example.com, *.example.com or *example.com. */
function hostOf(route: string): string {
  return route.replace(/^https?:\/\//, "").split("/")[0]!.toLowerCase();
}

/** The hostnames a Worker is served on through routes and custom domains. */
const hostsOf = (w: WorkerFact) => [...w.routes.map(hostOf), ...w.customDomains.map((d) => d.toLowerCase())];

/** Workers whose settings could not be read: whether they are AI or MCP Workers is unknown. */
const unclassified = (workers: WorkerFact[]) => workers.filter((w) => w.settingsReadable === false).length;
const settingsUnread = (n: number) => `Settings could not be read for ${pluralise(n, "Worker")}, so ${agree(n, "it", "they")} could not be classified.`;

/**
 * Hosts an Access application protects in full: `host` or `host/*`, which Cloudflare documents as covering every path.
 * One limited to a path (host/admin/*) covers only that path, so it is left out. So is `host/`, the root path alone:
 * Cloudflare does not say it covers the paths under it, so it is not taken to.
 */
function wholeHostAccess(domains: string[]): Set<string> {
  return new Set(domains.map((d) => d.toLowerCase().replace(/\/\*$/, "")).filter((d) => !d.includes("/")));
}

/** Hosts that have an Access application for the root path alone (`host/`). */
function rootPathAccess(domains: string[]): Set<string> {
  return new Set(domains.map((d) => d.toLowerCase()).filter((d) => d.endsWith("/") && !d.slice(0, -1).includes("/")).map((d) => d.slice(0, -1)));
}

/**
 * Whether an Access hostname takes in this host. Its * stays within one level: *.example.com is neither example.com nor
 * a.b.example.com. A * in the host (from a route) is only taken in by an Access *, which then takes in every name for it.
 */
function accessMatches(pattern: string, host: string): boolean {
  return new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^.]*")}$`).test(host);
}

/**
 * Whether Access applications cover what a Worker hostname serves. A route's *.name serves the names under it, not the
 * name itself, and *-name those ending that way: no hostname label is empty or starts with a hyphen. Any other *name
 * serves name and the names under it. Where name is not the zone's own, it also serves others that end that way
 * (myapi.example.com for *api.example.com).
 */
function covers(access: Set<string>, host: string, zones: Set<string>): boolean {
  const matched = (h: string) => [...access].some((pattern) => accessMatches(pattern, h));
  if (!/^\*(?![.-])/.test(host)) return matched(host);
  const name = host.slice(1);
  return matched(`*.${name}`) && matched(zones.has(name) ? name : host);
}

type Operation = { method: string; host: string; endpoint: string };

/**
 * Whether a rule expression in Cloudflare's Rules language matches requests to an operation: true, false, or undefined
 * when this reader cannot tell. It knows the path, host and method fields with eq, ne, in, contains, starts_with and
 * ends_with, combined with not, and, xor and or (in that order of precedence). Anything else (regular expressions,
 * wildcards, lists, other fields) is undefined. Comparisons are case-sensitive, as Cloudflare's are. The method is the
 * operation's, upper case. The host is compared lower case, as clients send it; a host literal with an upper-case letter
 * matches only a client that sends that case, so it is undefined.
 */
const CONNECTIVE = /^(and|or|xor|&&|\|\||\^\^|\))$/;

export function expressionMatches(expression: string, op: Operation): boolean | undefined {
  const tokens = expression.match(/"(?:[^"\\]|\\.)*"|==|!=|<=|>=|&&|\|\||[(){},!]|[^\s(){},!"=]+/g) ?? [];
  let i = 0;
  const peek = () => tokens[i];
  const next = () => tokens[i++];
  const fail = (): never => {
    throw new Error("unreadable expression");
  };
  const literal = (t: string | undefined): string => (t && t.startsWith('"') ? (JSON.parse(t) as string) : fail());
  const valueOf = (field: string): string | undefined => {
    if (field === "http.request.uri.path") return op.endpoint.includes("{") ? undefined : op.endpoint;
    if (field === "http.host") return op.host.toLowerCase();
    if (field === "http.request.method") return op.method.toUpperCase();
    return undefined;
  };
  /** A literal compared as written, or undefined for a host literal whose case decides the match. */
  const exact = (field: string, lit: string): string | undefined => (field === "http.host" && lit !== lit.toLowerCase() ? undefined : lit);
  const and = (a: boolean | undefined, b: boolean | undefined) => (a === false || b === false ? false : a === true && b === true ? true : undefined);
  const or = (a: boolean | undefined, b: boolean | undefined) => (a === true || b === true ? true : a === false && b === false ? false : undefined);
  const primary = (): boolean | undefined => {
    const t = next() ?? fail();
    if (t === "(") {
      const v = disjunction();
      if (next() !== ")") fail();
      return v;
    }
    if (t === "true") return true;
    if (t === "false") return false;
    if (peek() === "(") {
      // A function call: starts_with(field, "x") and ends_with(field, "x") are read; any other is skipped as unknown.
      next();
      const args: string[] = [];
      let depth = 1;
      while (depth > 0) {
        const a = next() ?? fail();
        if (a === "(") depth++;
        else if (a === ")") depth--;
        if (depth > 0) args.push(a);
      }
      const fn = t.toLowerCase();
      if ((fn === "starts_with" || fn === "ends_with") && args.length === 3 && args[1] === ",") {
        const v = valueOf(args[0]!);
        if (v === undefined) return undefined;
        const lit = exact(args[0]!, literal(args[2]));
        if (lit === undefined) return undefined;
        return fn === "starts_with" ? v.startsWith(lit) : v.endsWith(lit);
      }
      // A function used as a value, such as lower(http.host) eq "x", is compared by nobody here.
      if (peek() !== undefined && !CONNECTIVE.test(peek()!)) {
        next();
        skipOperand();
      }
      return undefined;
    }
    const operator = peek();
    if (operator === undefined || CONNECTIVE.test(operator)) return undefined; // a bare boolean field
    next();
    const v = valueOf(t);
    if (operator === "in") {
      if (peek() !== "{") {
        skipOperand(); // a named list such as $admin_paths
        return undefined;
      }
      const set = skipOperand();
      // Anything but strings in the set (a range, a number) is not read.
      if (v === undefined || !set.every((a) => a.startsWith('"') || a === ",")) return undefined;
      const members = set.filter((a) => a !== ",").map((a) => literal(a));
      if (members.includes(v)) return true;
      return members.every((a) => exact(t, a) !== undefined) ? false : undefined;
    }
    const rhs = next() ?? fail();
    if (v === undefined || !rhs.startsWith('"')) return undefined;
    const lit = exact(t, literal(rhs));
    if (lit === undefined) return undefined;
    if (operator === "eq" || operator === "==") return v === lit;
    if (operator === "ne" || operator === "!=") return v !== lit;
    if (operator === "contains") return v.includes(lit);
    return undefined;
  };
  /** Consumes one operand: a single token, or a {...} set, whose inner tokens are returned. */
  const skipOperand = (): string[] => {
    const first = next() ?? fail();
    if (first !== "{") return [first];
    const inner: string[] = [];
    for (let a = next(); a !== "}"; a = next()) inner.push(a ?? fail());
    return inner;
  };
  const unary = (): boolean | undefined => {
    if (peek() === "not" || peek() === "!") {
      next();
      const v = unary();
      return v === undefined ? undefined : !v;
    }
    return primary();
  };
  const conjunction = (): boolean | undefined => {
    let v = unary();
    while (peek() === "and" || peek() === "&&") {
      next();
      v = and(v, unary());
    }
    return v;
  };
  const exclusive = (): boolean | undefined => {
    let v = conjunction();
    while (peek() === "xor" || peek() === "^^") {
      next();
      const w = conjunction();
      v = v === undefined || w === undefined ? undefined : v !== w;
    }
    return v;
  };
  const disjunction = (): boolean | undefined => {
    let v = exclusive();
    while (peek() === "or" || peek() === "||") {
      next();
      v = or(v, exclusive());
    }
    return v;
  };
  try {
    const v = disjunction();
    return i === tokens.length ? v : undefined;
  } catch {
    return undefined;
  }
}

const noWorkers = () => notReadable("Workers could not be read with this API token.");
const noZones = () => notReadable("Zones could not be read with this API token.");
const LABEL_SOURCE = "GET /zones/{zone_id}/api_gateway/labels/managed/cf-llm?with_mapped_resource_counts=true: result.mapped_resources.operations (or operation)";
const labelsUnread = (zones: ZoneFact[]) => zones.filter((z) => z.llmOperationCount === undefined).length;
const labelsUnreadOn = (zones: ZoneFact[]) => {
  const unread = labelsUnread(zones);
  return unread > 0 ? notReadable(`Cloudflare's LLM endpoint labels could not be read for ${unread} of ${pluralise(zones.length, "zone")}, so not every zone could be checked.`) : undefined;
};
const noLabelled = (zones: ZoneFact[]) => {
  const unread = labelsUnread(zones);
  return unread > 0
    ? notReadable(`Cloudflare's LLM endpoint labels could not be read for ${unread} of ${pluralise(zones.length, "zone")}, so nothing is claimed about them.`)
    : notApplicable("Cloudflare has labelled no endpoints on these zones as LLM endpoints.");
};

export const cloudflareAccountChecks: CheckDefinition<CloudflareAccountFacts>[] = [
  {
    id: "WRK-001",
    provider: "cloudflare-account",
    title: "No Worker secret is named like a provider API key",
    description: "Reads the names of each Worker's secrets and flags names such as OPENAI_API_KEY. A match suggests the Worker holds a provider key and may call the provider itself instead of going through a gateway.",
    severity: "medium",
    source: `${SETTINGS}: result.bindings[] where type = secret_text, name only`,
    docsUrl: "https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/settings/",
    limits: "Matches secret names only; values are never read. A match does not prove the Worker bypasses a gateway, and no match does not prove that no Worker holds a provider key under another name.",
    remediation: "Store the key in AI Gateway (BYOK) and call the gateway endpoint; delete the Worker secret.",
    answers: [{ framework: "generic-ai", itemId: "GAI-14" }],
    evaluate: (f) => {
      if (!f.workers) return noWorkers();
      if (f.workers.length === 0) return notApplicable("No Workers found in this account.");
      const hits = f.workers.flatMap((w) => w.secretNames.filter((n) => PROVIDER_KEY_NAME.test(n)).map((n) => `${w.name}: ${n}`));
      const holders = new Set(hits.map((h) => h.split(":")[0])).size;
      const observed = [`${ofTotal(holders, f.workers.length, "Worker", "has", "have")} a secret named like a provider API key`];
      if (hits.length > 0) return { status: "fail", summary: `${pluralise(hits.length, "Worker secret")} ${agree(hits.length, "is", "are")} named like a provider API key.`, evidence: hits.slice(0, 15), observed };
      const unread = unclassified(f.workers);
      if (unread > 0) return notReadable(`Secret names could not be read for ${unread} of ${pluralise(f.workers.length, "Worker")}.`);
      return { status: "pass", summary: "No Worker secret is named like a provider API key.", evidence: [], observed };
    },
  },
  {
    id: "WRK-002",
    provider: "cloudflare-account",
    title: "AI Workers have observability enabled",
    description: "For Workers with an AI binding or a provider-key secret, reads whether Workers Logs is on. Without it there is no record of what the Worker did when something goes wrong.",
    severity: "low",
    source: `${SETTINGS}: result.observability.enabled, result.bindings[].type`,
    docsUrl: "https://developers.cloudflare.com/workers/observability/logs/workers-logs/",
    limits: "Shows that logging is switched on. It does not show what is logged, how long logs are kept, or whether anyone reviews them.",
    remediation: "Set observability.enabled = true in the Worker's configuration.",
    answers: [{ framework: "generic-ai", itemId: "GAI-20" }],
    evaluate: (f) => {
      if (!f.workers) return noWorkers();
      const ai = f.workers.filter(isAiWorker);
      const unread = unclassified(f.workers);
      if (ai.length === 0) return unread > 0 ? notReadable(settingsUnread(unread)) : notApplicable("No Workers with an AI binding or provider-key secret found.");
      const known = ai.filter((w) => w.observabilityEnabled !== undefined);
      const off = known.filter((w) => !w.observabilityEnabled).map((w) => w.name);
      const observed = [`Workers Logs is on for ${known.length - off.length} of ${pluralise(ai.length, "AI Worker")}`];
      if (off.length > 0) return { status: "fail", summary: `${pluralise(off.length, "AI Worker")} ${agree(off.length, "has", "have")} observability off.`, evidence: off.slice(0, 15), observed };
      if (known.length < ai.length) return notReadable(`Observability settings could not be read for ${pluralise(ai.length - known.length, "AI Worker")}.`);
      if (unread > 0) return notReadable(settingsUnread(unread));
      return { status: "pass", summary: ai.length === 1 ? "The AI Worker has observability on." : `All ${ai.length} AI Workers have observability on.`, evidence: [], observed };
    },
  },
  {
    id: "WRK-003",
    provider: "cloudflare-account",
    title: "AI Workers are not exposed only on workers.dev",
    description: "For AI Workers, reads whether the workers.dev hostname is enabled and whether the Worker also has a route or custom domain. A workers.dev hostname has no zone-level WAF, rate limiting rules or Access policies.",
    severity: "medium",
    source: "GET /accounts/{account_id}/workers/scripts/{script_name}/subdomain: result.enabled; GET /zones/{zone_id}/workers/routes: pattern; GET /accounts/{account_id}/workers/domains: hostname",
    docsUrl: "https://developers.cloudflare.com/workers/configuration/routing/workers-dev/",
    limits: "Shows how the Worker is reachable. It does not show authentication or limits implemented inside the Worker.",
    remediation: "Attach a custom domain or route on a zone and disable the workers.dev subdomain for the Worker.",
    answers: [],
    evaluate: (f) => {
      if (!f.workers) return noWorkers();
      const ai = f.workers.filter(isAiWorker);
      const unread = unclassified(f.workers);
      if (ai.length === 0) return unread > 0 ? notReadable(settingsUnread(unread)) : notApplicable("No Workers with an AI binding or provider-key secret found.");
      const known = ai.filter((w) => w.workersDevEnabled !== undefined);
      const onlyWorkersDev = known.filter((w) => w.workersDevEnabled && w.routes.length === 0 && w.customDomains.length === 0);
      const exposed = onlyWorkersDev.filter((w) => w.hostnamesReadable !== false).map((w) => w.name);
      // No route or custom domain was seen, but some could not be read: the Worker may have one.
      const unsettled = onlyWorkersDev.length - exposed.length;
      const observed = [`${exposed.length} of ${pluralise(ai.length, "AI Worker")} reachable only on workers.dev`];
      if (exposed.length > 0) return { status: "fail", summary: `${pluralise(exposed.length, "AI Worker")} ${agree(exposed.length, "is", "are")} reachable only on workers.dev.`, evidence: exposed.slice(0, 15), observed };
      if (unsettled > 0) return notReadable(`Some routes or custom domains could not be read, so it is unknown whether ${pluralise(unsettled, "AI Worker")} ${agree(unsettled, "is", "are")} reachable only on workers.dev.`);
      if (known.length < ai.length) return notReadable(`workers.dev settings could not be read for ${pluralise(ai.length - known.length, "AI Worker")}.`);
      if (unread > 0) return notReadable(settingsUnread(unread));
      return { status: "pass", summary: "Every AI Worker is served through a zone or has workers.dev disabled.", evidence: [], observed };
    },
  },
  {
    id: "WRK-004",
    provider: "cloudflare-account",
    title: "A Cloudflare Access application covers each MCP-like Worker",
    description: "Finds Workers whose name or bindings look like an MCP server, then checks whether every hostname they are served on belongs to a Cloudflare Access application. Access is one way to authenticate an MCP server; OAuth inside the server is another, and cannot be read from the account.",
    severity: "high",
    source: "GET /accounts/{account_id}/access/apps: result[].domain, self_hosted_domains; Workers routes, custom domains and workers.dev setting",
    docsUrl: "https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/",
    limits: "When no Access application is found, this result says exactly that. It does not mean the server is unauthenticated: a server that implements its own OAuth flow is protected without Access. Add a note to the result describing the control in use. An Access application limited to a path does not count as covering the hostname; that includes one for the root path alone (host/). A wildcard route such as *.example.com counts as covered by a wildcard application at the same level, although an Access wildcard reaches one level of subdomain and a route reaches any depth.",
    remediation: "Create a Cloudflare Access application for the MCP hostname, or require OAuth inside the server and record that in a note on this result.",
    answers: [],
    evaluate: (f) => {
      if (!f.workers) return noWorkers();
      const mcp = f.workers.filter((w) => looksLikeMcp(w.name) || w.bindings.some((b) => looksLikeMcp(b.name)));
      // A Worker whose settings were not read may have MCP-like bindings.
      const unread = f.workers.filter((w) => w.settingsReadable === false && !mcp.includes(w)).length;
      if (mcp.length === 0) return unread > 0 ? notReadable(settingsUnread(unread)) : notApplicable("No Workers look like MCP servers.");
      if (f.accessHostnames === undefined) return notReadable(`${pluralise(mcp.length, "MCP-like Worker")} found; Access applications could not be read with this API token.`, mcp.map((w) => w.name));
      const access = wholeHostAccess(f.accessHostnames);
      const rootOnly = rootPathAccess(f.accessHostnames);
      const zones = new Set((f.zones ?? []).map((z) => z.name.toLowerCase()));
      // Hostnames that could not be read may be uncovered, so without them a Worker is neither covered nor known to be open.
      const partly = (w: WorkerFact) => w.hostnamesReadable === false || w.workersDevEnabled === undefined;
      const open = mcp.filter((w) => {
        const hosts = hostsOf(w);
        if (w.workersDevEnabled) return true;
        return hosts.length === 0 ? !partly(w) : hosts.some((h) => !covers(access, h, zones));
      });
      const unsettled = mcp.filter((w) => partly(w) && !open.includes(w));
      const observed = [
        `A Cloudflare Access application covers ${mcp.length - open.length - unsettled.length} of ${pluralise(mcp.length, "MCP-like Worker")}${unsettled.length > 0 ? `; hostnames not fully readable for ${unsettled.length}` : ""}`,
      ];
      if (open.length === 0 && unsettled.length > 0)
        return notReadable(`Some hostnames (routes, custom domains or the workers.dev setting) could not be read for ${pluralise(unsettled.length, "MCP-like Worker")}, so full coverage by Cloudflare Access cannot be confirmed.`, unsettled.map((w) => w.name));
      if (open.length === 0 && unread > 0) return notReadable(settingsUnread(unread), mcp.map((w) => w.name));
      return open.length === 0
        ? { status: "pass", summary: "Every MCP-like Worker hostname belongs to a Cloudflare Access application.", evidence: mcp.map((w) => w.name), observed }
        : {
            status: "needs_review",
            summary: `No Cloudflare Access application covers every hostname of ${pluralise(open.length, "MCP-like Worker")} in full. Authentication inside the Worker, such as OAuth, cannot be read from the account.`,
            evidence: open.map((w) => {
              // Said, so the reader knows an application exists and why it was not counted.
              const root = [...new Set(hostsOf(w).filter((h) => !covers(access, h, zones) && covers(rootOnly, h, zones)))];
              const note = root.length > 0 ? ` (an Access application covers only the root path of ${root.join(", ")})` : "";
              return `${w.name}: ${[...w.routes, ...w.customDomains, ...(w.workersDevEnabled ? ["workers.dev"] : [])].join(", ")}${note}`;
            }),
            observed,
          };
    },
  },
  {
    id: "ZONE-001",
    provider: "cloudflare-account",
    title: "LLM endpoints have a rate limiting rule",
    description: "Cloudflare labels endpoints that serve LLM traffic (the cf-llm label in API Shield). For each labelled endpoint this looks for an enabled rate limiting rule that blocks or challenges and whose expression matches its path, host and method.",
    severity: "high",
    source: `${LABEL_SOURCE}; GET /zones/{zone_id}/rulesets/phases/http_ratelimit/entrypoint: rules[].expression, enabled, action`,
    docsUrl: "https://developers.cloudflare.com/waf/rate-limiting-rules/",
    limits: "Covers only endpoints Cloudflare has labelled cf-llm. A rule that only logs or skips is not counted. Where Cloudflare reports a count but not the endpoints, the result is Needs review. Rule expressions are read for conditions on the endpoint's path, host and method; an expression this cannot settle, such as a regular expression or a list, is Needs review. Rate limits implemented in the application itself are not read.",
    remediation: "Create a rate limiting rule that blocks or challenges, matching the endpoint path (1 rule is included on Free, 2 on Pro, 5 on Business).",
    answers: [{ framework: "generic-ai", itemId: "GAI-23" }],
    evaluate: (f) => {
      if (!f.zones) return noZones();
      const zones = f.zones.filter((z) => (z.llmOperationCount ?? 0) > 0);
      if (zones.length === 0) return noLabelled(f.zones);
      const unlisted = zones.filter((z) => z.llmOperations === undefined);
      if (unlisted.length > 0) {
        const n = unlisted.reduce((sum, z) => sum + (z.llmOperationCount ?? 0), 0);
        return {
          status: "needs_review",
          summary: `Cloudflare has labelled ${pluralise(n, "LLM endpoint")}, but the API did not say which, so they cannot be matched to rate limiting rules.`,
          evidence: unlisted.map((z) => `${z.name}: ${pluralise(z.llmOperationCount ?? 0, "labelled endpoint")}, ${z.rateLimitExpressions === undefined ? "rate limiting rules not readable" : pluralise(z.rateLimitExpressions.length, "blocking or challenging rate limiting rule")}`),
          observed: [`${pluralise(n, "labelled LLM endpoint")} on ${pluralise(unlisted.length, "zone")}; the endpoints themselves were not listed`],
        };
      }
      const uncovered: string[] = [];
      const unsettled: string[] = [];
      let total = 0;
      let unread = 0;
      for (const z of zones) {
        if (z.rateLimitExpressions === undefined) {
          unread++;
          continue;
        }
        for (const op of z.llmOperations ?? []) {
          total++;
          const matches = z.rateLimitExpressions.map((e) => expressionMatches(e, op));
          const name = `${z.name}: ${op.method} ${op.host}${op.endpoint}`;
          if (matches.includes(true)) continue;
          if (matches.includes(undefined)) unsettled.push(name);
          else uncovered.push(name);
        }
      }
      const matched = total - uncovered.length - unsettled.length;
      const observed = total ? [`${matched} of ${pluralise(total, "labelled LLM endpoint")} matched by a rate limiting rule that blocks or challenges`] : [];
      if (uncovered.length > 0) return { status: "fail", summary: `${pluralise(uncovered.length, "LLM endpoint")} ${agree(uncovered.length, "is", "are")} not matched by a rate limiting rule that blocks or challenges.`, evidence: uncovered.slice(0, 15), observed };
      if (unread > 0) return notReadable(`Rate limiting rules could not be read for ${pluralise(unread, "zone")}.`);
      const labels = labelsUnreadOn(f.zones);
      if (labels) return labels;
      if (unsettled.length > 0)
        return {
          status: "needs_review",
          summary: `${pluralise(unsettled.length, "LLM endpoint")} ${agree(unsettled.length, "has", "have")} rate limiting rules whose expressions could not be settled against ${agree(unsettled.length, "it", "them")}.`,
          evidence: unsettled.slice(0, 15),
          observed,
        };
      return { status: "pass", summary: "Every labelled LLM endpoint is matched by a rate limiting rule that blocks or challenges.", evidence: [], observed };
    },
  },
  {
    id: "ZONE-002",
    provider: "cloudflare-account",
    title: "Zones with LLM endpoints have bot protection or custom rules",
    description: "For zones with labelled LLM endpoints, reads whether Bot Fight Mode is on or at least one enabled custom WAF rule blocks or challenges.",
    severity: "medium",
    source: LABEL_SOURCE + "; GET /zones/{zone_id}/bot_management: result.fight_mode, sbfm_definitely_automated; GET /zones/{zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint: rules[].enabled, action",
    docsUrl: "https://developers.cloudflare.com/bots/get-started/",
    limits: "Shows that some bot protection or a blocking or challenging custom rule exists on the zone; rules that only log or skip are not counted. It does not show that the rule applies to the LLM endpoint.",
    remediation: "Enable Bot Fight Mode (Free) or Super Bot Fight Mode, or add a custom rule challenging non-browser traffic to the endpoint.",
    answers: [{ framework: "generic-ai", itemId: "GAI-23" }],
    evaluate: (f) => {
      if (!f.zones) return noZones();
      const zones = f.zones.filter((z) => (z.llmOperationCount ?? 0) > 0);
      if (zones.length === 0) return noLabelled(f.zones);
      const known = zones.filter((z) => z.botFightMode !== undefined && z.customRuleExpressions !== undefined);
      const bare = known.filter((z) => !z.botFightMode && z.customRuleExpressions!.length === 0).map((z) => z.name);
      const observed = [`${known.length - bare.length} of ${pluralise(zones.length, "zone")} with LLM endpoints ${agree(known.length - bare.length, "has", "have")} bot protection or a custom rule that blocks or challenges`];
      if (bare.length > 0) return { status: "fail", summary: `${pluralise(bare.length, "zone")} with LLM endpoints ${agree(bare.length, "has", "have")} neither bot protection nor a custom rule that blocks or challenges.`, evidence: bare, observed };
      if (known.length < zones.length) return notReadable(`Bot and custom rule settings could not be read for ${pluralise(zones.length - known.length, "zone")}.`);
      const labels = labelsUnreadOn(f.zones);
      if (labels) return labels;
      return { status: "pass", summary: "Every zone with LLM endpoints has bot protection or a custom rule that blocks or challenges.", evidence: [], observed };
    },
  },
  {
    id: "ACC-001",
    provider: "cloudflare-account",
    title: "AI surface inventory",
    description: "Counts Workers with an AI binding or provider-key secret, and endpoints Cloudflare has labelled as LLM endpoints. This is an inventory, not a pass or fail rule.",
    severity: "info",
    source: `${SETTINGS}: result.bindings[].type; ${LABEL_SOURCE}`,
    docsUrl: "https://developers.cloudflare.com/api-shield/management-and-monitoring/endpoint-labels/",
    limits: "Counts what this Cloudflare account contains. AI features hosted elsewhere do not appear.",
    remediation: "",
    answers: [{ framework: "generic-ai", itemId: "GAI-21" }],
    evaluate: (f) => {
      if (!f.workers || !f.zones) return notReadable("Workers or zones could not be read with this API token.");
      const ai = f.workers.filter(isAiWorker);
      const unread = labelsUnread(f.zones);
      const read = f.zones.length - unread;
      const ops = f.zones.reduce((n, z) => n + (z.llmOperationCount ?? 0), 0);
      // Only zones whose labels were read are counted. Unread zones are said to be unread, never counted as zero.
      const endpoints = read === 0 ? "" : ` and ${pluralise(ops, "labelled LLM endpoint")} across ${pluralise(read, "zone")}`;
      const gap = unread === 0 ? "" : `; endpoint labels not readable on ${unread} of ${pluralise(f.zones.length, "zone")}`;
      const unclassifiedWorkers = unclassified(f.workers);
      const workerGap = unclassifiedWorkers === 0 ? "" : `; settings not readable for ${unclassifiedWorkers} of ${pluralise(f.workers.length, "Worker")}`;
      const text = `${pluralise(ai.length, "AI Worker")}${endpoints}${gap}${workerGap}`;
      return { status: "pass", summary: `${text}.`, evidence: ai.map((w) => w.name).slice(0, 25), observed: [text] };
    },
  },
];
