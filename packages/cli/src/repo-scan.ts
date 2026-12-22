import { PROVIDER_KEY_NAME, SECRET_VALUE, type RepoFacts, type RepoFileFact, type WranglerConfigFact } from "@cloudaisecurity/checks";
import { parse as parseJsonc, type ParseError } from "jsonc-parser";
import { readdir, readFile, stat } from "node:fs/promises";
import path from "node:path";
import { parse as parseToml } from "smol-toml";

const SOURCE_EXT = new Set([".ts", ".tsx", ".js", ".mjs", ".cjs", ".jsx", ".py", ".go", ".rs"]);
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".wrangler", ".react-router", "coverage", ".next", "vendor", ".venv", "target"]);
const MAX_FILES = 5000;
const MAX_BYTES = 512 * 1024;

// The patterns below run over whole files, and a scan must not take longer than the files' size calls for: whatever a
// failed match has read, a later one must not read again.
/** Space that does not end a line. `\s` does, so a pattern tried at every line would reread the blank lines under each. */
const IN_LINE = String.raw`[^\S\r\n\u2028\u2029]*`;
/**
 * What stands before the `from` of an import or export statement. It holds no quote, and it stops where the next such
 * statement starts, so statements that never reach a `from` do not each read on to the end of the file.
 */
const CLAUSE = String.raw`(?:(?!^${IN_LINE}(?:import|export)\s)[^'"])*?\sfrom(?=\s)`;
const IMPORT_RE = new RegExp(
  [
    // import … from "x", import "x", export … from "x"
    String.raw`^${IN_LINE}(?:import(?=\s)(?:${CLAUSE})?|export(?=\s)${CLAUSE})\s*['"]([^'"]+)['"]`,
    String.raw`require\(\s*['"]([^'"]+)['"]\s*\)`,
    String.raw`(?<![.\w$])import\(\s*['"]([^'"]+)['"]\s*[,)]`,
    // A name with no quotes, as in Go's `import openai "…"`.
    String.raw`^${IN_LINE}(?:from|import)\s+([A-Za-z_][\w.]*)`,
  ].join("|"),
  "gm",
);
/**
 * A Python import statement: the module after `from`, if any, and the names after `import`. A bracketed list holds only
 * names, commas and space, so one that is never closed is given up at the next bracket, not at the end of the file.
 */
const PY_IMPORT_RE = /^[ \t\f\uFEFF]*(?:from[ \t]+([A-Za-z_][\w.]*)[ \t]+)?import\b[ \t]*(\([\w\s.,]*\)|[^\n;]+)/gm;
const PY_NAME_RE = /^(?:\*|[A-Za-z_][\w.]*(?:\s+as\s+[A-Za-z_]\w*)?)$/;
/**
 * A Python comment or string. One pattern for both, read from left to right, so that a "#" in a string starts no
 * comment and a quote in a comment starts no string. A string that is never closed runs as far as it could: to the end
 * of the file when it has three quotes, else to the end of its line.
 */
const PY_COMMENT_OR_STRING_RE = /#[^\r\n]*|"""[^"\\]*(?:(?:\\[\s\S]|"(?!""))[^"\\]*)*(?:"""|\\?$)|'''[^'\\]*(?:(?:\\[\s\S]|'(?!''))[^'\\]*)*(?:'''|\\?$)|"[^"\\\r\n]*(?:\\(?:\r\n|[\s\S])[^"\\\r\n]*)*"?|'[^'\\\r\n]*(?:\\(?:\r\n|[\s\S])[^'\\\r\n]*)*'?/g;
const HOST_RE = /https?:\/\/([a-z0-9.-]+\.[a-z]{2,})(?::\d+)?/gi;
const AI_RUN_RE = /\b(?:env|ctx\.env|c\.env|this\.env)\.AI\.run\s*\(/;
const GATEWAY_RE = /gateway\s*:\s*\{|gateway\.ai\.cloudflare\.com|cf-aig-|\/ai-gateway\/|gatewayId|createAI\(|aiGateway|AI_GATEWAY/i;
const GATEWAY_BINDING_RE = /\.AI\.gateway\s*\(/i;
const MCP_RE = /McpServer|McpAgent|@modelcontextprotocol|createMcpHandler|agents\/mcp|workers-mcp/;
const ACCESS_RE = /cf-access-jwt-assertion|Cf-Access-Jwt-Assertion|cloudflareaccess\.com|OAuthProvider|workers-oauth-provider|requireAccess|access\.jwt|aud\s*:\s*env\.(ACCESS|POLICY)_AUD/i;

const WRANGLER_RE = /^wrangler\.(toml|json|jsonc)$/;
const relevant = (name: string) => SOURCE_EXT.has(path.extname(name)) || WRANGLER_RE.test(name);

/** Collects source and wrangler files. Only those count toward MAX_FILES; anything left out is named in `notScanned`. */
async function walk(root: string, out: string[], notScanned: string[]): Promise<void> {
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop()!;
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      notScanned.push(`${path.relative(root, dir) || "."}: directory could not be read`);
      continue;
    }
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) stack.push(full);
      } else if (e.isFile() && relevant(e.name)) {
        if (out.length >= MAX_FILES) {
          notScanned.push(`stopped after ${MAX_FILES} source and configuration files; the rest of the repository was not scanned`);
          return;
        }
        out.push(full);
      }
    }
  }
}

/**
 * The modules a Python file imports. Comments and the insides of strings are set aside first, so that an example in a
 * docstring is not taken for an import, and only a whole, well-formed statement counts.
 */
function pythonImports(text: string): string[] {
  const out: string[] = [];
  const code = text.replace(PY_COMMENT_OR_STRING_RE, (found) => (found.startsWith("#") ? "" : '""')).replace(/\\\r?\n/g, " ");
  for (const [, from, list] of code.matchAll(PY_IMPORT_RE)) {
    const parts = list!.trim().replace(/^\(|\)$/g, "").split(",").map((p) => p.trim()).filter(Boolean);
    if (!parts.every((p) => PY_NAME_RE.test(p))) continue;
    const names = parts.map((p) => p.split(/\s+/)[0]!);
    if (!from) out.push(...names);
    // `google` is a namespace shared by many libraries, so the name imported from it says which one.
    else out.push(from, ...(from === "google" ? names.map((n) => `google.${n}`) : []));
  }
  return out;
}

async function scanSource(root: string, file: string): Promise<RepoFileFact | null> {
  const s = await stat(file);
  if (s.size > MAX_BYTES) return null;
  const text = await readFile(file, "utf8");
  const imports = new Set<string>();
  if (file.endsWith(".py")) {
    for (const name of pythonImports(text)) imports.add(name);
  } else {
    for (const m of text.matchAll(IMPORT_RE)) {
      const spec = m[1] ?? m[2] ?? m[3] ?? m[4];
      if (spec) imports.add(spec);
    }
  }
  const hosts = new Set<string>();
  for (const m of text.matchAll(HOST_RE)) hosts.add(m[1]!.toLowerCase());
  return {
    path: path.relative(root, file),
    imports: [...imports],
    hosts: [...hosts],
    hasAiRun: AI_RUN_RE.test(text),
    hasGatewayRef: GATEWAY_RE.test(text),
    hasGatewayBinding: GATEWAY_BINDING_RE.test(text),
    hasMcpServer: MCP_RE.test(text),
    hasAccessCheck: ACCESS_RE.test(text),
  };
}

function collectWrangler(root: string, file: string, config: any): WranglerConfigFact {
  const envs = [config, ...Object.values(config?.env ?? {})];
  // Every environment's vars are committed, so each is read on its own: an override in one env does not hide a value in another.
  const vars: [string, unknown][] = envs.flatMap((e: any) => Object.entries(e?.vars ?? {}));
  const flag = (v: unknown) => (typeof v === "boolean" ? v : null);
  const obs = flag(config?.observability?.enabled);
  // The ai binding is not inherited by environments; observability is, unless the environment sets its own.
  const scopes: [string | null, any][] = [[null, config], ...Object.entries<any>(config?.env ?? {})];
  const aiEnvironments = scopes.filter(([, e]) => e?.ai?.binding).map(([env, e]) => ({ env, observabilityEnabled: flag(e?.observability?.enabled) ?? obs }));
  const names = [...new Set(vars.map(([n]) => n))];
  return {
    path: path.relative(root, file),
    name: typeof config?.name === "string" ? config.name : null,
    hasAiBinding: aiEnvironments.length > 0,
    observabilityEnabled: obs,
    aiEnvironments,
    secretLikeVarNames: [...new Set(vars.filter(([, v]) => typeof v === "string" && SECRET_VALUE.test(v.trim())).map(([n]) => n))],
    providerKeyVarNames: names.filter((n) => PROVIDER_KEY_NAME.test(n)),
  };
}

/**
 * A wrangler configuration, parsed. Throws on a syntax error: the JSON parser recovers from one and returns what it
 * could read, and a configuration read in part must not count as read. Comments and trailing commas are not errors,
 * as wrangler accepts both.
 */
function parseWrangler(file: string, text: string): unknown {
  if (file.endsWith(".toml")) return parseToml(text);
  const errors: ParseError[] = [];
  const config = parseJsonc(text, errors, { allowTrailingComma: true });
  if (errors.length > 0) throw new Error(`${errors.length} syntax error(s)`);
  return config;
}

export async function scanRepo(root: string): Promise<RepoFacts> {
  root = path.resolve(root);
  const s = await stat(root).catch(() => null);
  if (!s?.isDirectory()) throw new Error(`Not a directory: ${root}`);
  const files: string[] = [];
  const notScanned: string[] = [];
  await walk(root, files, notScanned);
  const facts: RepoFileFact[] = [];
  const wrangler: WranglerConfigFact[] = [];
  for (const f of files) {
    const rel = path.relative(root, f);
    if (WRANGLER_RE.test(path.basename(f))) {
      try {
        const text = await readFile(f, "utf8");
        wrangler.push(collectWrangler(root, f, parseWrangler(f, text)));
      } catch {
        notScanned.push(`${rel}: could not be read or parsed`);
      }
      continue;
    }
    const r = await scanSource(root, f).catch(() => undefined);
    if (r === undefined) notScanned.push(`${rel}: could not be read`);
    else if (r === null) notScanned.push(`${rel}: larger than ${MAX_BYTES / 1024} KB`);
    else if (r.imports.length || r.hosts.length || r.hasAiRun || r.hasMcpServer || r.hasAccessCheck) facts.push(r);
  }
  return { root, files: facts, wrangler, notScanned, collectedAt: new Date().toISOString() };
}
