import { runChecks } from "@cloudaisecurity/checks";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { main } from "../src/index.js";
import { scanRepo } from "../src/repo-scan.js";

let dir: string;
let out: string;
let err: string;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), "cloudai-scan-"));
  out = "";
  err = "";
  vi.spyOn(process.stdout, "write").mockImplementation((s) => ((out += String(s)), true));
  vi.spyOn(process.stderr, "write").mockImplementation((s) => ((err += String(s)), true));
});

afterEach(async () => {
  vi.restoreAllMocks();
  await rm(dir, { recursive: true, force: true });
});

describe("arguments", () => {
  it("does not take an option's value for the command or the path", async () => {
    await writeFile(path.join(dir, "llm.ts"), `fetch("https://api.openai.com/v1/chat/completions")`);
    expect(await main(["--fail-on", "medium", "repo", dir, "--json"])).toBe(1);
    expect(JSON.parse(out).sections[0].title).toContain(dir);
  });

  it("refuses an unknown --fail-on value instead of never failing", async () => {
    expect(await main(["repo", dir, "--fail-on", "critical"])).toBe(2);
    expect(err).toMatch(/Unknown --fail-on value: critical/);
  });

  it("refuses a path that is not a directory instead of reporting it clean", async () => {
    await expect(main(["repo", path.join(dir, "missing")])).rejects.toThrow(/Not a directory/);
  });
});

describe("wrangler configuration", () => {
  it("finds a plaintext key in the top-level vars when an env overrides it", async () => {
    await writeFile(path.join(dir, "wrangler.jsonc"), JSON.stringify({ name: "app", vars: { OPENAI_API_KEY: "sk-abcdefghijklmnopqrstuvwx" }, env: { production: { vars: { OPENAI_API_KEY: "" } } } }));
    const facts = await scanRepo(dir);
    expect(facts.wrangler[0]!.secretLikeVarNames).toEqual(["OPENAI_API_KEY"]);
    expect(facts.wrangler[0]!.providerKeyVarNames).toEqual(["OPENAI_API_KEY"]);
  });
});

describe("coverage", () => {
  it("names an oversized source file as not scanned, so nothing passes on it", async () => {
    await writeFile(path.join(dir, "big.ts"), `fetch("https://api.openai.com/v1")\n${"x".repeat(600 * 1024)}`);
    const facts = await scanRepo(dir);
    expect(facts.notScanned).toEqual(["big.ts: larger than 512 KB"]);
    expect(await main(["repo", dir, "--json"])).toBe(0);
    const results = JSON.parse(out).sections[0].results as { id: string; status: string }[];
    expect(results.find((r) => r.id === "REPO-001")?.status).toBe("unverifiable");
  });

  it("does not count irrelevant files toward the file limit", async () => {
    await mkdir(path.join(dir, "assets"));
    await Promise.all(Array.from({ length: 5001 }, (_, i) => writeFile(path.join(dir, "assets", `${i}.png`), "")));
    await writeFile(path.join(dir, "llm.ts"), `fetch("https://api.openai.com/v1")`);
    const facts = await scanRepo(dir);
    expect(facts.notScanned).toEqual([]);
    expect(facts.files.map((f) => f.path)).toEqual(["llm.ts"]);
  });

  it("names a wrangler file it could not parse", async () => {
    await writeFile(path.join(dir, "wrangler.toml"), "name = ");
    expect((await scanRepo(dir)).notScanned).toEqual(["wrangler.toml: could not be read or parsed"]);
  });

  it("names a wrangler.jsonc with a syntax error instead of reading the part that parsed", async () => {
    // The JSON parser recovers from the missing comma and would return the name and the AI binding alone.
    await writeFile(path.join(dir, "wrangler.jsonc"), `{ "name": "app", "ai": { "binding": "AI" } "observability": { "enabled": false } }`);
    const facts = await scanRepo(dir);
    expect(facts.wrangler).toEqual([]);
    expect(facts.notScanned).toEqual(["wrangler.jsonc: could not be read or parsed"]);
  });

  it("reads a wrangler.jsonc with comments and trailing commas, as wrangler does", async () => {
    await writeFile(path.join(dir, "wrangler.jsonc"), `{\n  // the app\n  "name": "app",\n  "ai": { "binding": "AI", },\n}\n`);
    const facts = await scanRepo(dir);
    expect(facts.notScanned).toEqual([]);
    expect(facts.wrangler.map((w) => [w.name, w.hasAiBinding])).toEqual([["app", true]]);
  });
});

describe("wrangler environments", () => {
  it("applies each environment's own logging setting to its AI binding, and inherits the top-level one otherwise", async () => {
    await writeFile(
      path.join(dir, "wrangler.jsonc"),
      JSON.stringify({ name: "app", observability: { enabled: true }, env: { production: { ai: { binding: "AI" }, observability: { enabled: false } }, staging: { ai: { binding: "AI" } } } }),
    );
    const w = (await scanRepo(dir)).wrangler[0]!;
    expect(w.aiEnvironments).toEqual([
      { env: "production", observabilityEnabled: false },
      { env: "staging", observabilityEnabled: true },
    ]);
  });
});

describe("account scan exit code", () => {
  type Answer = { status?: number; body: unknown };
  const cloudflare = (answer: (url: string) => Answer | undefined) =>
    vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
      const url = String(input);
      const r = answer(url) ?? emptyAccount(url);
      return new Response(JSON.stringify(r.body), { status: r.status ?? 200 });
    });
  /** A token that reads everything, on an account with nothing in it. */
  const emptyAccount = (url: string): Answer => {
    if (url.endsWith("/user/tokens/verify")) return { body: { result: { status: "active" } } };
    if (url.endsWith("/graphql")) return { body: { data: { viewer: { accounts: [{ aiGatewayRequestsAdaptiveGroups: [] }] } } } };
    return { body: { success: true, result: [], result_info: { total_pages: 0 } } };
  };
  const refused: Answer = { status: 403, body: { errors: [{ message: "Authentication error" }] } };
  const inventory = (url: string) => !url.includes("/ai-gateway/") && !url.endsWith("/graphql") && !url.endsWith("/tokens/verify");
  const openGateway = (url: string): Answer | undefined =>
    url.includes("/ai-gateway/gateways?") ? { body: { success: true, result: [{ id: "gw", authentication: false }], result_info: { total_pages: 1 } } } : undefined;
  const account = (...extra: string[]) => main(["account", "--token", "test-token", "--account", "abc", ...extra]);

  afterEach(() => vi.unstubAllGlobals());

  it("exits 0 when the account was read and nothing fails", async () => {
    cloudflare(() => undefined);
    expect(await account()).toBe(0);
    expect(err).toBe("");
  });

  it("exits 2 when the token is rejected, whatever --fail-on says", async () => {
    cloudflare(() => ({ status: 401, body: { errors: [{ message: "Invalid API Token" }] } }));
    expect(await account()).toBe(2);
    expect(await account("--fail-on", "none")).toBe(2);
    expect(err).toMatch(/No check could be settled for: AI Gateway, Account inventory\./);
  });

  it("exits 2 when a token is accepted but every other request is refused", async () => {
    cloudflare((url) => {
      if (url.endsWith("/workers/scripts")) return { body: { success: true, result: [{ id: "api" }] } };
      return inventory(url) ? refused : undefined;
    });
    out = "";
    expect(await account("--json")).toBe(2);
    expect(JSON.parse(out).sections).toHaveLength(2);
    expect(err).toMatch(/No check could be settled for: Account inventory \(1 Workers, unreadable zones\)\./);
  });

  it("exits 0 for a token that only reads AI Gateway when only the gateway checks are asked for", async () => {
    cloudflare((url) => (inventory(url) ? refused : undefined));
    expect(await account("--only-gateway")).toBe(0);
    expect(await account()).toBe(2);
  });

  it("reads AI Gateway with an account-owned token, which the user token check refuses", async () => {
    cloudflare((url) => (url.endsWith("/user/tokens/verify") ? { status: 401, body: { errors: [{ message: "Invalid API Token" }] } } : undefined));
    expect(await account()).toBe(0);
    expect(await account("--only-gateway")).toBe(0);
    expect(out).toContain("AI Gateway (0 gateways)");
    expect(err).toBe("");
  });

  it("says why the gateways could not be read, not only why the token check refused", async () => {
    cloudflare((url) => (url.endsWith("/user/tokens/verify") || url.includes("/ai-gateway/gateways?") ? refused : undefined));
    out = "";
    expect(await account("--json")).toBe(2);
    const gateway = (JSON.parse(out).sections as { title: string; errors: { endpoint: string }[] }[]).find((s) => s.title === "AI Gateway")!;
    expect(gateway.errors.map((e) => e.endpoint)).toEqual(expect.arrayContaining(["verify", expect.stringContaining("/ai-gateway/gateways")]));
    out = "";
    expect(await account()).toBe(2);
    // The token check is an answer we were given, not a failed connection.
    expect(out).not.toContain("verify: network");
  });

  it("scans the account without AI Gateway, and asks it nothing about AI Gateway", async () => {
    const asked: string[] = [];
    cloudflare((url) => {
      asked.push(url);
      return url.includes("/ai-gateway/") ? refused : undefined;
    });
    out = "";
    expect(await account("--skip-gateway", "--json")).toBe(0);
    expect((JSON.parse(out).sections as { title: string }[]).map((s) => s.title)).toEqual([expect.stringMatching(/^Account inventory/)]);
    expect(asked.filter((url) => url.includes("/ai-gateway/"))).toEqual([]);
    expect(err).toBe("AI Gateway was not scanned (--skip-gateway).\n");
    // A report kept without the log still says so.
    expect(JSON.parse(out).notScanned).toEqual(["AI Gateway (--skip-gateway)"]);
    out = "";
    expect(await account("--skip-gateway")).toBe(0);
    expect(out).toContain("Not scanned: AI Gateway (--skip-gateway)");
  });

  it("still exits 2 without AI Gateway when the account inventory could not be read", async () => {
    cloudflare((url) => (inventory(url) ? refused : undefined));
    expect(await account("--skip-gateway")).toBe(2);
    expect(err).toContain("AI Gateway was not scanned");
    expect(err).toMatch(/No check could be settled for: Account inventory/);
  });

  it("refuses to skip AI Gateway and scan only AI Gateway at once", async () => {
    cloudflare(() => undefined);
    out = "";
    expect(await account("--skip-gateway", "--only-gateway")).toBe(2);
    expect(out).toBe("");
    expect(err).toContain("Use --only-gateway or --skip-gateway, not both.");
  });

  it("still exits 1 for a failing check when the other part could not be read", async () => {
    cloudflare((url) => openGateway(url) ?? (inventory(url) ? refused : undefined));
    expect(await account()).toBe(1);
    // Nothing fails under --fail-on none, but the part not read still does.
    expect(await account("--fail-on", "none")).toBe(2);
  });
});

describe("provider SDK imports", () => {
  const sdkRule = async (file: string, source: string) => {
    await writeFile(path.join(dir, file), source);
    return runChecks("repo", await scanRepo(dir)).find((r) => r.id === "REPO-002")!;
  };

  it.each([
    ["ai.ts", `import { createOpenAI } from "@ai-sdk/openai";`],
    ["claude.ts", `import { anthropic } from "@ai-sdk/anthropic";`],
    ["vertex.ts", `import { createVertexAnthropic } from "@ai-sdk/google-vertex/anthropic";`],
    ["fireworks.ts", `import { fireworks } from "@ai-sdk/fireworks";`],
    ["cerebras.ts", `import { cerebras } from "@ai-sdk/cerebras";`],
    ["deepinfra.ts", `import { deepinfra } from "@ai-sdk/deepinfra";`],
    ["hf.ts", `import { huggingface } from "@ai-sdk/huggingface";`],
    ["voice.ts", `import { elevenlabs } from "@ai-sdk/elevenlabs";`],
    ["claude.py", `from anthropic import Anthropic`],
    ["groq_client.py", `import groq`],
    ["co.py", `import cohere`],
    ["mistral.py", `from mistralai.client import Mistral`],
    ["gemini.py", `from google import genai`],
    ["gemini_list.py", `from google import (\n    auth,  # credentials\n    genai as g,\n)`],
    ["legacy.py", `import google.generativeai as genai`],
    ["several.py", `import os, anthropic as claude`],
    ["bracket.py", `from google import (\n    auth,  # (credentials)\n    genai,\n)`],
    ["continued.py", `import os, \\\n    anthropic`],
    ["windows.py", `\uFEFFimport anthropic\r\n`],
    ["tight.py", `from anthropic import(Anthropic)`],
    ["after_docstring.py", `"""Don't call this twice."""\nfrom anthropic import Anthropic`],
    ["quoted_quotes.py", `quote = '"""'\nimport openai\nother = "'''"`],
    ["hash_in_string.py", `tag = "#"; note = """x"""\nimport openai`],
    ["escaped_quote.py", `name = 'it\\'s'\nimport openai`],
    ["quotes_in_comments.py", `# opens nothing: """\nimport openai\n# """`],
    ["lazy.ts", `const { createOpenAI } = await import("@ai-sdk/openai");`],
    ["lazy_split.ts", `export async function client() {\n  return import(\n    "openai",\n  );\n}`],
  ])("finds the SDK in %s", async (file, source) => {
    const r = await sdkRule(file, source);
    expect([r.status, r.evidence]).toEqual(["fail", [file]]);
  });

  it.each([
    // The npm package "groq" is Sanity's query language.
    ["sanity.ts", `import groq from "groq";`],
    ["types.ts", `import type { ChatCompletionMessageParam } from "openai/resources/chat";`],
    ["types.py", `from anthropic.types import MessageParam`],
    ["own.py", `from providers.anthropic import client\nfrom .cohere import other`],
    ["storage.py", `from google import auth\nfrom google.cloud import storage`],
    // Prose that starts a line with "import" or "from" is not an import.
    ["docstring.py", `"""\nimport the records, groq them by id\nimport data, together with metadata\nimport groq queries by hand\nfrom cohere embeddings we build the index\n"""`],
    // Vercel's UI, MCP and gateway packages call no provider directly.
    ["chat.tsx", `import { useChat } from "@ai-sdk/react";\nimport { createGateway } from "@ai-sdk/gateway";\nimport { createMCPClient } from "@ai-sdk/mcp";`],
    // An example inside a string is not run.
    ["example.py", `"""\nimport os, anthropic\n"""`],
    ["indented_example.py", `def ask():\n    r'''Usage:\n\n    from openai import OpenAI\n    '''`],
    ["value.py", `SNIPPET = f"""\nimport cohere\n"""`],
    ["escaped_end.py", `"""\nClose with \\"""\nimport openai\n"""`],
    ["continued_string.py", `hint = "run \\\r\nimport openai"`],
    ["never_closed.py", `"""\nimport openai`],
  ])("does not take %s for a provider SDK", async (file, source) => {
    expect((await sdkRule(file, source)).status).toBe("not_applicable");
  });

  it.each([
    ["clause.ts", `import {\n  OpenAI,\n  toFile, // (for uploads); size = 1\n} from "openai";`],
    ["split.ts", `import\n  OpenAI\nfrom\n  "openai";`],
    ["reexport.ts", `export const a = 1\nexport * from "openai";`],
    ["types_export.ts", `export type {\n  ChatModel,\n} from "openai";`],
    ["side_effect.ts", `export const a = 1\nimport "openai";`],
    ["indented.ts", `export default 1\n\n\n    import OpenAI from "openai";`],
    ["crlf.ts", `export const a = 1\r\n\r\nimport OpenAI from "openai";\r\n`],
    ["alias.go", `import openai "example.com/go-openai"`],
  ])("reads the statement in %s", async (file, source) => {
    expect((await sdkRule(file, source)).status).toBe("fail");
  });

  // Each line or space here once made the rest of the file be read again, which took minutes for a file within the size limit.
  it.each([
    ["Python lists that are never closed", "a.py", "import(\n".repeat(24_000), "import openai"],
    ["export lines with no from", "a.ts", "export a\n".repeat(20_000), `import OpenAI from "openai";`],
    ["blank lines", "a.ts", `${"\n".repeat(30_000)}x`, `import OpenAI from "openai";`],
    ["a long run of spaces", "a.ts", `import ${" ".repeat(3000)}`, `import OpenAI from "openai";`],
  ])("scans a file of %s in time that grows with its size", async (_what, file, filler, statement) => {
    // The filler comes last: a statement after it would end the first pass there, and nothing would be read twice.
    await writeFile(path.join(dir, file), `${statement}\n${filler}`);
    const started = performance.now();
    const facts = await scanRepo(dir);
    expect(performance.now() - started).toBeLessThan(2000);
    expect(facts.files[0]!.imports).toContain("openai");
  });

  it("counts an MCP package loaded with import() as MCP server code", async () => {
    await writeFile(path.join(dir, "mcp.ts"), `export const load = () => import("@cloudflare/mcp-agent");`);
    expect(runChecks("repo", await scanRepo(dir)).find((r) => r.id === "REPO-005")!.status).toBe("fail");
  });

  it("takes a base URL from the AI binding as a gateway reference", async () => {
    const source = `import { createOpenAI } from "@ai-sdk/openai";\nconst openai = createOpenAI({ baseURL: await env.AI.gateway("my-gw").getUrl("openai") });`;
    expect((await sdkRule("binding.ts", source)).status).toBe("pass");
  });

  it("does not take that base URL as a gateway for env.AI.run calls in the same file", async () => {
    const source = `import OpenAI from "openai";
const openai = new OpenAI({ baseURL: await env.AI.gateway("my-gw").getUrl("openai") });
export const run = (prompt) => env.AI.run("@cf/meta/llama-3-8b-instruct", { prompt });`;
    await writeFile(path.join(dir, "both.ts"), source);
    const results = runChecks("repo", await scanRepo(dir));
    expect(["REPO-002", "REPO-003"].map((id) => results.find((r) => r.id === id)!.status)).toEqual(["pass", "fail"]);
  });
});
