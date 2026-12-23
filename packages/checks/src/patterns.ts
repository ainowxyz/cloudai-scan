/** Shared detection patterns for Workers, repo scans and connectors. Names and hostnames only; never secret values. */

export const PROVIDER_KEY_NAME = /(OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_(GENAI|AI|GENERATIVE)|MISTRAL|COHERE|HUGGING[_ ]?FACE|HF_TOKEN|OPENROUTER|GROQ|TOGETHER|PERPLEXITY|XAI|DEEPSEEK|REPLICATE|AZURE_OPENAI)/i;

/** Direct model-provider API hosts. Calls to these bypass any gateway. */
export const PROVIDER_HOSTS = [
  "api.openai.com",
  "api.anthropic.com",
  "generativelanguage.googleapis.com",
  "aiplatform.googleapis.com",
  "api.mistral.ai",
  "api.cohere.com",
  "api.cohere.ai",
  "api-inference.huggingface.co",
  "router.huggingface.co",
  "openrouter.ai",
  "api.groq.com",
  "api.together.xyz",
  "api.perplexity.ai",
  "api.x.ai",
  "api.deepseek.com",
  "api.replicate.com",
  "bedrock-runtime",
  "openai.azure.com",
];

/** A provider host or one of its subdomains. A name without a dot (bedrock-runtime) is the first label of a regional host. */
export function isProviderHost(host: string): boolean {
  const h = host.toLowerCase();
  return PROVIDER_HOSTS.some((p) => (p.includes(".") ? h === p || h.endsWith(`.${p}`) : h.startsWith(`${p}.`)));
}

export const GATEWAY_HOSTS = ["gateway.ai.cloudflare.com", "/ai-gateway/", "ai-gateway"];

/**
 * The Vercel AI SDK's packages for one provider each, `@ai-sdk/<name>`. Named one by one: most other packages in that
 * scope (UI hooks, MCP, telemetry, the gateway) call no provider, so a new provider is added here.
 */
const AI_SDK_PROVIDERS = [
  "alibaba", "amazon-bedrock", "anthropic", "anthropic-aws", "assemblyai", "azure", "baseten", "black-forest-labs", "bytedance", "cartesia",
  "cerebras", "cohere", "deepgram", "deepinfra", "deepseek", "elevenlabs", "fal", "fireworks", "fish-audio", "gladia", "gmicloud", "google",
  "google-vertex", "groq", "heygen", "huggingface", "hume", "inworld", "klingai", "liquid", "lmnt", "luma", "meta", "minimax", "mistral",
  "moonshotai", "openai", "parallel", "perplexity", "prodia", "quiverai", "replicate", "revai", "scaledown", "subquadratic", "tencent", "togetherai",
  "topaz", "typesafe-ai", "vercel", "voyage", "xai", "zai",
];

/** SDK packages that call providers directly unless configured with a gateway base URL. */
export const PROVIDER_SDKS = ["openai", "@anthropic-ai/sdk", "@google/generative-ai", "@google/genai", "@mistralai/mistralai", "cohere-ai", "groq-sdk", "@huggingface/inference", "together-ai", ...AI_SDK_PROVIDERS.map((p) => `@ai-sdk/${p}`)];

/** The same for Python modules. A separate list: in JavaScript some of these names are other packages (`groq` is Sanity's query language). */
export const PYTHON_PROVIDER_SDKS = ["openai", "anthropic", "google.genai", "google.generativeai", "mistralai", "cohere", "groq", "together"];

/** Whether an import in the file at `path` brings in a provider SDK. The path says which language the name is in. */
export function importsProviderSdk(path: string, specifier: string): boolean {
  // A Python submodule counts (`mistralai.client` holds the client), except one that only holds types.
  if (path.endsWith(".py")) return !/\.types(\.|$)/.test(specifier) && PYTHON_PROVIDER_SDKS.some((m) => specifier === m || specifier.startsWith(`${m}.`));
  // In JavaScript only the AI SDK counts by subpath (`@ai-sdk/google-vertex/anthropic`): elsewhere a subpath is mostly types and helpers.
  return PROVIDER_SDKS.some((p) => specifier === p || (p.startsWith("@ai-sdk/") && specifier.startsWith(`${p}/`)));
}

export const MCP_PACKAGES = ["@modelcontextprotocol/sdk", "agents/mcp", "@cloudflare/mcp-agent", "workers-mcp"];

/** Value shapes that look like live provider credentials. Used only to flag plaintext config; values are never reported. */
export const SECRET_VALUE = /^(sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{30,}|hf_[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9]{20,}|xai-[A-Za-z0-9]{20,})$/;

export function looksLikeMcp(name: string): boolean {
  return /(^|[-_])mcp([-_]|$)/i.test(name);
}
