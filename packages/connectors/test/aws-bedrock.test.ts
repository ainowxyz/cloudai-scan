import { runChecks } from "@cloudaisecurity/checks";
import { afterEach, describe, expect, it, vi } from "vitest";
import { assertReadOnly, awsBedrockConnector, parseAwsBedrockCredentials, redact, signAwsGetHeaders } from "../src/index.js";

const CREDS = {
  accountId: "us-east-1",
  secret: "AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
};

afterEach(() => {
  vi.restoreAllMocks();
});

describe("aws-bedrock allow-list, SigV4 signing and credential parsing", () => {
  it("refuses non-GET methods, runtime invoke endpoints and invalid regions", () => {
    expect(() => assertReadOnly("https://bedrock.us-east-1.amazonaws.com/logging/modelinvocations", "GET")).not.toThrow();
    expect(() => assertReadOnly("https://bedrock.us-east-1.amazonaws.com/custom-models/my-model", "GET")).not.toThrow();
    expect(() => assertReadOnly("https://bedrock.us-east-1.amazonaws.com/model-customization-jobs/job-1", "GET")).not.toThrow();
    expect(() => assertReadOnly("https://bedrock.us-east-1.amazonaws.com/logging/modelinvocations", "PUT")).toThrow(/allow-list/);
    expect(() => assertReadOnly("https://bedrock.us-east-1.amazonaws.com/guardrails", "POST")).toThrow(/allow-list/);
    expect(() => assertReadOnly("https://bedrock.us-east-1.amazonaws.com/guardrails/gr-1", "DELETE")).toThrow(/allow-list/);
    expect(() => assertReadOnly("https://bedrock-runtime.us-east-1.amazonaws.com/model/claude/invoke", "POST")).toThrow(/allow-list/);
    expect(() => assertReadOnly("https://bedrock.evil.com/guardrails", "GET")).toThrow(/allow-list/);
  });

  it("signs GET requests with AWS4-HMAC-SHA256 and redacts AWS keys", async () => {
    const headers = await signAwsGetHeaders({
      url: "https://bedrock.us-east-1.amazonaws.com/guardrails?maxResults=50",
      region: "us-east-1",
      service: "bedrock",
      accessKeyId: "AKIAIOSFODNN7EXAMPLE",
      secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      now: new Date("2026-12-21T12:00:00Z"),
    });
    expect(headers["x-amz-date"]).toBe("20261221T120000Z");
    const auth = headers.authorization ?? "";
    expect(auth).toMatch(/^AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE\/20261221\/us-east-1\/bedrock\/aws4_request, SignedHeaders=host;x-amz-date, Signature=[a-f0-9]{64}$/);
    expect(redact(auth)).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(redact(auth)).not.toMatch(/Signature=[a-f0-9]{32,}/);
  });

  it("double-encodes ARN path segments in SigV4 canonical URI for non-S3 services", async () => {
    const encodedArn = encodeURIComponent("arn:aws:bedrock:us-east-1:123456789012:custom-model/my-model");
    const url = `https://bedrock.us-east-1.amazonaws.com/custom-models/${encodedArn}`;
    const headers = await signAwsGetHeaders({
      url,
      region: "us-east-1",
      service: "bedrock",
      accessKeyId: "AKIAIOSFODNN7EXAMPLE",
      secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      now: new Date("2026-12-21T12:00:00Z"),
    });

    const enc = new TextEncoder();
    const hex = (buf: ArrayBuffer) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
    const sha256 = async (s: string) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
    const hmac = async (key: ArrayBuffer | Uint8Array, data: string) => {
      const raw = key instanceof Uint8Array ? key.slice().buffer : key;
      const k = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      return crypto.subtle.sign("HMAC", k, enc.encode(data));
    };

    const doubleEncodedCanonicalUri = `/custom-models/${encodeURIComponent(encodedArn)}`;
    const canonicalReq = [
      "GET",
      doubleEncodedCanonicalUri,
      "",
      "host:bedrock.us-east-1.amazonaws.com\nx-amz-date:20261221T120000Z\n",
      "host;x-amz-date",
      await sha256(""),
    ].join("\n");
    const scope = "20261221/us-east-1/bedrock/aws4_request";
    const stringToSign = ["AWS4-HMAC-SHA256", "20261221T120000Z", scope, await sha256(canonicalReq)].join("\n");
    const kDate = await hmac(enc.encode("AWS4wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"), "20261221");
    const kRegion = await hmac(kDate, "us-east-1");
    const kService = await hmac(kRegion, "bedrock");
    const kSigning = await hmac(kService, "aws4_request");
    const expectedSig = hex(await hmac(kSigning, stringToSign));

    expect(headers.authorization).toBe(
      `AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/${scope}, SignedHeaders=host;x-amz-date, Signature=${expectedSig}`,
    );
  });

  it("validates region and AWS key format", () => {
    expect(parseAwsBedrockCredentials({ accountId: "bad-region", secret: CREDS.secret })).toHaveProperty("error");
    expect(parseAwsBedrockCredentials({ accountId: "us-east-1", secret: "not-a-valid-key" })).toHaveProperty("error");
    expect(parseAwsBedrockCredentials(CREDS)).toEqual({
      region: "us-east-1",
      accessKeyId: "AKIAIOSFODNN7EXAMPLE",
      secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    });
  });
});

describe("awsBedrockConnector verify and collect", () => {
  it("verifies and collects recorded Bedrock control-plane responses including versioned GetGuardrail and detail calls", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL) => {
        const url = String(input);
        if (url.endsWith("/logging/modelinvocations")) {
          return new Response(
            JSON.stringify({ loggingConfig: { s3Config: { bucketName: "bedrock-logs" }, textDataDeliveryEnabled: true } }),
            { status: 200 },
          );
        }
        // Require guardrailVersion query param (Tessl 5004036272)
        if (url.includes("/guardrails/gr-1?guardrailVersion=1")) {
          return new Response(
            JSON.stringify({
              guardrailId: "gr-1",
              name: "prod-guardrail",
              kmsKeyArn: "arn:aws:kms:us-east-1:123456789012:key/abc",
              contentPolicy: {
                filters: [
                  { type: "HATE", inputStrength: "HIGH", outputStrength: "HIGH" },
                  { type: "PROMPT_ATTACK", inputStrength: "HIGH", outputStrength: "NONE" },
                ],
              },
              sensitiveInformationPolicy: { piiEntities: [{ type: "EMAIL", action: "BLOCK" }] },
            }),
            { status: 200 },
          );
        }
        if (url.endsWith("/guardrails")) {
          return new Response(JSON.stringify({ guardrails: [{ id: "gr-1", name: "prod-guardrail", version: "DRAFT" }] }), { status: 200 });
        }
        if (url.endsWith("/guardrails?guardrailIdentifier=gr-1")) {
          return new Response(JSON.stringify({ guardrails: [{ id: "gr-1", version: "DRAFT" }, { id: "gr-1", version: "1" }] }), { status: 200 });
        }
        if (url.endsWith("/custom-models")) {
          return new Response(JSON.stringify({ modelSummaries: [{ modelArn: "cm-1", modelName: "acme-ft", baseModelArn: "base-1" }] }), { status: 200 });
        }
        if (url.endsWith("/custom-models/cm-1")) {
          return new Response(JSON.stringify({ modelName: "acme-ft", modelKmsKeyArn: "arn:aws:kms:us-east-1:123:key/cm" }), { status: 200 });
        }
        if (url.endsWith("/model-customization-jobs")) {
          return new Response(JSON.stringify({ modelCustomizationJobSummaries: [{ jobArn: "job-1", jobName: "ft-job" }] }), { status: 200 });
        }
        if (url.endsWith("/model-customization-jobs/job-1")) {
          return new Response(
            JSON.stringify({ jobName: "ft-job", outputModelKmsKeyArn: "arn:aws:kms:us-east-1:123:key/job", vpcConfig: { subnetIds: ["subnet-1"] } }),
            { status: 200 },
          );
        }
        // As AWS answers: without a type it lists its own cross-region profiles, not the account's.
        if (url.endsWith("/inference-profiles")) {
          return new Response(
            JSON.stringify({
              inferenceProfileSummaries: [{ inferenceProfileId: "us.anthropic.claude-sonnet-4-5-v1:0", type: "SYSTEM_DEFINED" }],
            }),
            { status: 200 },
          );
        }
        if (url.endsWith("/inference-profiles?type=APPLICATION")) {
          return new Response(
            JSON.stringify({
              inferenceProfileSummaries: [
                {
                  inferenceProfileId: "ab12cd34ef56",
                  inferenceProfileName: "claims-team",
                  type: "APPLICATION",
                  models: [{ modelArn: "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-haiku-20240307-v1:0" }],
                },
              ],
              nextToken: "page2",
            }),
            { status: 200 },
          );
        }
        if (url.endsWith("/inference-profiles?type=APPLICATION&nextToken=page2")) {
          return new Response(
            JSON.stringify({ inferenceProfileSummaries: [{ inferenceProfileId: "gh78", type: "APPLICATION" }] }),
            { status: 200 },
          );
        }
        if (url.endsWith("/provisioned-model-throughputs")) {
          return new Response(
            JSON.stringify({
              provisionedModelSummaries: [
                {
                  provisionedModelName: "claims-pt",
                  modelArn: "arn:aws:bedrock:us-east-1:123456789012:custom-model/base/abc",
                  foundationModelArn: "arn:aws:bedrock:us-east-1::foundation-model/amazon.titan-text-express-v1",
                  status: "InService",
                },
              ],
            }),
            { status: 200 },
          );
        }
        return new Response("not found", { status: 404 });
      }),
    );

    const v = await awsBedrockConnector.verify(CREDS);
    expect(v.ok).toBe(true);
    expect(v.permissions).toEqual(["bedrock:GetModelInvocationLoggingConfiguration"]);

    const collected = await awsBedrockConnector.collect(CREDS, new Date("2026-12-21T00:00:00Z"));
    expect(collected.errors).toEqual([]);
    expect(collected.facts.guardrails).toEqual([
      {
        id: "gr-1",
        name: "prod-guardrail",
        version: "1",
        hasContentFilter: true,
        hasPromptAttackFilter: true,
        hasTopicPolicy: false,
        hasSensitiveInfoFilter: true,
        hasKmsKey: true,
      },
    ]);
    expect(collected.facts.customModels).toEqual([{ name: "acme-ft", baseModelArn: "base-1", hasKmsKey: true }]);
    expect(collected.facts.customizationJobs).toEqual([{ name: "ft-job", hasKmsKey: true, hasVpcConfig: true }]);
    expect(collected.facts.inferenceProfiles).toEqual([
      {
        id: "ab12cd34ef56",
        type: "APPLICATION",
        name: "claims-team",
        modelArns: ["arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-haiku-20240307-v1:0"],
      },
      { id: "gh78", type: "APPLICATION", name: null, modelArns: [] },
    ]);
    expect(collected.facts.provisionedThroughputs).toEqual([
      {
        modelArn: "arn:aws:bedrock:us-east-1:123456789012:custom-model/base/abc",
        status: "InService",
        name: "claims-pt",
        foundationModelArn: "arn:aws:bedrock:us-east-1::foundation-model/amazon.titan-text-express-v1",
      },
    ]);
  });

  it("ignores detect-only (action NONE) and disabled guardrail filters across content, topic, and sensitive-info policies", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL) => {
        const url = String(input);
        if (url.endsWith("/logging/modelinvocations")) {
          return new Response(JSON.stringify({}), { status: 200 });
        }
        if (url.includes("/guardrails/gr-detect?guardrailVersion=1")) {
          return new Response(
            JSON.stringify({
              guardrailId: "gr-detect",
              name: "detect-only-guardrail",
              contentPolicy: {
                filters: [
                  {
                    type: "HATE",
                    inputStrength: "HIGH",
                    outputStrength: "HIGH",
                    inputAction: "NONE",
                    outputAction: "NONE",
                  },
                  {
                    type: "PROMPT_ATTACK",
                    inputStrength: "HIGH",
                    outputStrength: "NONE",
                    inputEnabled: false,
                  },
                ],
              },
              topicPolicy: {
                topics: [
                  { name: "financial-advice", type: "DENY", inputAction: "NONE", outputAction: "NONE" },
                  { name: "medical-advice", type: "DENY", inputEnabled: false, outputEnabled: false },
                ],
              },
              sensitiveInformationPolicy: {
                piiEntities: [
                  { type: "EMAIL", action: "NONE" },
                  { type: "SSN", action: "BLOCK", inputEnabled: false, outputEnabled: false },
                ],
                regexes: [{ name: "custom-secret", action: "BLOCK", inputAction: "NONE", outputAction: "NONE" }],
              },
            }),
            { status: 200 },
          );
        }
        if (url.endsWith("/guardrails")) {
          return new Response(JSON.stringify({ guardrails: [{ id: "gr-detect", name: "detect-only-guardrail", version: "DRAFT" }] }), {
            status: 200,
          });
        }
        if (url.endsWith("/guardrails?guardrailIdentifier=gr-detect")) {
          return new Response(JSON.stringify({ guardrails: [{ id: "gr-detect", version: "DRAFT" }, { id: "gr-detect", version: "1" }] }), {
            status: 200,
          });
        }
        if (url.endsWith("/custom-models")) return new Response(JSON.stringify({ modelSummaries: [] }), { status: 200 });
        if (url.endsWith("/model-customization-jobs"))
          return new Response(JSON.stringify({ modelCustomizationJobSummaries: [] }), { status: 200 });
        if (url.endsWith("/inference-profiles?type=APPLICATION"))
          return new Response(JSON.stringify({ inferenceProfileSummaries: [] }), { status: 200 });
        if (url.endsWith("/provisioned-model-throughputs"))
          return new Response(JSON.stringify({ provisionedModelSummaries: [] }), { status: 200 });
        return new Response("not found", { status: 404 });
      }),
    );

    const collected = await awsBedrockConnector.collect(CREDS, new Date("2026-12-21T00:00:00Z"));
    expect(collected.errors).toEqual([]);
    expect(collected.facts.guardrails).toEqual([
      {
        id: "gr-detect",
        name: "detect-only-guardrail",
        version: "1",
        hasContentFilter: false,
        hasPromptAttackFilter: false,
        hasTopicPolicy: false,
        hasSensitiveInfoFilter: false,
        hasKmsKey: false,
      },
    ]);
  });
});

/**
 * Recorded guardrail responses. `versions` are the numbered ones AWS lists beside DRAFT; `details` answers
 * GetGuardrail by version, and a number there is the status AWS refused it with.
 */
function stubGuardrails(guardrails: Record<string, { versions: string[] | number; details: Record<string, object | number> }>) {
  const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
  const refused = (status: number) => new Response(JSON.stringify({ message: "refused" }), { status });
  const arn = (id: string) => `arn:aws:bedrock:us-east-1:123456789012:guardrail/${id}`;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL) => {
      const u = new URL(String(input));
      if (u.pathname === "/guardrails") {
        const of = u.searchParams.get("guardrailIdentifier");
        if (of === null) return json({ guardrails: Object.keys(guardrails).map((id) => ({ id, arn: arn(id), name: id, version: "DRAFT" })) });
        const { versions } = guardrails[of.split("/")[1]!]!;
        return typeof versions === "number" ? refused(versions) : json({ guardrails: ["DRAFT", ...versions].map((version) => ({ version })) });
      }
      if (u.pathname.startsWith("/guardrails/")) {
        const id = u.pathname.split("/")[2]!;
        const detail = guardrails[id]!.details[u.searchParams.get("guardrailVersion")!] ?? 404;
        return typeof detail === "number" ? refused(detail) : json({ guardrailId: id, name: id, ...detail });
      }
      const empty: Record<string, object> = {
        "/logging/modelinvocations": {},
        "/custom-models": { modelSummaries: [] },
        "/model-customization-jobs": { modelCustomizationJobSummaries: [] },
        "/inference-profiles": { inferenceProfileSummaries: [] },
        "/provisioned-model-throughputs": { provisionedModelSummaries: [] },
      };
      return json(empty[u.pathname]);
    }),
  );
}

const promptAttack = { contentPolicy: { filters: [{ type: "PROMPT_ATTACK", inputStrength: "HIGH", outputStrength: "NONE" }] } };
const piiBlock = { sensitiveInformationPolicy: { piiEntities: [{ type: "EMAIL", action: "ANONYMIZE" }] } };
const collectChecks = async () => {
  const collected = await awsBedrockConnector.collect(CREDS, new Date("2026-12-21T00:00:00Z"));
  return { collected, results: new Map(runChecks("aws-bedrock", collected.facts).map((r) => [r.id, r])) };
};

describe("awsBedrockConnector guardrail versions", () => {
  it("evaluates the latest published version, not the working draft", async () => {
    stubGuardrails({ gr1: { versions: ["2", "10", "9"], details: { DRAFT: promptAttack, "10": {} } } });
    const { collected, results } = await collectChecks();
    expect(collected.errors).toEqual([]);
    expect(collected.facts.guardrails?.[0]).toMatchObject({ version: "10", hasPromptAttackFilter: false });
    expect(results.get("BDK-003")?.status).toBe("fail");
  });

  it("reads the working draft of a guardrail that was never published, and says so", async () => {
    stubGuardrails({ gr1: { versions: [], details: { DRAFT: promptAttack } } });
    const { collected, results } = await collectChecks();
    expect(collected.facts.guardrails?.[0]).toMatchObject({ version: "DRAFT", hasPromptAttackFilter: true });
    expect(results.get("BDK-003")?.observed).toContain("Working draft read for 1 guardrail with no published version");
  });

  it("does not fall back to the draft when the versions cannot be listed", async () => {
    stubGuardrails({ gr1: { versions: 403, details: { DRAFT: promptAttack } } });
    const { collected, results } = await collectChecks();
    expect(collected.facts.guardrails).toEqual([]);
    expect(collected.facts.guardrailsUnreadableCount).toBe(1);
    expect(results.get("BDK-003")?.status).toBe("unverifiable");
  });
});

describe("BDK-007 from recorded responses", () => {
  it("passes on a sensitive-information filter, which no longer passes BDK-002", async () => {
    stubGuardrails({ gr1: { versions: ["1"], details: { "1": piiBlock } } });
    const { results } = await collectChecks();
    expect(results.get("BDK-007")?.status).toBe("pass");
    expect(results.get("BDK-002")?.status).toBe("fail");
  });

  it("fails when no guardrail has one", async () => {
    stubGuardrails({ gr1: { versions: ["1"], details: { "1": promptAttack } } });
    const { results } = await collectChecks();
    expect(results.get("BDK-007")?.status).toBe("fail");
    expect(results.get("BDK-002")?.status).toBe("pass");
  });

  it("is not readable when a guardrail could not be inspected", async () => {
    stubGuardrails({ gr1: { versions: ["1"], details: { "1": 403 } } });
    const { results } = await collectChecks();
    expect(results.get("BDK-007")?.status).toBe("unverifiable");
  });
});
