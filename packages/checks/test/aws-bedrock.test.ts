import { describe, expect, it } from "vitest";
import { buildAnswers, runChecks, type AwsBedrockFacts } from "../src/index.js";

const byId = (facts: AwsBedrockFacts) => new Map(runChecks("aws-bedrock", facts).map((r) => [r.id, r]));

const passingFacts: AwsBedrockFacts = {
  region: "us-east-1",
  invocationLogging: { s3Enabled: true, cloudWatchEnabled: false, textDataDeliveryEnabled: true },
  guardrails: [
    {
      id: "gr-1",
      name: "prod-guardrail",
      hasContentFilter: true,
      hasPromptAttackFilter: true,
      hasTopicPolicy: true,
      hasSensitiveInfoFilter: true,
      hasKmsKey: true,
    },
  ],
  customModels: [{ name: "acme-ft-1", baseModelArn: "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude", hasKmsKey: true }],
  customizationJobs: [{ name: "job-1", hasKmsKey: true, hasVpcConfig: true }],
  inferenceProfiles: [{ id: "us.anthropic.claude-sonnet-4-5-v1:0", type: "SYSTEM_DEFINED" }],
  provisionedThroughputs: [],
  collectedAt: "2026-12-21T00:00:00Z",
};

describe("AWS Bedrock checks (BDK-001..BDK-006)", () => {
  it("passes every rule when Bedrock controls are configured and feeds buildAnswers", () => {
    const results = runChecks("aws-bedrock", passingFacts);
    const res = new Map(results.map((r) => [r.id, r]));
    for (const id of ["BDK-001", "BDK-002", "BDK-003", "BDK-004", "BDK-005", "BDK-006"]) {
      expect(res.get(id)?.status, id).toBe("pass");
    }
    expect(res.get("BDK-006")?.table?.rows.length).toBe(2);

    // Tessl 5004036297: BDK checks must be recognized by buildAnswers CATALOGUE
    const built = buildAnswers({
      providers: ["aws-bedrock"],
      accountCount: 1,
      results: results.map((r) => ({ checkId: r.id, provider: r.provider, status: r.status, summary: r.summary, observed: r.observed, table: r.table })),
      statements: [],
    });
    const gai20 = built.answers.find((a) => a.id === "GAI-20");
    expect(gai20?.observed.some((o) => o.checkId === "BDK-001")).toBe(true);
  });

  it("fails BDK-001..BDK-005 when controls are missing or weak", () => {
    const res = byId({
      region: "us-east-1",
      invocationLogging: { s3Enabled: false, cloudWatchEnabled: false, textDataDeliveryEnabled: null },
      guardrails: [
        {
          id: "gr-weak",
          name: "empty-guardrail",
          hasContentFilter: false,
          hasPromptAttackFilter: false,
          hasTopicPolicy: false,
          hasSensitiveInfoFilter: false,
          hasKmsKey: false,
        },
      ],
      customModels: [{ name: "unencrypted-ft", baseModelArn: null, hasKmsKey: false }],
      customizationJobs: [{ name: "no-vpc-job", hasKmsKey: false, hasVpcConfig: false }],
      inferenceProfiles: [],
      provisionedThroughputs: [],
      collectedAt: "2026-12-21T00:00:00Z",
    });
    for (const id of ["BDK-001", "BDK-002", "BDK-003", "BDK-004", "BDK-005"]) {
      expect(res.get(id)?.status, id).toBe("fail");
    }
    expect(res.get("BDK-006")?.status).toBe("pass");
  });

  it("reports unverifiable when endpoints fail, guardrail details fail, or BDK-006 has partial empty reads", () => {
    const res = byId({ region: "us-east-1", collectedAt: "2026-12-21T00:00:00Z" });
    for (const id of ["BDK-001", "BDK-002", "BDK-003", "BDK-004", "BDK-005", "BDK-006"]) {
      expect(res.get(id)?.status, id).toBe("unverifiable");
    }

    // Tessl 5004036272, 5004036288, 5004036308
    const partial = byId({
      region: "us-east-1",
      guardrails: [],
      guardrailsUnreadableCount: 2,
      customModels: [{ name: "m1", baseModelArn: null, hasKmsKey: null }],
      customizationJobs: [],
      inferenceProfiles: [],
      // provisionedThroughputs omitted (unreadable)
      collectedAt: "2026-12-21T00:00:00Z",
    });
    expect(partial.get("BDK-002")?.status).toBe("unverifiable");
    expect(partial.get("BDK-003")?.status).toBe("unverifiable");
    expect(partial.get("BDK-004")?.status).toBe("unverifiable");
    expect(partial.get("BDK-005")?.status).toBe("unverifiable");
    expect(partial.get("BDK-006")?.summary).toContain("provisioned throughputs not readable");

    const emptyPartial = byId({
      region: "us-east-1",
      inferenceProfiles: [],
      collectedAt: "2026-12-21T00:00:00Z",
    });
    expect(emptyPartial.get("BDK-006")?.status).toBe("unverifiable");
  });

  it("reports not_applicable when all optional resources were read and empty", () => {
    const res = byId({
      region: "eu-west-1",
      invocationLogging: { s3Enabled: true, cloudWatchEnabled: false, textDataDeliveryEnabled: true },
      guardrails: [],
      customModels: [],
      customizationJobs: [],
      inferenceProfiles: [],
      provisionedThroughputs: [],
      collectedAt: "2026-12-21T00:00:00Z",
    });
    expect(res.get("BDK-003")?.status).toBe("not_applicable");
    expect(res.get("BDK-004")?.status).toBe("not_applicable");
    expect(res.get("BDK-005")?.status).toBe("not_applicable");
    expect(res.get("BDK-006")?.status).toBe("not_applicable");
  });
});
