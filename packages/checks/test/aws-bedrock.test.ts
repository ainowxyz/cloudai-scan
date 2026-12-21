import { describe, expect, it } from "vitest";
import { runChecks, type AwsBedrockFacts } from "../src/index.js";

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
  it("passes every rule when Bedrock controls are configured", () => {
    const res = byId(passingFacts);
    for (const id of ["BDK-001", "BDK-002", "BDK-003", "BDK-004", "BDK-005", "BDK-006"]) {
      expect(res.get(id)?.status, id).toBe("pass");
    }
    expect(res.get("BDK-006")?.table?.rows.length).toBe(2);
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

  it("reports unverifiable (not readable) when endpoints fail", () => {
    const res = byId({ region: "us-east-1", collectedAt: "2026-12-21T00:00:00Z" });
    for (const id of ["BDK-001", "BDK-002", "BDK-003", "BDK-004", "BDK-005", "BDK-006"]) {
      expect(res.get(id)?.status, id).toBe("unverifiable");
    }
  });

  it("reports not_applicable when optional resources do not exist", () => {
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
