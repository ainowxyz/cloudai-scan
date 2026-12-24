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
  inferenceProfiles: [{ id: "ab12cd34ef56", type: "APPLICATION" }],
  provisionedThroughputs: [],
  collectedAt: "2026-12-21T00:00:00Z",
};

describe("AWS Bedrock checks (BDK-001..BDK-007)", () => {
  it("passes every rule when Bedrock controls are configured and feeds buildAnswers", () => {
    const results = runChecks("aws-bedrock", passingFacts);
    const res = new Map(results.map((r) => [r.id, r]));
    for (const id of ["BDK-001", "BDK-002", "BDK-003", "BDK-004", "BDK-005", "BDK-006", "BDK-007"]) {
      expect(res.get(id)?.status, id).toBe("pass");
    }
    expect(res.get("BDK-006")?.table?.rows.length).toBe(2);

    // Tessl 5004036297: BDK checks must be recognized by buildAnswers CATALOGUE
    const built = buildAnswers({
      providers: ["aws-bedrock"],
      results: results.map((r) => ({ checkId: r.id, provider: r.provider, status: r.status, summary: r.summary, observed: r.observed, table: r.table })),
      statements: [],
    });
    const gai20 = built.answers.find((a) => a.id === "GAI-20");
    expect(gai20?.observed.some((o) => o.checkId === "BDK-001")).toBe(true);
  });

  it("fails BDK-001..BDK-005 and BDK-007 when controls are missing or weak", () => {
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
    for (const id of ["BDK-001", "BDK-002", "BDK-003", "BDK-004", "BDK-005", "BDK-007"]) {
      expect(res.get(id)?.status, id).toBe("fail");
    }
    expect(res.get("BDK-006")?.status).toBe("pass");
  });

  it("says when a profile's models sit in other regions than the one that was read", () => {
    const arn = (region: string) => `arn:aws:bedrock:${region}::foundation-model/anthropic.claude-3-haiku-20240307-v1:0`;
    const read = (modelArns: string[]) =>
      byId({ ...passingFacts, region: "us-east-1", customModels: [], provisionedThroughputs: [], inferenceProfiles: [{ id: "ab12cd34ef56", type: "APPLICATION", modelArns }] }).get("BDK-006")!;

    const across = read([arn("us-east-1"), arn("us-west-2")]);
    expect(across.observed?.[0]).toContain("in us-east-1, may be processed in other regions");
    expect(across.table?.rows[0]?.values[1]).toBe("us-east-1, may use other regions");

    const local = read([arn("us-east-1")]);
    expect(local.observed?.[0]).not.toContain("other regions");
    expect(local.table?.rows[0]?.values[1]).toBe("us-east-1");
  });

  // Facts saved before the list was narrowed to the account's own profiles also hold AWS's cross-region ones.
  it("counts only application inference profiles, whatever the saved facts hold", () => {
    const systemOnly = byId({ ...passingFacts, customModels: [], provisionedThroughputs: [], inferenceProfiles: [{ id: "us.anthropic.claude", type: "SYSTEM_DEFINED" }] });
    expect(systemOnly.get("BDK-006")?.status).toBe("not_applicable");
    const mixed = byId({
      ...passingFacts,
      customModels: [],
      provisionedThroughputs: [],
      inferenceProfiles: [{ id: "us.anthropic.claude", type: "SYSTEM_DEFINED" }, { id: "ab12cd34ef56", type: "APPLICATION" }],
    });
    expect(mixed.get("BDK-006")?.summary).toContain("1 Bedrock model resource");
  });

  it("reports unverifiable when endpoints fail, guardrail details fail, or BDK-006 has partial empty reads", () => {
    const res = byId({ region: "us-east-1", collectedAt: "2026-12-21T00:00:00Z" });
    for (const id of ["BDK-001", "BDK-002", "BDK-003", "BDK-004", "BDK-005", "BDK-006", "BDK-007"]) {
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
    expect(res.get("BDK-007")?.status).toBe("not_applicable");
  });

  it("BDK-006 publishes counts and foundation model names, never the customer's names or ARNs", () => {
    const fm = (region: string, id: string) => `arn:aws:bedrock:${region}::foundation-model/${id}`;
    const own = "arn:aws:bedrock:us-east-1:123456789012:custom-model/amazon.titan-text-express-v1:0:8k/abc123";
    const haiku = "anthropic.claude-3-haiku-20240307-v1:0";
    const titan = "amazon.titan-text-express-v1:0:8k";
    const res = byId({
      region: "us-east-1",
      inferenceProfiles: [
        { id: "ab12", type: "APPLICATION", name: "contoso-claims", modelArns: [fm("us-east-1", haiku), fm("us-west-2", haiku)] },
        { id: "cd34", type: "APPLICATION", name: "contoso-support", modelArns: [fm("us-east-1", haiku)] },
      ],
      provisionedThroughputs: [{ modelArn: own, status: "InService", name: "contoso-pt", foundationModelArn: fm("us-east-1", titan) }],
      customModels: [
        { name: "contoso-finetune", baseModelArn: fm("us-east-1", titan), hasKmsKey: true },
        { name: "contoso-second-pass", baseModelArn: own, hasKmsKey: true },
      ],
      collectedAt: "2026-12-21T00:00:00Z",
    }).get("BDK-006")!;

    expect(JSON.stringify([res.summary, res.observed, res.table])).not.toMatch(/contoso|123456789012|arn:/);
    expect(res.summary).toBe("5 Bedrock model resources found in us-east-1.");
    expect(res.observed).toEqual([
      `1 custom model on ${titan} in us-east-1`,
      "1 custom model in us-east-1",
      `1 provisioned throughput on ${titan} in us-east-1`,
      `2 application inference profiles on ${haiku} in us-east-1, may be processed in other regions`,
    ]);
    // Each row name is different: a page that lists them keys the rows by name.
    expect(res.table).toEqual({
      subject: "Resource",
      columns: ["Count", "Region"],
      rows: [
        { name: `Custom model on ${titan}`, values: ["1", "us-east-1"] },
        { name: "Custom model, foundation model not shown", values: ["1", "us-east-1"] },
        { name: `Provisioned throughput on ${titan}`, values: ["1", "us-east-1"] },
        { name: `Application inference profile on ${haiku}`, values: ["2", "us-east-1, may use other regions"] },
      ],
    });
    for (const own_ of ["contoso-claims", "contoso-pt", "contoso-finetune", "123456789012"]) expect(res.evidence.join(" ")).toContain(own_);
  });

  it("BDK-006 keeps custom models when there are more resources than it lists", () => {
    const res = byId({
      region: "us-east-1",
      inferenceProfiles: Array.from({ length: 60 }, (_, i) => ({ id: `p${i}`, type: "APPLICATION", name: `team-${i}` })),
      provisionedThroughputs: [],
      customModels: [{ name: "acme-ft", baseModelArn: null, hasKmsKey: true }],
      collectedAt: "2026-12-21T00:00:00Z",
    }).get("BDK-006")!;
    expect(res.evidence).toHaveLength(50);
    expect(res.evidence[0]).toContain("acme-ft");
    expect(res.observed).toEqual(["1 custom model in us-east-1", "60 application inference profiles in us-east-1"]);
  });

  it("splits content and topic filters (BDK-002) from the sensitive-information filter (BDK-007)", () => {
    const only = (over: Partial<NonNullable<AwsBedrockFacts["guardrails"]>[number]>) => {
      const off = { hasContentFilter: false, hasPromptAttackFilter: false, hasTopicPolicy: false, hasSensitiveInfoFilter: false };
      return byId({ ...passingFacts, guardrails: [{ ...passingFacts.guardrails![0]!, ...off, ...over }] });
    };
    for (const content of [{ hasContentFilter: true }, { hasTopicPolicy: true }]) {
      expect(only(content).get("BDK-002")?.status).toBe("pass");
      expect(only(content).get("BDK-007")?.status).toBe("fail");
    }
    expect(only({ hasSensitiveInfoFilter: true }).get("BDK-002")?.status).toBe("fail");
    expect(only({ hasSensitiveInfoFilter: true }).get("BDK-007")?.status).toBe("pass");
    expect(only({}).get("BDK-007")?.evidence).toEqual(["prod-guardrail"]);
  });

  it("answers the data loss question with BDK-007, not BDK-002, and says what a configuration cannot show", () => {
    const results = runChecks("aws-bedrock", passingFacts);
    const built = buildAnswers({ providers: ["aws-bedrock"], results: results.map((r) => ({ checkId: r.id, ...r })), statements: [] });
    const checksOf = (item: string) => built.answers.find((a) => a.id === item)!.observed.map((o) => o.checkId);
    expect(checksOf("GAI-09")).toEqual(["BDK-007"]);
    expect(checksOf("GAI-17")).toEqual(["BDK-002"]);
    const limits = (id: string) => results.find((r) => r.id === id)!.limits;
    expect(limits("BDK-003")).toContain("only to user input marked with guardrail input tags");
    expect(limits("BDK-007")).toContain("which requests use the guardrail");
    for (const id of ["BDK-002", "BDK-003", "BDK-004", "BDK-007"]) expect(limits(id), id).toContain("latest published version");
  });

  it("with no guardrail, records that under content safety and reads nothing for the data loss question", () => {
    const results = runChecks("aws-bedrock", { ...passingFacts, guardrails: [] });
    const status = (id: string) => results.find((r) => r.id === id)!.status;
    expect([status("BDK-002"), status("BDK-007")]).toEqual(["fail", "not_applicable"]);
    const built = buildAnswers({ providers: ["aws-bedrock"], results: results.map((r) => ({ checkId: r.id, ...r })), statements: [] });
    expect(built.answers.find((a) => a.id === "GAI-09")!.observed).toEqual([]);
  });

  it("names the region in every result about what it read there", () => {
    const region = "eu-central-1";
    const none = { guardrails: [], customModels: [], customizationJobs: [], inferenceProfiles: [], provisionedThroughputs: [] };
    const bare = { ...passingFacts.guardrails![0]!, hasContentFilter: false, hasPromptAttackFilter: false, hasTopicPolicy: false, hasSensitiveInfoFilter: false, hasKmsKey: false };
    const sets: Partial<AwsBedrockFacts>[] = [
      passingFacts,
      { ...none, invocationLogging: { s3Enabled: false, cloudWatchEnabled: false, textDataDeliveryEnabled: null } },
      { guardrails: [bare], customModels: [{ name: "m", baseModelArn: null, hasKmsKey: false }], customizationJobs: [] },
      { guardrails: [], guardrailsUnreadableCount: 1, customModels: [{ name: "m", baseModelArn: null, hasKmsKey: null }], customizationJobs: [] },
      { customModels: [] },
    ];
    for (const facts of sets) {
      for (const r of runChecks("aws-bedrock", { ...facts, region, collectedAt: "2026-12-21T00:00:00Z" })) {
        // A list that could not be read at all says so, and claims nothing about the region.
        if (r.summary.includes("could not be read with this IAM credential")) continue;
        expect(r.summary, r.id).toContain(region);
        expect(r.summary, r.id).not.toMatch(/this (AWS )?region/);
        if (r.observed.length > 0) expect(r.observed.join("; "), r.id).toContain(region);
      }
    }
  });

  it("answers no question about gateways or retention with an encryption or network setting", () => {
    const results = runChecks("aws-bedrock", passingFacts);
    const built = buildAnswers({ providers: ["aws-bedrock"], results: results.map((r) => ({ checkId: r.id, ...r })), statements: [] });
    for (const item of ["GAI-04", "GAI-08"]) expect(built.answers.find((a) => a.id === item)!.observed, item).toEqual([]);
  });
});
