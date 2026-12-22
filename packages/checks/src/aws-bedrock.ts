import type { AwsBedrockFacts, AwsBedrockGuardrailFact, CheckDefinition } from "./types.js";
import { agree, notApplicable, notReadable, pluralise } from "./util.js";

const DOCS_LOGGING = "https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetModelInvocationLoggingConfiguration.html";
const DOCS_GUARDRAILS = "https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetGuardrail.html";
const DOCS_CUSTOM = "https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetCustomModel.html";
const DOCS_PROFILES = "https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListInferenceProfiles.html";

const GUARDRAIL_SOURCE = "GET /guardrails?guardrailIdentifier={guardrailIdentifier}: version; GET /guardrails/{guardrailIdentifier}?guardrailVersion={version}";
const VERSION_LIMIT = "Reads the latest published version of each guardrail, or the working draft when none is published. An application may use another version.";

/** Said beside guardrail counts when a guardrail nobody published was read as its working draft. */
function draftNote(guardrails: AwsBedrockGuardrailFact[]): string[] {
  const drafts = guardrails.filter((g) => g.version === "DRAFT").length;
  return drafts > 0 ? [`Working draft read for ${pluralise(drafts, "guardrail")} with no published version`] : [];
}

/**
 * The foundation model an ARN names, or null. Only AWS's own models have no account ID in their ARN. Any other
 * ARN (custom model, inference profile, provisioned model) carries the account ID and names the customer chose.
 */
function foundationModel(arn: string | null): string | null {
  return /^arn:aws[\w-]*:bedrock:[\w-]+::foundation-model\/([\w.:-]+)$/.exec(arn ?? "")?.[1] ?? null;
}

export const awsBedrockChecks: CheckDefinition<AwsBedrockFacts>[] = [
  {
    id: "BDK-001",
    provider: "aws-bedrock",
    title: "Model invocation logging is enabled",
    description: "Reads GetModelInvocationLoggingConfiguration in the connected AWS region. Passes when S3 or CloudWatch Logs delivery is configured for model invocations.",
    severity: "high",
    source: "GET /logging/modelinvocations: loggingConfig.s3Config, loggingConfig.cloudWatchConfig",
    docsUrl: DOCS_LOGGING,
    limits: "Shows whether Bedrock invocation logging is configured in this region. It does not inspect bucket retention, encryption or who reviews the logs.",
    remediation: "Enable Amazon Bedrock model invocation logging to S3 or CloudWatch Logs in the connected region.",
    answers: [{ framework: "generic-ai", itemId: "GAI-20" }],
    evaluate: (f) => {
      if (f.invocationLogging === undefined) return notReadable("Model invocation logging configuration could not be read with this IAM credential.");
      const { s3Enabled, cloudWatchEnabled, textDataDeliveryEnabled } = f.invocationLogging;
      const destinations = [...(s3Enabled ? ["S3"] : []), ...(cloudWatchEnabled ? ["CloudWatch Logs"] : [])];
      const observed = [
        destinations.length > 0 ? `Destinations in ${f.region}: ${destinations.join(", ")}` : `No logging destination configured in ${f.region}`,
        ...(textDataDeliveryEnabled !== null ? [`Text data delivery: ${textDataDeliveryEnabled ? "enabled" : "disabled"}`] : []),
      ];
      return destinations.length > 0
        ? { status: "pass", summary: `Model invocation logging is enabled in ${f.region} (${destinations.join(" and ")}).`, evidence: [], observed }
        : { status: "fail", summary: `Model invocation logging is not configured in ${f.region}.`, evidence: [], observed };
    },
  },
  {
    id: "BDK-002",
    provider: "aws-bedrock",
    title: "Bedrock Guardrails are configured with content filters or denied topics",
    description: "Lists Amazon Bedrock Guardrails in the region and inspects each guardrail's content and denied-topic policies.",
    severity: "medium",
    source: `GET /guardrails; ${GUARDRAIL_SOURCE}: contentPolicy, topicPolicy`,
    docsUrl: DOCS_GUARDRAILS,
    limits: `Shows guardrails defined in this region. It does not prove every application inference call passes a guardrailIdentifier. ${VERSION_LIMIT}`,
    remediation: "Create at least one Amazon Bedrock Guardrail with content or denied-topic filters, publish it and attach it to production inference calls.",
    answers: [{ framework: "generic-ai", itemId: "GAI-17" }],
    evaluate: (f) => {
      if (f.guardrails === undefined) return notReadable("Bedrock Guardrails could not be read with this IAM credential.");
      const unread = f.guardrailsUnreadableCount ?? 0;
      const active = f.guardrails.filter((g) => g.hasContentFilter || g.hasTopicPolicy);
      const observed = [
        `${pluralise(f.guardrails.length, "readable guardrail")} in ${f.region}`,
        `${active.length} with content or topic filters`,
        ...draftNote(f.guardrails),
        ...(unread > 0 ? [`${pluralise(unread, "guardrail")} could not be read`] : []),
      ];
      if (active.length > 0) {
        return { status: "pass", summary: `${pluralise(active.length, "Bedrock Guardrail")} in ${f.region} configured with content or topic filters.`, evidence: [], observed };
      }
      if (unread > 0) {
        return notReadable(`${pluralise(unread, "Bedrock Guardrail")} could not be inspected in ${f.region}.`);
      }
      return { status: "fail", summary: `No Bedrock Guardrail with content or topic filters was found in ${f.region}.`, evidence: [], observed };
    },
  },
  {
    id: "BDK-003",
    provider: "aws-bedrock",
    title: "Bedrock Guardrails enable prompt-attack filtering",
    description: "Reads contentPolicy.filters on each Bedrock Guardrail. Passes when at least one guardrail enables the PROMPT_ATTACK filter.",
    severity: "medium",
    source: `${GUARDRAIL_SOURCE}: contentPolicy.filters[type=PROMPT_ATTACK]`,
    docsUrl: DOCS_GUARDRAILS,
    limits: `Shows whether a guardrail enables prompt-attack filtering. It does not verify that every application attaches that guardrail or test live injection resistance. With InvokeModel and InvokeModelWithResponseStream, Bedrock applies the prompt-attack filter only to user input marked with guardrail input tags; without tags, prompt attacks are not filtered. A filter enabled in the configuration does not show that requests are filtered. ${VERSION_LIMIT}`,
    remediation: "Enable the PROMPT_ATTACK content filter on your production Amazon Bedrock Guardrail and publish a new version.",
    answers: [{ framework: "generic-ai", itemId: "GAI-16" }],
    evaluate: (f) => {
      if (f.guardrails === undefined) return notReadable("Bedrock Guardrails could not be read with this IAM credential.");
      const unread = f.guardrailsUnreadableCount ?? 0;
      if (f.guardrails.length === 0 && unread === 0) return notApplicable(`No Bedrock Guardrails found in ${f.region}.`);
      const withPromptAttack = f.guardrails.filter((g) => g.hasPromptAttackFilter);
      const observed = [
        `${withPromptAttack.length} of ${pluralise(f.guardrails.length, "readable guardrail")} in ${f.region} with PROMPT_ATTACK filtering`,
        ...draftNote(f.guardrails),
        ...(unread > 0 ? [`${pluralise(unread, "guardrail")} could not be read`] : []),
      ];
      if (withPromptAttack.length > 0) {
        return { status: "pass", summary: `${pluralise(withPromptAttack.length, "Bedrock Guardrail")} in ${f.region} ${agree(withPromptAttack.length, "enables", "enable")} prompt-attack filtering.`, evidence: [], observed };
      }
      if (unread > 0) {
        return notReadable(`${pluralise(unread, "Bedrock Guardrail")} could not be inspected in ${f.region}.`);
      }
      return {
        status: "fail",
        summary: `None of the Bedrock Guardrails in ${f.region} enable prompt-attack filtering.`,
        evidence: f.guardrails.slice(0, 10).map((g) => g.name),
        observed,
      };
    },
  },
  {
    id: "BDK-004",
    provider: "aws-bedrock",
    title: "Bedrock Guardrails use customer-managed KMS keys",
    description: "Reads kmsKeyArn on each Bedrock Guardrail. Passes when every guardrail is encrypted with a customer-managed KMS key rather than an AWS-owned key.",
    severity: "medium",
    source: `${GUARDRAIL_SOURCE}: kmsKeyArn`,
    docsUrl: DOCS_GUARDRAILS,
    limits: `Shows whether a KMS key ARN is configured on each guardrail. It does not inspect KMS key policies or rotation settings. ${VERSION_LIMIT}`,
    remediation: "Configure a customer-managed AWS KMS key on each Amazon Bedrock Guardrail and publish a new version.",
    answers: [],
    evaluate: (f) => {
      if (f.guardrails === undefined) return notReadable("Bedrock Guardrails could not be read with this IAM credential.");
      const unread = f.guardrailsUnreadableCount ?? 0;
      if (f.guardrails.length === 0 && unread === 0) return notApplicable(`No Bedrock Guardrails found in ${f.region}.`);
      const missing = f.guardrails.filter((g) => !g.hasKmsKey);
      const encrypted = f.guardrails.length - missing.length;
      const observed = [
        `${encrypted} of ${pluralise(f.guardrails.length, "readable guardrail")} in ${f.region} encrypted with a customer-managed KMS key`,
        ...draftNote(f.guardrails),
        ...(unread > 0 ? [`${pluralise(unread, "guardrail")} could not be read`] : []),
      ];
      if (missing.length > 0) {
        return {
          status: "fail",
          summary: `${pluralise(missing.length, "Bedrock Guardrail")} in ${f.region} ${agree(missing.length, "does", "do")} not use a customer-managed KMS key.`,
          evidence: missing.slice(0, 10).map((g) => g.name),
          observed,
        };
      }
      if (unread > 0) {
        return notReadable(`${pluralise(unread, "Bedrock Guardrail")} could not be inspected in ${f.region}.`);
      }
      return { status: "pass", summary: `Every Bedrock Guardrail in ${f.region} uses a customer-managed KMS key.`, evidence: [], observed };
    },
  },
  {
    id: "BDK-005",
    provider: "aws-bedrock",
    title: "Custom models and fine-tuning jobs use KMS keys and VPC isolation",
    description: "Reads custom model and model customization job details in the region. Passes when every custom model uses a KMS key and every customization job runs in a VPC with a KMS key.",
    severity: "medium",
    source: "GET /custom-models/{modelIdentifier}: modelKmsKeyArn; GET /model-customization-jobs/{jobIdentifier}: outputModelKmsKeyArn, vpcConfig",
    docsUrl: DOCS_CUSTOM,
    limits: "Applies only to custom models and customization jobs in the connected region. Does not inspect VPC security groups or S3 training bucket policies.",
    remediation: "Encrypt custom models with a customer-managed KMS key and run model customization jobs inside a VPC.",
    answers: [],
    evaluate: (f) => {
      if (f.customModels === undefined && f.customizationJobs === undefined) {
        return notReadable("Custom models and customization jobs could not be read with this IAM credential.");
      }
      const models = f.customModels ?? [];
      const jobs = f.customizationJobs ?? [];
      if (models.length === 0 && jobs.length === 0) {
        if (f.customModels === undefined || f.customizationJobs === undefined) {
          return notReadable(`Only one of custom models or customization jobs could be read in ${f.region}.`);
        }
        return notApplicable(`No custom models or model customization jobs found in ${f.region}.`);
      }
      const weakModels = models.filter((m) => m.hasKmsKey === false);
      const unknownModels = models.filter((m) => m.hasKmsKey === null);
      const weakJobs = jobs.filter((j) => j.hasKmsKey === false || j.hasVpcConfig === false);
      const unknownJobs = jobs.filter((j) => j.hasKmsKey !== false && j.hasVpcConfig !== false && (j.hasKmsKey === null || j.hasVpcConfig === null));
      const readableModels = models.length - unknownModels.length;
      const readableJobs = jobs.length - unknownJobs.length;
      const observed = [
        `${readableModels - weakModels.length} of ${pluralise(readableModels, "readable custom model")} in ${f.region} with KMS encryption`,
        `${readableJobs - weakJobs.length} of ${pluralise(readableJobs, "readable customization job")} with KMS encryption and VPC isolation`,
        ...(unknownModels.length + unknownJobs.length > 0
          ? [`${pluralise(unknownModels.length + unknownJobs.length, "custom resource")} could not be inspected`]
          : []),
      ];
      if (weakModels.length > 0 || weakJobs.length > 0) {
        return {
          status: "fail",
          summary: `${pluralise(weakModels.length, "custom model")} and ${pluralise(weakJobs.length, "customization job")} in ${f.region} lack KMS encryption or VPC isolation.`,
          evidence: [...weakModels.map((m) => m.name), ...weakJobs.map((j) => j.name)].slice(0, 10),
          observed,
        };
      }
      if (f.customModels === undefined || f.customizationJobs === undefined || unknownModels.length > 0 || unknownJobs.length > 0) {
        return notReadable(`Some custom models or customization jobs in ${f.region} could not be inspected.`);
      }
      return {
        status: "pass",
        summary: `All custom models and customization jobs in ${f.region} use KMS encryption and VPC isolation.`,
        evidence: [],
        observed,
      };
    },
  },
  {
    id: "BDK-006",
    provider: "aws-bedrock",
    title: "Application inference profiles, provisioned throughput and custom models",
    description: "Lists the account's application inference profiles, provisioned model throughputs and custom models in the connected AWS region, counted by foundation model.",
    severity: "info",
    source: "GET /inference-profiles?type=APPLICATION; GET /provisioned-model-throughputs; GET /custom-models",
    docsUrl: DOCS_PROFILES,
    limits: "Inventory only for the connected region. Does not list calls made to a foundation model on demand or through an AWS cross-region inference profile. An application inference profile copied from a cross-region profile can send requests to other regions. Names chosen in the AWS account are not shown.",
    remediation: "Review application inference profiles, provisioned models and custom models in Amazon Bedrock.",
    answers: [
      { framework: "generic-ai", itemId: "GAI-03" },
      { framework: "generic-ai", itemId: "GAI-10" },
      { framework: "generic-ai", itemId: "GAI-21" },
    ],
    evaluate: (f) => {
      const missingCategories: string[] = [];
      if (f.inferenceProfiles === undefined) missingCategories.push("inference profiles");
      if (f.provisionedThroughputs === undefined) missingCategories.push("provisioned throughputs");
      if (f.customModels === undefined) missingCategories.push("custom models");
      if (missingCategories.length === 3) {
        return notReadable("Inference profiles, provisioned throughputs and custom models could not be read with this IAM credential.");
      }
      // Custom models come first, so that a cut list still has them. `detail` carries names and ARNs: evidence only.
      const resources = [
        ...(f.customModels ?? []).map((m) => ({
          kind: "Custom model",
          arns: [m.baseModelArn],
          detail: `${m.name} (custom model${m.baseModelArn ? `, base ${m.baseModelArn}` : ""})`,
        })),
        ...(f.provisionedThroughputs ?? []).map((p) => ({
          kind: "Provisioned throughput",
          arns: [p.foundationModelArn ?? p.modelArn],
          detail: `${p.name ?? "unnamed"} (provisioned throughput, ${p.modelArn})`,
        })),
        // Saved facts can also hold AWS's cross-region profiles (SYSTEM_DEFINED), which are not the account's own.
        ...(f.inferenceProfiles ?? []).filter((p) => !p.type || p.type === "APPLICATION").map((p) => ({
          kind: "Application inference profile",
          arns: p.modelArns ?? [],
          detail: `${p.name ?? "unnamed"} (application inference profile, ${p.id})`,
        })),
      ];
      if (resources.length === 0) {
        if (missingCategories.length > 0) {
          return notReadable(`Could not read ${missingCategories.join(", ")} in ${f.region}.`);
        }
        return notApplicable(`No application inference profiles, provisioned throughputs or custom models found in ${f.region}.`);
      }
      // A profile copied from a cross-region profile lists its model once for each region it can send requests to.
      const elsewhere = (arn: string | null) => !!arn && arn.split(":")[3] !== f.region;
      const groups = new Map<string, { kind: string; model: string | null; count: number; elsewhere?: boolean }>();
      for (const r of resources) {
        const model = [...new Set(r.arns.map(foundationModel).filter(Boolean))].join(", ") || null;
        const key = `${r.kind} ${model}`;
        const group = groups.get(key) ?? { kind: r.kind, model, count: 0 };
        group.count++;
        group.elsewhere ||= r.arns.some(elsewhere);
        groups.set(key, group);
      }
      const listed = [...groups.values()].slice(0, 49);
      const partialNote = missingCategories.length > 0 ? ` (${missingCategories.join(", ")} not readable)` : "";
      return {
        status: "pass",
        summary: `${pluralise(resources.length, "Bedrock model resource")} found in ${f.region}${partialNote}.`,
        evidence: resources.slice(0, 50).map((r) => r.detail),
        observed: [
          ...listed.map((g) => `${pluralise(g.count, g.kind.toLowerCase())}${g.model ? ` on ${g.model}` : ""} in ${f.region}${g.elsewhere ? ", may be processed in other regions" : ""}`),
          ...(missingCategories.length > 0 ? [`Not readable: ${missingCategories.join(", ")}`] : []),
        ],
        // The row name carries the kind as well as the model, so that no two rows have the same name.
        table: {
          subject: "Resource",
          columns: ["Count", "Region"],
          rows: listed.map((g) => ({ name: g.model ? `${g.kind} on ${g.model}` : `${g.kind}, foundation model not shown`, values: [String(g.count), g.elsewhere ? `${f.region}, may use other regions` : f.region] })),
        },
      };
    },
  },
  {
    id: "BDK-007",
    provider: "aws-bedrock",
    title: "Bedrock Guardrails enable a sensitive-information filter",
    description: "Reads sensitiveInformationPolicy on each Bedrock Guardrail. Passes when at least one guardrail blocks or masks a PII type or a regex pattern.",
    severity: "medium",
    source: `${GUARDRAIL_SOURCE}: sensitiveInformationPolicy.piiEntities, sensitiveInformationPolicy.regexes`,
    docsUrl: DOCS_GUARDRAILS,
    limits: `Shows whether a guardrail blocks or masks a PII type or a regex pattern. The configuration does not show which requests use the guardrail. ${VERSION_LIMIT}`,
    remediation: "Set PII types or regex patterns to block or mask on your production Amazon Bedrock Guardrail and publish a new version.",
    answers: [{ framework: "generic-ai", itemId: "GAI-09" }],
    evaluate: (f) => {
      if (f.guardrails === undefined) return notReadable("Bedrock Guardrails could not be read with this IAM credential.");
      const unread = f.guardrailsUnreadableCount ?? 0;
      if (f.guardrails.length === 0 && unread === 0) return notApplicable(`No Bedrock Guardrails found in ${f.region}.`);
      const filtering = f.guardrails.filter((g) => g.hasSensitiveInfoFilter);
      const observed = [
        `${filtering.length} of ${pluralise(f.guardrails.length, "readable guardrail")} in ${f.region} with a sensitive-information filter`,
        ...draftNote(f.guardrails),
        ...(unread > 0 ? [`${pluralise(unread, "guardrail")} could not be read`] : []),
      ];
      if (filtering.length > 0) {
        return { status: "pass", summary: `${pluralise(filtering.length, "Bedrock Guardrail")} in ${f.region} ${agree(filtering.length, "enables", "enable")} a sensitive-information filter.`, evidence: [], observed };
      }
      if (unread > 0) {
        return notReadable(`${pluralise(unread, "Bedrock Guardrail")} could not be inspected in ${f.region}.`);
      }
      return {
        status: "fail",
        summary: `None of the Bedrock Guardrails in ${f.region} enable a sensitive-information filter.`,
        evidence: f.guardrails.slice(0, 10).map((g) => g.name),
        observed,
      };
    },
  },
];
