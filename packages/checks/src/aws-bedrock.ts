import type { AwsBedrockFacts, CheckDefinition } from "./types.js";
import { agree, notApplicable, notReadable, pluralise } from "./util.js";

const DOCS_LOGGING = "https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetModelInvocationLoggingConfiguration.html";
const DOCS_GUARDRAILS = "https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetGuardrail.html";
const DOCS_CUSTOM = "https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListCustomModels.html";
const DOCS_PROFILES = "https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListInferenceProfiles.html";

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
        destinations.length > 0 ? `Destinations: ${destinations.join(", ")}` : "No logging destination configured",
        ...(textDataDeliveryEnabled !== null ? [`Text data delivery: ${textDataDeliveryEnabled ? "enabled" : "disabled"}`] : []),
      ];
      return destinations.length > 0
        ? { status: "pass", summary: `Model invocation logging is enabled (${destinations.join(" and ")}).`, evidence: [], observed }
        : { status: "fail", summary: "Model invocation logging is not configured in this AWS region.", evidence: [], observed };
    },
  },
  {
    id: "BDK-002",
    provider: "aws-bedrock",
    title: "Bedrock Guardrails are configured with content or PII filters",
    description: "Lists Amazon Bedrock Guardrails in the region and inspects each guardrail's content, denied-topic and sensitive-information policies.",
    severity: "medium",
    source: "GET /guardrails; GET /guardrails/{guardrailIdentifier}: contentPolicy, topicPolicy, sensitiveInformationPolicy",
    docsUrl: DOCS_GUARDRAILS,
    limits: "Shows guardrails defined in this region. It does not prove every application inference call passes a guardrailIdentifier.",
    remediation: "Create at least one Amazon Bedrock Guardrail with content, denied-topic or sensitive-information filters and attach it to production inference calls.",
    answers: [
      { framework: "generic-ai", itemId: "GAI-09" },
      { framework: "generic-ai", itemId: "GAI-17" },
    ],
    evaluate: (f) => {
      if (f.guardrails === undefined) return notReadable("Bedrock Guardrails could not be read with this IAM credential.");
      const active = f.guardrails.filter((g) => g.hasContentFilter || g.hasTopicPolicy || g.hasSensitiveInfoFilter);
      const observed = [
        `${pluralise(f.guardrails.length, "guardrail")} in ${f.region}`,
        `${active.length} with content, topic or sensitive-information filters`,
      ];
      return active.length > 0
        ? { status: "pass", summary: `${pluralise(active.length, "Bedrock Guardrail")} configured with content, topic or sensitive-information filters.`, evidence: [], observed }
        : { status: "fail", summary: "No Bedrock Guardrail with content, topic or sensitive-information filters was found in this region.", evidence: [], observed };
    },
  },
  {
    id: "BDK-003",
    provider: "aws-bedrock",
    title: "Bedrock Guardrails enable prompt-attack filtering",
    description: "Reads contentPolicy.filtersConfig on each Bedrock Guardrail. Passes when at least one guardrail enables the PROMPT_ATTACK filter.",
    severity: "medium",
    source: "GET /guardrails/{guardrailIdentifier}: contentPolicy.filtersConfig[type=PROMPT_ATTACK]",
    docsUrl: DOCS_GUARDRAILS,
    limits: "Shows whether a guardrail enables prompt-attack filtering. It does not verify that every application attaches that guardrail or test live injection resistance.",
    remediation: "Enable the PROMPT_ATTACK content filter on your production Amazon Bedrock Guardrail.",
    answers: [{ framework: "generic-ai", itemId: "GAI-16" }],
    evaluate: (f) => {
      if (f.guardrails === undefined) return notReadable("Bedrock Guardrails could not be read with this IAM credential.");
      if (f.guardrails.length === 0) return notApplicable("No Bedrock Guardrails found in this region.");
      const withPromptAttack = f.guardrails.filter((g) => g.hasPromptAttackFilter);
      const observed = [`${withPromptAttack.length} of ${pluralise(f.guardrails.length, "guardrail")} with PROMPT_ATTACK filtering`];
      return withPromptAttack.length > 0
        ? { status: "pass", summary: `${pluralise(withPromptAttack.length, "Bedrock Guardrail")} ${agree(withPromptAttack.length, "enables", "enable")} prompt-attack filtering.`, evidence: [], observed }
        : {
            status: "fail",
            summary: "None of the Bedrock Guardrails in this region enable prompt-attack filtering.",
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
    source: "GET /guardrails/{guardrailIdentifier}: kmsKeyArn",
    docsUrl: DOCS_GUARDRAILS,
    limits: "Shows whether a KMS key ARN is configured on each guardrail. It does not inspect KMS key policies or rotation settings.",
    remediation: "Configure a customer-managed AWS KMS key on each Amazon Bedrock Guardrail.",
    answers: [{ framework: "generic-ai", itemId: "GAI-08" }],
    evaluate: (f) => {
      if (f.guardrails === undefined) return notReadable("Bedrock Guardrails could not be read with this IAM credential.");
      if (f.guardrails.length === 0) return notApplicable("No Bedrock Guardrails found in this region.");
      const missing = f.guardrails.filter((g) => !g.hasKmsKey);
      const encrypted = f.guardrails.length - missing.length;
      const observed = [`${encrypted} of ${pluralise(f.guardrails.length, "guardrail")} encrypted with a customer-managed KMS key`];
      return missing.length === 0
        ? { status: "pass", summary: "Every Bedrock Guardrail uses a customer-managed KMS key.", evidence: [], observed }
        : {
            status: "fail",
            summary: `${pluralise(missing.length, "Bedrock Guardrail")} ${agree(missing.length, "does", "do")} not use a customer-managed KMS key.`,
            evidence: missing.slice(0, 10).map((g) => g.name),
            observed,
          };
    },
  },
  {
    id: "BDK-005",
    provider: "aws-bedrock",
    title: "Custom models and fine-tuning jobs use KMS keys and VPC isolation",
    description: "Reads custom models and model customization jobs in the region. Passes when every custom model uses a KMS key and every customization job runs in a VPC with a KMS key.",
    severity: "medium",
    source: "GET /custom-models: modelKmsKeyArn; GET /model-customization-jobs: customModelKmsKeyArn, vpcConfig",
    docsUrl: DOCS_CUSTOM,
    limits: "Applies only to custom models and customization jobs in the connected region. Does not inspect VPC security groups or S3 training bucket policies.",
    remediation: "Encrypt custom models with a customer-managed KMS key and run model customization jobs inside a VPC.",
    answers: [
      { framework: "generic-ai", itemId: "GAI-04" },
      { framework: "generic-ai", itemId: "GAI-08" },
    ],
    evaluate: (f) => {
      if (f.customModels === undefined && f.customizationJobs === undefined) {
        return notReadable("Custom models and customization jobs could not be read with this IAM credential.");
      }
      const models = f.customModels ?? [];
      const jobs = f.customizationJobs ?? [];
      if (models.length === 0 && jobs.length === 0) {
        if (f.customModels === undefined || f.customizationJobs === undefined) {
          return notReadable("Only one of custom models or customization jobs could be read.");
        }
        return notApplicable("No custom models or model customization jobs found in this region.");
      }
      const weakModels = models.filter((m) => !m.hasKmsKey);
      const weakJobs = jobs.filter((j) => !j.hasKmsKey || !j.hasVpcConfig);
      const observed = [
        `${models.length - weakModels.length} of ${pluralise(models.length, "custom model")} with KMS encryption`,
        `${jobs.length - weakJobs.length} of ${pluralise(jobs.length, "customization job")} with KMS encryption and VPC isolation`,
      ];
      if (weakModels.length > 0 || weakJobs.length > 0) {
        return {
          status: "fail",
          summary: `${pluralise(weakModels.length, "custom model")} and ${pluralise(weakJobs.length, "customization job")} lack KMS encryption or VPC isolation.`,
          evidence: [...weakModels.map((m) => m.name), ...weakJobs.map((j) => j.name)].slice(0, 10),
          observed,
        };
      }
      if (f.customModels === undefined || f.customizationJobs === undefined) {
        return notReadable("One of custom models or customization jobs could not be read.");
      }
      return {
        status: "pass",
        summary: "All custom models and customization jobs use KMS encryption and VPC isolation.",
        evidence: [],
        observed,
      };
    },
  },
  {
    id: "BDK-006",
    provider: "aws-bedrock",
    title: "Active inference profiles, provisioned throughput and custom models",
    description: "Lists active inference profiles, provisioned model throughputs and custom models in the connected AWS region.",
    severity: "info",
    source: "GET /inference-profiles; GET /provisioned-model-throughputs; GET /custom-models",
    docsUrl: DOCS_PROFILES,
    limits: "Inventory only for the connected region. Does not list on-demand foundation model calls that do not use an inference profile.",
    remediation: "Review active inference profiles, provisioned models and custom models in Amazon Bedrock.",
    answers: [
      { framework: "generic-ai", itemId: "GAI-03" },
      { framework: "generic-ai", itemId: "GAI-10" },
      { framework: "generic-ai", itemId: "GAI-21" },
    ],
    evaluate: (f) => {
      if (f.inferenceProfiles === undefined && f.provisionedThroughputs === undefined && f.customModels === undefined) {
        return notReadable("Inference profiles, provisioned throughputs and custom models could not be read with this IAM credential.");
      }
      const rows: { name: string; values: (string | null)[] }[] = [];
      const observed: string[] = [];
      for (const p of f.inferenceProfiles ?? []) {
        rows.push({ name: p.id, values: ["Inference profile", p.type ?? null, f.region] });
        observed.push(`${p.id} (inference profile, ${f.region})`);
      }
      for (const pt of f.provisionedThroughputs ?? []) {
        rows.push({ name: pt.modelArn, values: ["Provisioned throughput", pt.status ?? null, f.region] });
        observed.push(`${pt.modelArn} (provisioned throughput, ${f.region})`);
      }
      for (const cm of f.customModels ?? []) {
        rows.push({ name: cm.name, values: ["Custom model", cm.baseModelArn ?? null, f.region] });
        observed.push(`${cm.name} (custom model, ${f.region})`);
      }
      if (rows.length === 0) {
        return notApplicable(`No inference profiles, provisioned throughputs or custom models found in ${f.region}.`);
      }
      return {
        status: "pass",
        summary: `${pluralise(rows.length, "Bedrock model resource")} found in ${f.region}.`,
        evidence: [],
        observed: [...new Set(observed)].slice(0, 50),
        table: { subject: "Resource", columns: ["Kind", "Detail", "Region"], rows: rows.slice(0, 50) },
      };
    },
  },
];
