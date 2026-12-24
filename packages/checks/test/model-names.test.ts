import { describe, expect, it } from "vitest";
import { publicModelName } from "../src/util.js";

/** A published result never carries a name the account's owner chose, or the account ID. */
describe("publicModelName", () => {
  it.each([
    ["gpt-4o-mini-2024-07-18", "gpt-4o-mini-2024-07-18"],
    ["ft:gpt-4o-mini-2024-07-18:northwind:claims:9Aa", "gpt-4o-mini-2024-07-18 (fine-tuned)"],
    ["openai/ft:gpt-4o-mini-2024-07-18:northwind::9Aa", "openai/gpt-4o-mini-2024-07-18 (fine-tuned)"],
    ["gpt-4o-mini-2024-07-18.ft-7f3c-northwind", "gpt-4o-mini-2024-07-18 (fine-tuned)"],
    ["anthropic.claude-3-haiku-20240307-v1:0", "anthropic.claude-3-haiku-20240307-v1:0"],
    ["arn:aws:bedrock:eu-west-1::foundation-model/amazon.titan-text-express-v1", "amazon.titan-text-express-v1"],
    ["arn:aws:bedrock:eu-west-1:123456789012:custom-model/amazon.titan-text-express-v1:0:8k/northwind", "Bedrock custom-model"],
    ["bedrock/arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/northwind", "bedrock/Bedrock application-inference-profile"],
  ])("publishes %s as %s", (name, published) => {
    expect(publicModelName(name)).toBe(published);
  });
});
