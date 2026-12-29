# Changelog

## Unreleased

- Connectors: both Cloudflare connectors encode the account ID where it goes into a request path, and leave out spaces and line breaks around it. An ID made of letters and digits is sent as before.
- Connectors: a Cloudflare account ID that is empty, ".", ".." or not well-formed text is not sent. It is reported as "Account ID is required."
- Connectors: an Azure resource group name that ends in a period is refused. Azure allows no such name.
- Connectors: OpenAI model usage is read page by page. A usage list that says it has more and cannot be read to its end, within 10 pages, is named as unread; only its first page was read before. OAI-009 and OAI-010 results can differ for an account whose usage spans more than one page. No rule changed.
- Connectors: an answer is read up to 10 MiB, and an error answer up to 64 KiB. A larger answer is recorded as an error and is not asked for again; a larger error answer keeps its status.
- Connectors: an answer that is not JSON is reported as "The response was not valid JSON.", without the parser's message, which quoted part of the answer.
- Connectors: the Azure client secret is removed from the error messages of the sign-in request. `getJson` takes a `secrets` option for credentials sent in a request body.

## 2026.12.9

Rules version 2026.12.9. Results can change for AZO-001, AZO-003, BDK-002, BDK-003, BDK-004, BDK-006, WRK-004, ZONE-001, ZONE-002, REPO-002, REPO-005, OAI-002 to OAI-006, OAI-008, OAI-009 and OAI-011, and BDK-007 is new. (2026.12.2 added Azure OpenAI, AZO-001 to AZO-006, and AWS Bedrock, BDK-001 to BDK-006.)

- **BDK-002 is narrower.** It passes on content filters or denied topics. A guardrail with only a sensitive-information filter passed it before and now does not. BDK-002 no longer answers the data loss question (GAI-09).
- New BDK-007 passes when a guardrail blocks or masks a PII type or a regex pattern, and answers GAI-09. It fails when there are guardrails and none does, so an AWS Bedrock result can change from Pass to Fail.
- In a region with no guardrail, BDK-007 is Not applicable, as BDK-003 and BDK-004 are: there is no filter to read, and BDK-002 fails for the missing guardrail. The data loss question (GAI-09) then has no AWS Bedrock line. Before, it showed BDK-002's fail.
- BDK-002, BDK-003, BDK-004 and BDK-007 read the latest published version of each guardrail, not its working draft. A change saved and never published no longer counts. A guardrail never published is still read as its draft, and the result says so. One more request is sent per guardrail.
- BDK-003 says that with InvokeModel the prompt-attack filter applies only to input marked with guardrail input tags.
- AZO-001 and AZO-003 fail, instead of Not readable, on an account returned without `disableLocalAuth` or `encryption`: it is read as Azure's default, keys accepted and Microsoft-managed encryption keys. An account returned without `properties`, or an encryption object without `keySource`, is still Not readable. This follows Microsoft's API examples and built-in Azure Policy definitions; it has not been checked against a live account.
- BDK-004, BDK-005, AZO-002 and AZO-003 no longer answer a questionnaire question. They answered the ones about a gateway (GAI-04) and the retention period (GAI-08), which an encryption key or a network setting does not.
- Bedrock results name the region that was read. Azure results say whether one resource group or the whole subscription was listed, without the resource group's name. `AzureOpenAIFacts` has a new `scope` field.
- AZO-006 marks Global and Developer deployments as possibly processed in any region, and its limits say the same of Data Zone types within their zone. BDK-006 says that an application inference profile copied from a cross-region profile can send requests to other regions, and marks a line whose profile lists other regions "may be processed in other regions".
- Connectors: a successful Azure sign-in is no longer listed among the requests of a run, so a run that got a token and could read no account reads nothing (`readNothing`) and is not a successful check.
- BDK-006 lists the account's own application inference profiles (`type=APPLICATION`). It listed AWS's cross-region profiles, which every account has, as the company's model resources. A region with nothing of the account's own is now Not applicable, not Pass.
- BDK-006 publishes counts and foundation model names only. The names of custom models, profiles and provisioned throughput, and ARNs (which can carry the AWS account ID), are in evidence only. Its table has one row per kind and foundation model, each with its own row name, and custom models come first.
- AZO-006, OAI-009, OAI-010 and AIG-007 publish a fine-tuned model as its base model followed by "(fine-tuned)", not as an ID that carries a name the customer chose. The full ID is in evidence. Where several share a line it starts with their number ("2 × "). Long lists are still cut (after 25 names, or 49 for AZO-006), so the lines can add up to less than the count.
- AZO-006 also writes identical deployments as one line and one table row with their number. A model on more than one row has its SKU and region in the row name.
- A model reported with its provider in front, or as an AWS ARN, is masked like any other: no fine-tune owner, chosen name or account ID in a published result.
- WRK-004 compares Access applications with what a route actually serves. A `*.example.com/*` route is no longer covered by an application for `example.com` alone: it passed and is now Needs review. An application for `*.example.com` now covers that route, a `*-api.example.com/*` route, and hostnames one level under `example.com` (all were Needs review). A `*example.com/*` route needs applications for both `example.com` and `*.example.com`.
- ZONE-001 and ZONE-002 count only rules that block or challenge (`block`, `challenge`, `js_challenge`, `managed_challenge`). A rate limiting rule that only logs, and a custom rule that only skips or logs, passed them before.
- Cloudflare account: every page of the API Shield operations list is read. Only the first 50 were, so ZONE-001 could not settle on a zone whose labelled endpoint came later. A list that cannot be read in full is recorded as an error.
- Connectors: a request that fails for a passing reason (408, 425, 429, 5xx, a broken connection or a timeout) is sent again, at most twice more, after 1 and then 2 seconds, or after as long as Retry-After asks when that is longer. A provider that asks for more than 30 seconds is not asked again. A timeout is retried once. Before, one rate limit left the values behind that endpoint Not readable.
- Those limits are per request. One collection also spends at most 30 seconds, all its requests together, on waiting and sending again (`RETRY_BUDGET_MS`). A repeat gets only what is left of that time, a wait that would use all of it is not started, and after that a failure is reported at once, so retries add at most 30 seconds to a collection. Checking a credential has only the limits per request, so with a provider that does not answer it can now take about a minute instead of 30 seconds.
- Connectors: a credential with a character that cannot be sent in a request header fails at once, and the error no longer repeats it. `verify()` reports it as `refused`, not `unavailable`.
- Connectors: `getJson` checks the headers it actually sends, and removes the keys in them from the provider's error messages. `init.headers` can be an object, a `Headers` or a list of pairs (only an object was sent as given before), and a name there replaces the same name in `headers` whatever its case. Every key sent (`authorization`, `x-api-key`, `x-amz-security-token`) is removed; before, only one was, so an AWS session token repeated in a message stayed in it.
- CLI: `account` exits 2 when no check could be settled for the AI Gateway or for the account inventory: the token is rejected, lacks the permissions, or every read failed. It exited 0 before, so a CI job with an expired token stayed green. `--fail-on none` does not change this; a token that only reads AI Gateway needs `--only-gateway`, and `--skip-gateway` (new) scans the account without AI Gateway. When the token check and the gateway reads both fail, the report now lists the read errors too. A failing check at or above `--fail-on` comes first: that run exits 1, even when the other part could not be read.
- CLI: `account` reads AI Gateway with an account-owned API token. Cloudflare's user token check refuses such a token, so the gateway checks were reported as not readable without being tried.
- Repository scan: REPO-002 finds the Vercel AI SDK provider packages published so far (`@ai-sdk/openai`, `@ai-sdk/anthropic`, `@ai-sdk/fireworks` and the others named in `patterns.ts`; a provider released later is not found until it is added) and the Python modules `anthropic`, `google.genai`, `google.generativeai`, `mistralai`, `cohere`, `groq` and `together`, including `from google import genai`. In JavaScript and TypeScript, `import("…")` with the name written out is now read too, whether it is a call or a type, and for every package the scan looks for. A repository that uses one of them with no gateway reference in the same file now fails where it was Not applicable or passed. `PROVIDER_SDKS` gains the `@ai-sdk/*` names; `PYTHON_PROVIDER_SDKS` and `importsProviderSdk` are new.
- Repository scan: Python imports are read only from whole import statements outside strings and comments, so a line of prose that starts with "import" or "from", or an import example in a docstring, no longer counts. For REPO-002, `env.AI.gateway(…)` counts as a gateway reference. It does not for REPO-003: an `env.AI.run` call in the same file still needs its own gateway.
- Repository scan: REPO-005 now finds MCP server code whose only sign is `@cloudflare/mcp-agent` loaded with `import("…")`. Such a repository was Not applicable and can now pass or fail.
- Repository scan: the time to read a file's imports now grows with the file's size. Long runs of blank lines or spaces, `import` and `export` lines that never reach a module name, and Python import lists that are never closed could each keep a scan busy for minutes on one file within the size limit.
- OpenAI, large organizations: a collection has bounds, so that it ends and its facts stay small enough to store. It reads the settings of at most 500 active projects, starts no further project after 3 minutes, and keeps at most 3,000 API keys and 3,000 different model rate limits. A project outside a bound is left unread for what was cut, never kept in part, and an error says how many there are, so OAI-002 to OAI-006, OAI-008 and OAI-011 can be Not readable where they would otherwise pass; an organization with more than 500 active projects cannot pass them, except that a spend limit set for the whole organization still passes OAI-004, and a spend alert set for the whole organization still passes OAI-011. A project's seven settings are now read up to four at a time.
- OpenAI facts: a project's `rateLimits` leaves out entries an earlier project already carries. No rule result changes from this.
- OAI-009 says for how many active projects rate limits were not read, and is Not readable, not Not applicable, when that leaves no limit for the models used. OAI-004 names the number of projects whose spend limit was not read instead of saying the admin key could not read spend limits.

## 0.2.7 — 2026-12-12

Rules version 2026.12.1. Corrections from checking live accounts and from review. Rule outcomes change for WRK-003, WRK-004, ZONE-001 and ZONE-002; AIG-005 keeps its outcomes and changes its wording.

- Cloudflare account: when a zone's Workers routes, the zone list or the Workers custom domains could not be read, Workers are marked `hostnamesReadable: false`. Until now the missing hostnames were read as none.
- WRK-003 is Not readable, not Fail, when a Worker seems to be reachable only on workers.dev but some routes or custom domains could not be read.
- WRK-004 is Not readable, not Pass, when the hostnames that were read are covered but others, or the workers.dev setting, could not be read. A Worker with a known hostname that is not covered is still Needs review.
- ZONE-001 and ZONE-002: the count of endpoints Cloudflare labelled `cf-llm` is also read when it is sent as `mapped_resources.operation`. Cloudflare's reference shows `operations`, but a live account was sent `operation` on 2026-12-12, so both rules were Not readable on every zone. A response with neither is still Not readable.
- Connectors: OpenAI admin keys can be created with Permissions set to “Read only”, so the OpenAI guide no longer says they cannot be limited to read-only. `credentialGuide.readOnlyOption` names that option. `readOnlyByProvider` stays false for OpenAI, because a key created with “All” still has write access and the two cannot be told apart from here. Seen in OpenAI's “Create new admin key” dialog on 2026-12-12; a key created that way answered every request of a check.
- Connectors: a failed `verify` now says why in `reason`. `refused` means the same input will not work: the provider answered that the credential will not do, or the Cloudflare account ID is missing. `unavailable` means it gave no usable answer (a timeout, a network error, 408, 425, 429 or 5xx), and its message no longer reads like a problem with the credential. No rule changes.
- AIG-005 no longer says “No gateway stores provider keys” when Cloudflare lists none. The gateway finds a stored key by its name in Secrets Store, so a key created there directly can be in use without being listed. The result stays Not applicable and now says what was read: how many gateways have listed keys, and how many require provider credentials. Seen on a live account on 2026-12-12. No rule outcomes change.

## 0.2.6 — 2026-11-13

Rules version 2026.11.5. Fixes from three rounds of code review. Results are stricter about what was actually read: where a rule used to pass, fail or call itself not applicable on a partial read, it now says Not readable or Needs review.

Fixes from a code review (#1). Rule outcomes change for OAI-002, OAI-003, ANT-003, ANT-004, OAI-009, OAI-011 and REPO-001.

- CLI: an option's value was taken as the command or the repository path, so `repo --fail-on medium` scanned a directory named `medium` and reported it clean. Values of `--fail-on`, `--token` and `--account` are no longer positional.
- CLI: an unknown `--fail-on` value exits 2 instead of never failing, and `repo <path>` exits with an error when the path is not a directory.
- Repository scan: a plaintext key in top-level wrangler `vars` is found even when an `env` overrides the same name.
- REPO-001 matches a provider host and its subdomains only; `api.openai.com.evil.example` is no longer a direct provider call.
- `HUGGING_FACE_*` variable and secret names are recognised as provider key names.
- Cloudflare: the AI Gateway, zone and Access application lists read every page instead of the first 50 (100 for Access).
- OAI-011: an organization-level spend alert passes even when project alerts or projects could not be read.
- Key and invitation age rules compare exact elapsed time instead of whole days.
- OAI-009 matches a used model to its own limits and dated snapshots only (`gpt-4o-mini` no longer counts `gpt-4o` as used), and its summary counts every model, not only the 12 listed.
- Answers: a statement of `N.A.` is read as not applicable.

Fixes from the whole-codebase review (#3, #4). Rule outcomes change for WRK-001 to WRK-004, ZONE-001, ZONE-002, ACC-001, OAI-004, OAI-009, OAI-010 and REPO-001 to REPO-006.

- Cloudflare account: a Worker whose settings could not be read is marked `settingsReadable: false`. WRK-001 to WRK-004 no longer pass, or call themselves not applicable, on its empty bindings and secrets, and ACC-001 says how many Workers could not be classified.
- Cloudflare account: every Worker is listed. Settings are still read for the first 200 only; the rest are marked unread and an error says so, instead of being dropped from the account.
- Cloudflare account: Access application domains keep their path. WRK-004 counts only an application for the whole host (`host` or `host/*`) as covering it. An application for the root path alone (`host/`) is not counted, and the result says that it exists.
- ZONE-001 reads rate limiting rule expressions for the endpoint's path, host and method, with `not`, `and`, `xor` and `or` in Cloudflare's precedence and its case-sensitive comparisons, instead of looking for the path as text. A rule that excludes the endpoint, or is limited to another host or method, no longer counts; an expression it cannot settle is Needs review.
- ZONE-001 and ZONE-002 do not pass when the LLM labels of some zone could not be read.
- OAI-004: a project without a hard limit is Needs review, not Fail, when the organization limit could not be read.
- OpenAI: models from embeddings usage are kept when completions usage cannot be read, and the reverse. `modelsUsed30dUnread` names the usage type not read; OAI-010 says the list may be incomplete and OAI-009 does not narrow its list on a partial read.
- Connectors: every request must complete, body included, within 30 seconds; one that does not fails like any unreadable endpoint and the collection goes on.
- Connectors: a list longer than the page bound, or one that says more remain without giving a cursor, is reported as not readable instead of returned in part (Cloudflare, OpenAI and Anthropic).
- Repository scan: only source and wrangler files count toward the 5,000-file limit. Files too large, unreadable files and directories, unparsable wrangler files and the limit itself are listed in `notScanned`; REPO-001 to REPO-004 and REPO-006 do not pass or call themselves not applicable when anything was left out. REPO-005 is not applicable only on a complete scan; its pass, which rests on an MCP server and an Access or OAuth check both seen in the files read, can still come from a partial scan. Its fail, which says no Access or OAuth check was found, is not readable on a partial scan.
- Repository scan: a `wrangler.json` or `wrangler.jsonc` with a syntax error is listed in `notScanned` instead of being read in part. Comments and trailing commas are accepted, as wrangler accepts them.
- REPO-006 pairs each environment's AI binding with the observability setting that applies to it (its own, else the top-level one).

## 0.2.5 — 2026-11-11

- OAI-009 also returns its values as a table (`table`: one row per model, with requests and tokens per minute as named columns). `observed` is unchanged and says the same thing; the table is for display, so a reader does not have to take a sentence apart. Answers carry it through as `ObservedLine.table`, with `who` naming the account.
- No rule changed. Rules version stays 2026.11.4.

## 0.2.4 — 2026-11-10

- Cloudflare account: when the cf-llm label response carries no operation count, the recorded reason now states what the count field contained, so the cause can be diagnosed. The result stays "not readable"; a missing count is never read as zero.

## 0.2.3 — 2026-11-10

Rules version 2026.11.4. Found by testing against live accounts.

- OpenAI: a 404 that says no spend limit or no model permissions are configured is a readable answer ("none"), so OAI-004 and OAI-005 now fail instead of reporting "not readable". Any other 404 stays unreadable.
- OpenAI: OAI-011 reads organization-level spend alerts as well as project alerts. If the organization alerts cannot be read and a project has none, the result is `needs_review`, not `fail`.
- Cloudflare account: LLM endpoint labels are read from `GET /zones/{zone_id}/api_gateway/labels/managed/cf-llm`. The previous request sent an unsupported `feature` parameter and failed, yet rules reported "no labelled endpoints". When the label cannot be read, ZONE-001 and ZONE-002 are `unverifiable` and ACC-001 says the labels were not readable instead of counting zero.
- Anthropic: `verify` now tests an endpoint the rules need (`/users`) instead of `/me`, and refuses a key that cannot read organization settings, with the reason. Individual organizations have no Admin API.
- New `readNothing(result)`: true when every request of a collection failed.
- Answers: `ANSWER_STATE_LABEL_READER` and `completenessLine(counts, "reader")` give buyer-facing wording; "still needed" lines no longer say "you".
- WRK-001 no longer feeds GAI-04 and WRK-003 no longer feeds GAI-23: neither setting answers those questions.
- Grammar: "0 of 1 gateway has", not "have".

## 0.2.2 — 2026-11-10

- Answers: the list of connected accounts is labelled as product configuration (`origin: "configuration"`), not as an API observation.
- The `complete` answer state is labelled "Statement supplied": it is a mechanical state, not verification.

## 0.2.1 — 2026-11-10

- Display name is now Cloud AI Security. Package names, the `cloudai-scan` command and rule IDs are unchanged.
- README explains the difference between the local scanner and the hosted product.

## 0.2.0 — 2026-11-10

Rules version 2026.11.3. Results now say only what was read.

- New result state `needs_review` for observations that cannot settle a rule alone. WRK-004 (no Cloudflare Access application on an MCP-like Worker) and OAI-001 with an empty audit log use it instead of `fail`.
- No pass from missing data: facts are `undefined` when an endpoint could not be read and checks report `unverifiable`; an account with nothing relevant reports `not_applicable`.
- Every rule declares `limits` (what the result does not show) and `docsUrl`. Results carry `observed`: publishable values such as rate limits and model names, never names, emails or amounts.
- OpenAI: hard spend limits (OAI-004) are separated from spend alerts (new OAI-011). Model permissions, data retention, spend limits and rate limits are read from their documented endpoints. Archived projects are ignored.
- Anthropic: models come from `/analytics/usage`; spend limits from `/spend_limits` where readable; key workspace from `scope.workspace_id`.
- AI Gateway: guardrails, DLP, spend limits and stored keys read from the documented gateway fields.
- Cloudflare account: only operations Cloudflare labelled `cf-llm` count as LLM endpoints. WRK-001 is described as a name match, not proof of a bypass.
- Connectors enforce a read-only allow-list and redact credentials from error text.
- `buildAnswers` turns results and statements into the 25 questionnaire answers with a state each: complete, partial, needs statement, not readable, not applicable.

## 0.1.1 — 2026-11-10

- Every check declares `source`: the provider API call and fields it reads. Results carry it and the CLI prints it under each failure.
- Summaries agree in number ("1 file uses…", "2 files use…"); owner and admin counts use proper plurals.
- Rules version 2026.11.2.

## 0.1.0 — 2026-11-03

- First release: `cloudai-scan repo` (7 rules) and `cloudai-scan account` (14 rules across AI Gateway, Workers, zones and Access).
- `@cloudaisecurity/checks` 2026.11.1: adds `cloudflare-account` and `repo` providers to the OpenAI, Anthropic and AI Gateway rules.
- `@cloudaisecurity/connectors` 0.1.0: read-only collectors for OpenAI, Anthropic, Cloudflare AI Gateway and Cloudflare account inventory.
