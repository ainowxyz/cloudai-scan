import { CHECKS_VERSION, runChecks, type Severity } from "@cloudaisecurity/checks";
import { cloudflareAccountConnector, cloudflareAiGatewayConnector } from "@cloudaisecurity/connectors";
import { renderJson, renderText, unsettledSections, worstFailure, type Section } from "./report.js";
import { scanRepo } from "./repo-scan.js";

const HELP = `cloudai-scan — find ungoverned AI usage on Cloudflare

Usage:
  cloudai-scan repo [path]            Scan a Workers repository (no credentials). Default: current directory.
  cloudai-scan account                Scan a Cloudflare account. Needs CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID
                                      (or --token / --account).
  cloudai-scan rules                  Print the rule catalogue.

Options:
  --json                              JSON output
  --fail-on <high|medium|low|none>    Exit 1 when a failing check is at least this severe (default: high)
  --only-gateway                      Account mode: only AI Gateway checks
  --skip-gateway                      Account mode: everything but the AI Gateway checks
  --token <t> --account <id>          Credentials for account mode

Exit codes:
  0  no failing check at or above --fail-on
  1  a failing check at or above --fail-on. This comes before 2, so another part may not have been read.
  2  the scan could not run, or in account mode no check could be settled for the AI Gateway or the account
     inventory (token rejected or missing permissions). --fail-on does not change this. For a token that only
     reads AI Gateway, add --only-gateway; for one that cannot read it, add --skip-gateway.

Token scope for account mode (read-only):
  Account: Workers Scripts Read, AI Gateway Read, Account Analytics Read, Access: Apps and Policies Read
    (with --skip-gateway, AI Gateway Read and Account Analytics Read are not needed)
  Zone (all zones): Zone Read, Workers Routes Read, Zone WAF Read, API Gateway Read, Bot Management Read

Nothing is uploaded anywhere. Credentials are used only against api.cloudflare.com.
`;

const SEVERITY_RANK: Record<Severity, number> = { high: 0, medium: 1, low: 2, info: 3 };

/** Options that take a value. Their values are not positional arguments. */
const VALUE_OPTIONS = new Set(["--fail-on", "--token", "--account"]);
const FAIL_ON = new Set(["high", "medium", "low", "none"]);

function arg(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
}

function positionals(args: string[]): string[] {
  return args.filter((a, i) => !a.startsWith("-") && !VALUE_OPTIONS.has(args[i - 1] ?? ""));
}

export async function main(argv: string[]): Promise<number> {
  const [cmd = "help", target] = positionals(argv);
  const json = argv.includes("--json");
  const failOn = (arg(argv, "--fail-on") ?? "high") as Severity | "none";
  const sections: Section[] = [];
  const notScanned: string[] = [];

  if (cmd === "help" || argv.includes("--help") || argv.includes("-h")) {
    process.stdout.write(HELP);
    return 0;
  }

  if (!FAIL_ON.has(failOn)) {
    process.stderr.write(`Unknown --fail-on value: ${failOn}. Use high, medium, low or none.\n`);
    return 2;
  }

  if (cmd === "rules") {
    const { allChecks } = await import("@cloudaisecurity/checks");
    const rows = allChecks().map(({ evaluate: _e, ...c }) => c);
    process.stdout.write(json ? JSON.stringify({ version: CHECKS_VERSION, checks: rows }, null, 2) + "\n" : rows.map((c) => `${c.id.padEnd(9)} ${c.severity.padEnd(6)} ${c.provider.padEnd(21)} ${c.title}`).join("\n") + "\n");
    return 0;
  }

  if (cmd === "repo") {
    const facts = await scanRepo(target ?? process.cwd());
    const skipped = facts.notScanned?.length ? `, ${facts.notScanned.length} not scanned` : "";
    sections.push({ title: `Repository ${facts.root} (${facts.files.length} relevant files, ${facts.wrangler.length} wrangler configs${skipped})`, results: runChecks("repo", facts) });
  } else if (cmd === "account") {
    const secret = arg(argv, "--token") ?? process.env.CLOUDFLARE_API_TOKEN;
    const accountId = arg(argv, "--account") ?? process.env.CLOUDFLARE_ACCOUNT_ID;
    if (!secret || !accountId) {
      process.stderr.write("Set CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID (or pass --token and --account).\n");
      return 2;
    }
    const creds = { secret, accountId };
    const onlyGateway = argv.includes("--only-gateway");
    const skipGateway = argv.includes("--skip-gateway");
    if (onlyGateway && skipGateway) {
      process.stderr.write("Use --only-gateway or --skip-gateway, not both.\n");
      return 2;
    }
    if (skipGateway) {
      // Said in the log and in the report: with no AI Gateway section, a clean run must not read as covering it.
      notScanned.push("AI Gateway (--skip-gateway)");
      process.stderr.write("AI Gateway was not scanned (--skip-gateway).\n");
    } else {
      const gw = await cloudflareAiGatewayConnector.verify(creds);
      const c = await cloudflareAiGatewayConnector.collect(creds);
      // The gateway verify asks about a user token and refuses an account-owned one, so gateways that were read still count.
      if (gw.ok || c.facts.gateways) {
        sections.push({ title: `AI Gateway (${c.facts.gateways?.length ?? "unreadable"} gateways)`, results: runChecks("cloudflare-ai-gateway", c.facts), errors: c.errors });
      } else {
        // What the reads said, too: for an account-owned token the refused user token check is not why they failed.
        sections.push({ title: "AI Gateway", results: [], errors: [{ endpoint: "verify", status: 0, message: gw.error ?? "not readable" }, ...c.errors] });
      }
    }
    if (!onlyGateway) {
      const acc = await cloudflareAccountConnector.verify(creds);
      if (acc.ok) {
        const c = await cloudflareAccountConnector.collect(creds);
        sections.push({ title: `Account inventory (${c.facts.workers?.length ?? "unreadable"} Workers, ${c.facts.zones?.length ?? "unreadable"} zones)`, results: runChecks("cloudflare-account", c.facts), errors: c.errors });
      } else {
        sections.push({ title: "Account inventory", results: [], errors: [{ endpoint: "verify", status: 0, message: acc.error ?? "not readable" }] });
      }
    }
  } else {
    process.stderr.write(`Unknown command: ${cmd}\n\n${HELP}`);
    return 2;
  }

  process.stdout.write((json ? renderJson(sections, CHECKS_VERSION, notScanned) : renderText(sections, CHECKS_VERSION, notScanned)) + "\n");
  const worst = worstFailure(sections);
  if (failOn !== "none" && worst && SEVERITY_RANK[worst] <= SEVERITY_RANK[failOn]) return 1;
  // An expired or under-scoped token must not let a CI job pass, whatever --fail-on says.
  const unsettled = cmd === "account" ? unsettledSections(sections) : [];
  if (unsettled.length > 0) {
    process.stderr.write(`No check could be settled for: ${unsettled.map((s) => s.title).join(", ")}. Check the API token, its permissions and the account ID.\n`);
    return 2;
  }
  return 0;
}
