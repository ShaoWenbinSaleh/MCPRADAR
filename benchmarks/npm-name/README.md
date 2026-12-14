# First audit from a bare npm package name

Goal: when a user has only an npm package name, report which tools the server defines,
which startup conditions the code enforces, and which switches restrict or relax it.

## Protocol (2026-12-13)

- `dev.json` (36 packages) was used while changing the rules. `holdout.json` (20 packages)
  was fixed before any change, audited at baseline, and not opened again until after the
  last rule change. Failures stay in the denominator.
- Each package is audited by bare name with `python benchmarks/run.py --corpus <set>.json`.
  Raw reports are regenerable and git-ignored; `summary.json` and `SUMMARY.md` are kept.
- Yield is the share of acquired packages where a report contains that kind of evidence. It
  is not an accuracy rate. New evidence on the held-out set was spot-checked against package
  source (tool names, switch polarity); see the notes below.

## Results

| Set | Run | Acquired | Tools found | Tools traced to a registration | Startup conditions | Declared switches | Conditions or switches |
|---|---|---|---|---|---|---|---|
| dev | baseline (0.3.5) | 36/36 | 14 (38%) | 14 | 16 (44%) | - | 16 (44%) |
| dev | after | 36/36 | 26 (72%) | 18 (50%) | 18 (50%) | 12 (33%) | 24 (66%) |
| holdout | baseline (0.3.5) | 18/20 | 4 (22%) | 4 | 6 (33%) | - | 6 (33%) |
| holdout | after | 18/20 | 11 (61%) | 7 (38%) | 6 (33%) | 3 (16%) | 9 (50%) |
| dev | round 2 | 36/36 | 26 (72%) | 18 (50%) | 19 (52%) | 12 (33%) | 25 (69%) |
| holdout | round 2 | 18/20 | 11 (61%) | 7 (38%) | 8 (44%) | 4 (22%) | 11 (61%) |
| holdout2 | round 1 code | 29/29 | 14 (48%) | 9 (31%) | 6 (21%) | 5 (17%) | 8 (28%) |
| holdout2 | round 2 | 29/29 | 14 (48%) | 9 (31%) | 6 (21%) | 5 (17%) | 8 (28%) |
| dev | round 3 | 36/36 | 28 (78%) | 18 (50%) | 20 (56%) | 12 (33%) | 26 (72%) |
| holdout2 | round 3 (tuning) | 29/29 | 20 (69%) | 10 (34%) | 8 (28%) | 5 (17%) | 10 (34%) |
| holdout3 | round 2 code | 29/30 | 11 (37%) | 7 (23%) | 1 (3%) | 12 (40%) | 13 (43%) |
| holdout3 | round 3 | 30/30 | 16 (53%) | 10 (33%) | 1 (3%) | 13 (43%) | 14 (47%) |

Round 2 used dev and holdout as tuning sets (holdout was opened for diagnosis after round 1, so
it is no longer held out). `holdout2.json` (29 packages) was fixed and audited with the round-1
code before any round-2 change. **Round 2 produced no gain on holdout2**: every new rule fired
only on tuning-set packages. The delegation notice (below) was narrowed after its first
holdout2 run named generic libraries (`zod`, `commander`), so holdout2 is no longer clean for
that notice; the condition and switch counts were identical in both holdout2 runs.

Held-out acquisition failures: `@hyperbrowser/mcp` does not exist on npm (a corpus error,
kept in the denominator); `@negokaz/excel-mcp-server` is about 105 MB and exceeds the 32 MiB
download budget, which the report now states instead of a generic failure.

## What changed

- **Tool discovery.** List handlers written as `async () => ({ tools })`, wrapped handlers and
  `const r = { tools }; return r;` are now traced. Object literals shaped like MCP tool
  definitions (literal `name`, `description`, and `inputSchema`, or FastMCP `parameters` with
  `execute`) are reported with `"attribution": "definition_shape"`: the definition exists, its
  registration is not traced. Test and fixture paths are excluded.
- **Declared switches** (`details.declaredSwitches`, separate from `installationConditions`):
  read-only, override, bind-address, scope and credential-on-command-line options declared via
  Commander/cac, yargs (including option tables spread across modules), `node:util`
  `parseArgs` and direct argv comparisons; positional arguments that override a built-in
  default; environment variables named like safety switches (`ALLOW_DELETE_OPERATION`,
  `ES_SSL_SKIP_VERIFY`, `*_READ_ONLY`, `*_ALLOWED_HOSTS`), which also move out of the
  credential list into `environmentSettings`. Each switch carries `"effect": "not_traced"`;
  flags a traced condition already explains are not repeated. Help text is used only to
  classify and is never copied into a report. The full option inventory is in `cliOptions`.
- **Environment checks.** `throw new <Name>Error(...)` counts as a rejection; a variable bound
  in an enclosing scope (for example a constructor default parameter) is followed for names of
  four or more characters. A throw inside a function is now worded as "throws (whether at
  startup or on first use is not traced)" instead of "startup check": in
  `mcp-server-kubernetes` the two former "startup" conditions are in optional loaders that run
  only for the chosen authentication method.
- **Bundles.** The per-module budget for condition analysis rose to 4 MiB / 1.5M tokens so that
  single-file bundles (for example `exa-mcp-server`, 464k tokens) are analyzed rather than skipped.

## Round 2 changes (2026-12-14)

- **Alternatives and fallbacks.** `process.env.A || process.env.B` checked as missing is
  reported as "Set A or B" and each credential row carries `anyOf`. A non-empty literal fallback
  (`|| "demo"`) means the value is never missing, so a falsy check on it is not a condition.
  Checks on `this.field` bound from the environment are followed (`@hubspot/mcp-server`).
- **Environment schemas.** `<z>.object({...}).parse(process.env)` (also via a single named
  `const`) reports keys with no `.optional()/.default()/...` as required and `z.enum([...])` as
  allowed values. `safeParse`, `.partial()` and schemas parsed against anything else are ignored
  (`@translated/lara-mcp`).
- **Argument checks.** `args.length < K` and `!LIST.includes(args[N])` followed by exit or throw
  become conditions, but only when no `return` precedes them in the enclosing block: in
  `@neondatabase/mcp-server-neon` an earlier `return` for `export-tools` makes the two-argument
  check path-specific, so only "at least one argument" is reported.
- **All-interfaces defaults.** An environment variable or option whose declared default is
  `0.0.0.0` or `::` is reported as a bind-address switch.
- **Delegated implementation** (`details.delegatedImplementation`, only when no tool is found):
  dependencies named as MCP packages that the package imports, and the non-utility imports of a
  hand-off bin (at most 4 KiB, no packaged JS of its own). The report says the dependency *may*
  hold the server and should be audited too; it is not fetched.

## Round 3 changes (2026-12-14)

Protocol: `holdout3.json` (30 packages) was drawn before any round-3 change: npm search results
for MCP server terms, excluding earlier corpora, shuffled with seed 20261214, first 30 with a
`bin` entry and no sdk/client/inspector/types/middleware/proxy/gateway/framework/create- in the
name. holdout2 became a tuning set. The round-2 baseline run of holdout3 lost
`@aventurevc/mcp-server` to a transient registry error; it has no tools, so the tool gain
(11 → 16) is like for like, while its one switch accounts for the switch change (12 → 13).

**Fresh-set result: tools rose from 11 to 16 packages (10 traced to a registration, up from 7);
startup conditions stayed at 1 of 30.** After seeing holdout3 output, one precision fix found on
dev (below, `type: "function"`) was applied and holdout3 rerun; the counts did not change.

- **Wrapper registrations.** A local function that forwards its first parameter to
  `registerTool`/`tool` (`const tool = (name, ...) => server.registerTool(name, ...)`) is
  followed to its call sites with literal names; these are traced registrations
  (`@dynatrace-oss/dynatrace-mcp-server`, 17 tools).
- **Registration by field.** When a package registers tools in a loop by a property
  (`server.tool(tool.method, ...)`, or `name: t.name` in a tools/list response), objects with a
  literal value for that property, a `description` and a schema key (`parameters`, `schema`,
  `args`) are reported as definition shapes, as are modules exporting `method`, `description`
  and `parameters` (one tool per module). Paddle, Postman, LaunchDarkly, Raygun.
- **Model function definitions excluded.** Objects with `type: "function"` (LLM
  function-calling definitions inside bundled AI SDKs) are not tool shapes; `@sentry/mcp-server`
  had reported a `json` tool from one.
- **Large bundles.** Tool analysis now covers files up to 6 MiB / 1.5M tokens (was 2 MiB /
  100k tokens), so single-file bundles are no longer skipped; a 5 MB bundle takes about 2 s.
- **Minified exits.** `KEY || (console.error(...), process.exit(1));` at statement level is a
  startup check (`mcp-server-giphy`). Exit code 0, no exit, or use inside an expression is not.
- **Option or environment.** `const key = options.apiKey || process.env.KEY; if (!key) throw`
  is reported as "Set KEY (or the apiKey option)" (`@paddle/paddle-mcp`, `@stripe/mcp`).

## Still out of reach

- Servers whose implementation lives in a dependency (`@playwright/mcp` hands off to
  `playwright-core`, `@twilio-alpha/mcp` to `@twilio-alpha/openapi-mcp-server`): the report now
  names the dependency, but only the package's own files are inspected. Fetching dependencies
  would need version resolution of semver ranges at acquisition time, outside the offline worker.
- Custom argument parsers with no flag literals in comparisons (`@stripe/mcp` splits
  `--key=value` and checks names against an array) and checks through object fields
  (`airtable-mcp-server` checks `this.apiKey`).
- Startup conditions did not rise on any fresh held-out set (holdout 6/18 after round 1,
  holdout2 6/29 after round 2, holdout3 1/30 after round 3). Tool discovery generalizes;
  condition rules so far do not. Credentials are read in 24 of 30 holdout3 packages, but yield
  alone cannot tell whether a check that rejects a missing value exists and was missed, or does
  not exist; telling these apart needs a hand-labelled set.
