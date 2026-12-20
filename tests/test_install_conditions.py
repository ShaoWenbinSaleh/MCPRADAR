import ast
import unittest
from pathlib import PurePosixPath

from mcp_radar.install_conditions import collect


class GenericConditionsTest(unittest.TestCase):
    def python_report(self, source):
        from mcp_radar.install_conditions import collect_python_conditions

        report = {"details": {}, "coverage": {}}
        collect_python_conditions(report, [("sample.py", ast.parse(source))])
        return report

    def test_resolver_requires_token_only_with_unset_alternatives(self):
        source = """import os
class Auth:
    def get(self):
        if self.runtime:
            return self.runtime
        token = os.getenv("SERVICE_TOKEN")
        if token:
            return token
        if self.config:
            return self.config.token
        raise ValueError()
"""
        report = self.python_report(source)
        row, = report["details"]["credentialRequirements"]
        self.assertEqual(row["requirement"], "required")
        self.assertEqual(row["uses"][0]["whenFalsy"], ["self.runtime", "self.config"])
        for fallback in ('return "anonymous"', 'return None'):
            row, = self.python_report(source.replace("raise ValueError()", fallback))["details"]["credentialRequirements"]
            self.assertEqual(row["requirement"], "unconfirmed")

    def test_settings_literal_key_with_unrelated_timeout_hook(self):
        source = """from pydantic_settings import BaseSettings, SettingsConfigDict
class Options(BaseSettings):
    REMOTE_API_KEY: str = ""
    TIMEOUT: int = 5
    model_config = SettingsConfigDict(extra="allow")
    def model_post_init(self, context):
        if self.TIMEOUT < 0:
            self.TIMEOUT = 5
    @property
    def path(self):
        return "/local"
"""
        def requirement(code):
            row, = self.python_report(code)["details"]["credentialRequirements"]
            return row["requirement"]
        self.assertEqual(requirement(source), "optional")
        self.assertEqual(requirement(source.replace("self.TIMEOUT = 5", "raise ValueError()")), "unconfirmed")
        self.assertNotIn("credentialRequirements", self.python_report(
            source.replace('extra="allow"', 'env_prefix="APP_"'))["details"])

    def test_boolean_transport_option_from_local_helper(self):
        source = """import os
from fastmcp import FastMCP
server = FastMCP()
def flag(name):
    value = os.getenv(name)
    return value == "yes"
def main():
    enabled = flag("SERVICE_STATELESS")
    server.run(stateless_http=enabled)
"""
        settings = self.python_report(source)["details"]["environmentSettings"]
        self.assertEqual([(s["variable"], s["kind"]) for s in settings], [("SERVICE_STATELESS", "stateless_http")])
        for modified in (source.replace("def main():", "def main(flag):"),
                         source.replace("stateless_http=enabled", "stateless_http=False"),
                         source.replace("os.getenv(name)", 'os.getenv("OTHER")')):
            self.assertFalse(self.python_report(modified)["details"].get("environmentSettings"))

    def test_parsed_flag_or_environment_rejected_when_both_missing(self):
        source = """def main():
    import argparse
    import os
    parser = argparse.ArgumentParser()
    parser.add_argument("--api-key")
    args = parser.parse_args()
    key = args.api_key or os.getenv("SERVICE_API_KEY")
    if not key:
        parser.error("missing")
if __name__ == "__main__":
    import os
    key = os.getenv("SERVICE_API_KEY")
    if not key:
        raise ValueError()
"""
        report = self.python_report(source)
        row, = report["details"]["credentialRequirements"]
        self.assertEqual((row["variable"], row["requirement"], row["uses"][0]["flag"]),
                         ("SERVICE_API_KEY", "optional", "--api-key"))
        self.assertTrue(any("as __main__" in condition for condition in report["conditions"]))
        multi = source.replace('parser.add_argument("--api-key")', """parser.add_argument("--host")
    parser.add_argument("--api-key")
    parser.add_argument("--verbose", action="store_true")""")
        row, = self.python_report(multi)["details"]["credentialRequirements"]
        self.assertEqual(row["uses"][0]["flag"], "--api-key")
        for changed in (
            multi.replace('parser.parse_args()', 'parser.parse_args([])'),
            multi.replace('"--host"', '"--host", dest="api_key"'),
        ):
            self.assertFalse(self.python_report(changed)["details"].get("credentialRequirements"))
        mismatch = source.replace("args.api_key or", "args.other or")
        self.assertFalse(self.python_report(mismatch)["details"].get("credentialRequirements"))

    def test_logging_and_config_path_need_use_evidence(self):
        source = """import os, logging
from pathlib import Path
levels = {"INFO": logging.INFO, "DEBUG": logging.DEBUG}
def level():
    label = os.getenv("APP_LOG_LEVEL", "INFO").upper()
    return levels.get(label, logging.INFO)
def load():
    filename = os.getenv("APP_CONFIG_PATH")
    if filename:
        path = Path(filename)
"""
        result = self.python_report(source)["details"]
        self.assertEqual({r["variable"]: r["kind"] for r in result["environmentSettings"]},
                         {"APP_CONFIG_PATH": "config_path", "APP_LOG_LEVEL": "log_level"})
        mismatched = source.replace("get(label,", "get(other,").replace("Path(filename)", "Path(other)")
        self.assertFalse(self.python_report(mismatched)["details"].get("environmentSettings"))

        for altered in (
            source.replace('"DEBUG": logging.DEBUG', '"DEBUG": object()'),
            source.replace("def level():", "def level(levels):"),
            source.replace("def level():", 'levels["INFO"] = object()\ndef level():'),
        ):
            settings = self.python_report(altered)["details"]["environmentSettings"]
            self.assertNotIn("APP_LOG_LEVEL", {row["variable"] for row in settings})

    def test_fastmcp_run_options_are_configuration(self):
        report = self.python_report("""import os
from fastmcp import FastMCP
server = FastMCP()
def main():
    host = os.getenv("SERVICE_HOST", "").strip() or "localhost"
    token = os.getenv("SERVICE_TOKEN")
    server.run(host=host)
""")
        setting, = report["details"]["environmentSettings"]
        self.assertEqual(setting["variable"], "SERVICE_HOST")
        row, = report["details"]["credentialRequirements"]
        self.assertEqual(row["variable"], "SERVICE_TOKEN")

    def test_fastmcp_transport_requires_unshadowed_server(self):
        template = """import os
from fastmcp import FastMCP
server = FastMCP()
{extra}
def main({parameter}):
    host = os.getenv("SERVICE_HOST")
    {call}
"""
        for extra, parameter, call in [
            ("", "server", "server.run(host=host)"),
            ("server = other", "", "server.run(host=host)"),
            ("", "", "def nested(server): server.run(host=host)"),
            ("", "", "server = other; server.run(host=host)"),
        ]:
            with self.subTest(extra=extra, parameter=parameter, call=call):
                report = self.python_report(template.format(extra=extra, parameter=parameter, call=call))
                self.assertFalse(report["details"].get("environmentSettings"))

    def test_python_env_guards_use_actual_missing_value(self):
        report = self.python_report(
            'import os\n'
            'if not os.environ.get("DIRECT_KEY"): raise ValueError()\n'
            'empty = os.getenv("EMPTY_KEY", "")\n'
            'if not empty: raise ValueError()\n'
            'if os.getenv("NON_NULL", "") is None: raise ValueError()\n'
            'key = os.getenv("HAS_DEFAULT", default="local")\n'
            'if not key: raise ValueError()\n'
            'key = os.getenv("DYNAMIC", choose_default())\n'
            'if not key: raise ValueError()\n'
        )
        reqs = {r["variable"]: r for r in report["details"]["credentialRequirements"]}
        self.assertEqual({k for k, r in reqs.items() if r["requirement"] == "required"},
                         {"DIRECT_KEY", "EMPTY_KEY"})
        self.assertEqual(reqs["DYNAMIC"]["requirement"], "unconfirmed")
        self.assertEqual(len(report["conditions"]), 2)
        self.assertEqual([e["line"] for e in reqs["EMPTY_KEY"]["evidence"]], [3, 4, 4])

    def test_python_guarded_subscripts_and_reassigned_reads(self):
        report = self.python_report(
            'import os\n'
            'def start():\n'
            '    try: value = os.environ["RECOVERABLE"]\n'
            '    except KeyError: value = "local"\n'
            '    if debug: print(os.environ["DEBUG_ONLY"])\n'
            '    token = os.getenv("OLD_KEY")\n'
            '    token = read_config()\n'
            '    if not token: raise ValueError()\n'
            '    other = os.getenv("MAY_CHANGE")\n'
            '    if local: other = read_config()\n'
            '    if not other: raise ValueError()\n'
        )
        self.assertFalse(report.get("conditions"))
        self.assertEqual({r["variable"]: r["requirement"] for r in
                          report["details"]["credentialRequirements"]},
                         dict.fromkeys(["RECOVERABLE", "DEBUG_ONLY", "OLD_KEY", "MAY_CHANGE"], "unconfirmed"))

    def test_click_envvar_alternatives_and_default(self):
        report = self.python_report(
            'import click\n'
            '@click.option("--key", required=True, envvar=["APP_KEY", "TEAM_KEY"])\n'
            '@click.option("--region", required=True, envvar="REGION", default="local")\n'
            '@click.option("--token", envvar="TOKEN")\n'
            'def run(key, region, token): pass\n'
        )
        condition, = report["details"]["installationConditions"]
        for value in ("--key", "APP_KEY", "TEAM_KEY"):
            self.assertIn(value, condition["condition"])
        self.assertEqual(condition["evidence"][0]["line"], 2)
        self.assertEqual({r["variable"]: r["requirement"] for r in
                          report["details"]["credentialRequirements"]},
                         dict.fromkeys(["APP_KEY", "TEAM_KEY", "TOKEN"], "optional"))
        region, = report["details"]["environmentSettings"]
        self.assertEqual((region["variable"], region["kind"], region["flag"]), ("REGION", "cli_option", "--region"))

    def test_click_required_defaults_and_prompts(self):
        for options, requires_input in [
            ("", True), ("default=None", False), ("default=''", False),
            ("prompt=''", False), ("prompt=False", True),
            ("multiple=True, default=()", True), ("multiple=True, default=[]", True),
            ("multiple=True, default=('example',)", False),
        ]:
            with self.subTest(options=options):
                report = self.python_report(
                    f"import click\n@click.option('--token', envvar='APP_TOKEN', required=True, {options})\n"
                    "def cli(token): pass"
                )
                self.assertEqual(bool(report.get("conditions")), requires_input)
                row, = report["details"]["credentialRequirements"]
                self.assertEqual(row["requirement"], "optional")

    def test_click_option_uses_qualified_decorator(self):
        source = """from click import option as configure
@configure("--port", envvar="SERVICE_PORT", type=int)
@configure("--auth-token", envvar="SERVICE_TOKEN", required=True)
def start(port, auth_token): pass
"""
        report = self.python_report(source)
        row, = report["details"]["environmentSettings"]
        self.assertEqual((row["variable"], row["flag"]), ("SERVICE_PORT", "--port"))
        cred, = report["details"]["credentialRequirements"]
        self.assertEqual((cred["variable"], cred["requirement"]), ("SERVICE_TOKEN", "optional"))
        unrelated = self.python_report(source.replace("from click", "from unrelated"))
        self.assertFalse(unrelated["details"].get("credentialRequirements"))

    def test_argparse_env_default_and_mode_rejection(self):
        source = """import argparse, os
def make():
    p = argparse.ArgumentParser()
    p.add_argument("--api-key", default=os.getenv("KEY"))
    p.add_argument("--client-type", default=os.getenv("MODE"))
    return p
def main():
    parser = make()
    args = parser.parse_args()
    if args.client_type == "remote":
        if not args.api_key:
            parser.error("missing")
"""
        report = self.python_report(source)
        item, = report["details"]["credentialRequirements"]
        self.assertEqual((item["variable"], item["requirement"]), ("KEY", "optional"))
        self.assertEqual(report["details"]["environmentSettings"][0]["variable"], "MODE")
        self.assertEqual(report["conditions"], ["When --client-type is remote, supply --api-key or set KEY."])
        self.assertFalse(self.python_report(source.replace("parser.error", "logger.error")).get("conditions"))

    def test_imported_env_reader_and_tool_header(self):
        source = (
            'from os import getenv as env\n'
            'KEY = env("DEMO_CREDENTIAL")\n'
            '@server.call_tool()\n'
            'async def query():\n'
            '    return await client.post(url, headers={"Authorization": f"Bearer {KEY}"})\n'
        )
        report = self.python_report(source)
        item, = report["details"]["credentialRequirements"]
        self.assertEqual((item["variable"], item["requirement"], item["tokenScope"]),
                         ("DEMO_CREDENTIAL", "unconfirmed", "unknown"))
        use, = item["uses"]
        self.assertEqual((use["kind"], use["handler"]), ("tool_request_header", "query"))
        self.assertEqual([e["line"] for e in use["evidence"]], [2, 3, 5])
        self.assertFalse(report.get("conditions"))
        shadow = self.python_report(source.replace("query()", "query(KEY)"))
        self.assertNotIn("uses", shadow["details"]["credentialRequirements"][0])
        foreign = self.python_report(source.replace("from os", "from demo"))
        self.assertFalse(foreign["details"].get("credentialRequirements"))

    def test_settings_alias_and_validation(self):
        source = (
            'from pydantic_settings import BaseSettings as Settings\n'
            'from pydantic import Field as field, model_validator\n'
            'class Options(Settings):\n'
            '    api_key: str | None = field(default=None, validation_alias="DEMO_AUTH")\n'
            '    cache_dir: str | None = field(default=None, validation_alias="CACHE_DIR")\n'
            '    @model_validator(mode="after")\n'
            '    def validate_settings(self):\n'
            '        if self.cache_dir:\n'
            '            if self.api_key: raise ValueError()\n'
            '        return self\n'
        )
        item, = self.python_report(source)["details"]["credentialRequirements"]
        self.assertEqual((item["variable"], item["requirement"]), ("DEMO_AUTH", "optional"))
        self.assertEqual([e["line"] for e in item["evidence"]], [3, 4])
        for changed in (source.replace("if self.cache_dir:", "if not self.api_key:").replace(
                "if self.api_key: raise ValueError()", "raise ValueError()"),
                source.replace("api_key: str | None", "api_key: str"),
                source.replace("default=None,", "default=...,", 1)):
            self.assertEqual(self.python_report(changed)["details"]["credentialRequirements"][0]["requirement"],
                             "unconfirmed")
        for changed in (source.replace("from pydantic_settings", "from elsewhere"),
                        source.replace("from pydantic import", "from elsewhere import")):
            self.assertFalse(self.python_report(changed)["details"].get("credentialRequirements"))

    def test_environment_settings_and_empty_string_guard(self):
        report = self.python_report(
            'import os\n'
            'def connect(port=int(os.getenv("DEMO_PORT", "443"))): pass\n'
            'encoding = os.environ.get("PYTHONIOENCODING")\n'
            'key = os.getenv("ACCESS", "")\n'
            'if key == "": raise ValueError()\n'
            'other = os.getenv("OTHER")\n'
            'if other == "": raise ValueError()\n'
        )
        self.assertEqual({i["variable"]: i["kind"] for i in report["details"]["environmentSettings"]},
                         {"DEMO_PORT": "port", "PYTHONIOENCODING": "stdio_encoding"})
        self.assertEqual({i["variable"]: i["requirement"] for i in report["details"]["credentialRequirements"]},
                         {"ACCESS": "required", "OTHER": "unconfirmed"})

    def test_python_header_use_and_eager_lookup_evidence(self):
        report = self.python_report(
            'import os\n'
            'headers = {"Authorization": os.environ["HEADER_KEY"].strip()}\n'
            'key = local or os.environ["FALLBACK"]\n'
            'hint = os.getenv("HEADER_HINT")\n'
            'if hint: print("Authorization")\n'
            'token = os.getenv("AUTH_TOKEN")\n'
            'if token: headers["Authorization"] = "Bearer " + token\n'
            'if os.environ["MODE"] == "dev": pass\n'
        )
        reqs = {r["variable"]: r for r in report["details"]["credentialRequirements"]}
        self.assertEqual({k: r["requirement"] for k, r in reqs.items()}, {
            "HEADER_KEY": "required", "FALLBACK": "unconfirmed",
            "HEADER_HINT": "unconfirmed", "AUTH_TOKEN": "optional", "MODE": "required",
        })
        self.assertEqual([e["line"] for e in reqs["AUTH_TOKEN"]["evidence"]], [6, 7, 7])
        self.assertEqual(reqs["AUTH_TOKEN"]["tokenScope"], "unknown")

    def inspect(self, code):
        path = PurePosixPath("package/build/start.cjs")
        report = {"details": {"entrypoints": [{"label": "demo", "present": True, "member": str(path)}]}, "coverage": {}}
        collect(report, {path: memoryview(code.encode())})
        self.assertEqual(report["coverage"]["installation_conditions"], "partial")
        return report.get("conditions", [])

    def test_unknown_flag_and_tool_names(self):
        self.assertIn("Set --offline", self.inspect('const off=process.argv.includes("--offline"); if(!off) api.registerTool("lookup", cb);')[0])
        self.assertIn("Omit --online", self.inspect('const on=process.argv.includes("--online"); if(on) api.registerTool("send", cb);')[0])

    def test_help_unrelated_guard_and_unexecuted_function(self):
        for code in ['// --offline', 'const off=process.argv.includes("--offline"); if(other) throw new Error("x");',
                     'function unused(){const off=process.argv.includes("--offline"); if(off) throw new Error("x");}']:
            self.assertEqual(self.inspect(code), [])

    def test_positional_rejection(self):
        self.assertTrue(self.inspect('const args=process.argv.slice(2); if(args.length===0) throw new Error("empty");'))

    def test_required_option_on_active_parser(self):
        declaration = 'import {Command as Parser} from "commander"; const app=new Parser(); app.requiredOption("--target <path>", "Choose a path"); '
        self.assertEqual(len(self.inspect(declaration + 'app.parse(process.argv);')), 1)
        self.assertEqual(self.inspect(declaration + 'another.parse(process.argv);'), [])

    def test_enum_needs_same_option_and_rejection(self):
        code = ('const parser = new Command().option("--format <style>", "format").parse(process.argv); '
                'const conf=parser.opts(); const forms=["ascii","hex"]; '
                'if(!forms.includes(conf.format)) { console.error("bad"); process.exit(1); }')
        self.assertIn("ascii, hex", self.inspect(code)[0])
        self.assertEqual(self.inspect(code.replace("conf.format","conf.other")), [])
        self.assertEqual(self.inspect(code.replace("process.exit(1)", "warn()")), [])

    def test_positional_logging_alone_is_insufficient(self):
        code = 'const args=process.argv.slice(2); if(args.length===0){console.error("empty");}'
        self.assertEqual(self.inspect(code), [])

    def inspect_tree(self, files, entry="package/dist/index.js"):
        members = {PurePosixPath(k): memoryview(v.encode()) for k, v in files.items()}
        report = {
            "details": {"entrypoints": [{"label": "demo", "present": True, "member": entry}]},
            "coverage": {},
        }
        collect(report, members)
        self.assertEqual(report["coverage"]["installation_conditions"], "partial")
        return report

    def test_notion_minified_auth_flag_and_negative_controls(self):
        # Line 1 has help text first, then the real parser; line 2 uses a comma-expression `if(...)`.
        code = (
            'function early(t){if(!t)process.exit(1)}\n'
            'const h="--unsafe-disable-auth disables auth";function parse(a){let t=!1;'
            'for(const x of a)x==="--unsafe-disable-auth"?t=!0:null;const n=process.env.NOTION_TOKEN;return{unsafeDisableAuth:t,n}}\n'
            'function boot(i,s,l){if(s.get("/health",()=>{}),!i.unsafeDisableAuth)s.use("/mcp",l)}'
        )
        report = self.inspect_tree({"package/bin/cli.mjs": code}, entry="package/bin/cli.mjs")
        conds = report["details"]["installationConditions"]
        self.assertEqual(len(conds), 1)
        self.assertIn("--unsafe-disable-auth", conds[0]["condition"])
        self.assertIn("/mcp", conds[0]["condition"])
        ev = conds[0]["evidence"]
        self.assertEqual([e["line"] for e in ev], [2, 3, 3])
        line2 = code.splitlines()[1]
        self.assertGreater(ev[0]["column"], line2.index("x==="))
        # Short minified `t` in early() must not cross-link with `NOTION_TOKEN` in parse().
        reqs = {r["variable"]: r for r in report["details"]["credentialRequirements"]}
        self.assertEqual(reqs["NOTION_TOKEN"]["requirement"], "unconfirmed")

        help_only = 'console.log("--unsafe-disable-auth disables auth");'
        self.assertEqual(self.inspect(help_only), [])

        unwired = (
            'function parse(a){let t=!1;for(const x of a)x==="--unsafe-disable-auth"?t=!0:null;'
            'return{unsafeDisableAuth:t}}const cfg=parse(process.argv);'
        )
        self.assertEqual(self.inspect(unwired), [])

    def test_mcp_remote_chunk_http_protocol_and_loopback_guard(self):
        proxy = 'import { runProxy } from "./chunk-FPOBO342.js"; runProxy();'
        chunk = (
            'export function runProxy(){\n'
            '  const args = process.argv.slice(2);\n'
            '  const allowHttp = args.includes("--allow-http");\n'
            '  const url = new URL("http://example.com");\n'
            '  const isLocal = (url.hostname === "localhost" || url.hostname === "127.0.0.1") && url.protocol === "http:";\n'
            '  if (!(url.protocol == "https:" || isLocal || allowHttp)) {\n'
            '    log("HTTP rejected");\n'
            '    log("usage");\n'
            '    process.exit(1);\n'
            '  }\n'
            '}\n'
        )
        report = self.inspect_tree(
            {
                "package/dist/proxy.js": proxy,
                "package/dist/chunk-FPOBO342.js": chunk,
            },
            entry="package/dist/proxy.js",
        )
        conds = report["details"]["installationConditions"]
        self.assertEqual(len(conds), 1)
        self.assertIn("--allow-http", conds[0]["condition"])
        members = {e["member"] for e in conds[0]["evidence"]}
        self.assertEqual(members, {"package/dist/chunk-FPOBO342.js"})
        lines = [e["line"] for e in conds[0]["evidence"]]
        self.assertEqual(lines, [3, 5, 5, 6, 9])

    def test_required_vs_optional_vs_unconfirmed_env_credentials(self):
        slack = (
            'const botToken = process.env.SLACK_BOT_TOKEN;\n'
            'const teamId = process.env.SLACK_TEAM_ID;\n'
            'if (!botToken || !teamId) {\n'
            '  console.error("Missing");\n'
            '  process.exit(1);\n'
            '}\n'
        )
        slack_report = self.inspect_tree({"package/dist/index.js": slack})
        self.assertEqual(len(slack_report.get("conditions", [])), 1)
        self.assertIn("SLACK_BOT_TOKEN, SLACK_TEAM_ID", slack_report["conditions"][0])
        reqs = {r["variable"]: r for r in slack_report["details"]["credentialRequirements"]}
        self.assertEqual(reqs["SLACK_BOT_TOKEN"]["requirement"], "required")
        self.assertEqual(reqs["SLACK_TEAM_ID"]["requirement"], "required")
        self.assertEqual(reqs["SLACK_BOT_TOKEN"]["tokenScope"], "unknown")

        brave = 'if (!process.env.BRAVE_API_KEY) { process.exit(1); }'
        brave_report = self.inspect_tree({"package/dist/index.js": brave})
        self.assertIn("BRAVE_API_KEY", brave_report["conditions"][0])

        github_entry = 'import { req } from "./common/utils.js"; req();'
        github_utils = (
            'export function req() {\n'
            '  const headers = {};\n'
            '  if (process.env.GITHUB_PERSONAL_ACCESS_TOKEN) {\n'
            '    headers["Authorization"] = "Bearer " + process.env.GITHUB_PERSONAL_ACCESS_TOKEN;\n'
            '  }\n'
            '  const base = process.env.GITHUB_HOST;\n'
            '  return { headers, base };\n'
            '}\n'
        )
        gh_report = self.inspect_tree(
            {
                "package/dist/index.js": github_entry,
                "package/dist/common/utils.js": github_utils,
            }
        )
        self.assertFalse(gh_report.get("conditions"))
        gh_reqs = {r["variable"]: r for r in gh_report["details"]["credentialRequirements"]}
        self.assertEqual(gh_reqs["GITHUB_PERSONAL_ACCESS_TOKEN"]["requirement"], "optional")
        self.assertEqual(gh_reqs["GITHUB_PERSONAL_ACCESS_TOKEN"]["tokenScope"], "unknown")
        self.assertEqual(gh_reqs["GITHUB_HOST"]["requirement"], "unconfirmed")

    def test_cross_option_positional_switch_port_node_and_fips(self):
        context7 = (
            'const p = new Command().option("--transport <t>", "t").option("--port <p>", "p").parse(process.argv);\n'
            'const opts = p.opts();\n'
            'const TRANSPORT_TYPE = (opts.transport || "stdio");\n'
            'const passedPort = p.getOptionValueSource("port") === "cli";\n'
            'if (TRANSPORT_TYPE === "stdio" && passedPort) { console.error("bad"); process.exit(1); }\n'
        )
        self.assertTrue(any("--port" in c and "--transport" in c for c in self.inspect(context7)))

        everything = (
            'export async function run(scriptName) {\n'
            '  switch (scriptName) { case "stdio": break; case "sse": break; case "streamableHttp": break;\n'
            '  default: console.error("a"); console.error("b"); console.error("c"); console.error("d"); console.log("e"); process.exit(1); }\n'
            '}\n'
            'await run(process.argv[2] || "stdio");'
        )
        ev_conds = self.inspect(everything)
        self.assertEqual(len(ev_conds), 1)
        self.assertIn("stdio, sse, streamableHttp", ev_conds[0])

        playwright_alt = (
            'for (let i=0; i<args.length; i++) {\n'
            '  if (args[i] === "--port") { options.port = parseInt(args[++i], 10); }\n'
            '}\n'
            'if (isNaN(options.port) || options.port < 1 || options.port > 65535) { process.exit(1); }\n'
            'if (options.port) { startHttpServer(options.port); }\n'
        )
        pw_conds = self.inspect(playwright_alt)
        self.assertEqual(len(pw_conds), 1)
        self.assertIn("parseInt", pw_conds[0])

        chrome = (
            'import { version } from "node:process";\n'
            'const [major, minor] = version.substring(1).split(".").map(Number);\n'
            'if (major === 20 && minor < 19) { console.error("old"); process.exit(1); }'
        )
        self.assertEqual(len(self.inspect(chrome)), 1)

        mongodb = (
            'function enableFipsIfRequested() {\n'
            '  let fipsError;\n'
            '  const tlsFIPSMode = process.argv.includes("--tlsFIPSMode");\n'
            '  if (tlsFIPSMode) { crypto.setFips(1); }\n'
            '  if (tlsFIPSMode) { if (!fipsError && !crypto.getFips()) { fipsError = new Error("fips"); } }\n'
            '  if (fipsError) { console.error(fipsError); process.exit(1); }\n'
            '}\n'
            'enableFipsIfRequested();'
        )
        self.assertIn("--tlsFIPSMode", self.inspect(mongodb)[0])

    def test_yargs_parse_args_and_cross_file_flag_forwarding(self):
        yargs_code = (
            'import yargs from "yargs";\n'
            'const argv = yargs(process.argv.slice(2))\n'
            '  .option("transport", { choices: ["stdio", "http"] })\n'
            '  .option("token", { demandOption: true })\n'
            '  .conflicts("stdio", "port")\n'
            '  .parse();\n'
        )
        y_conds = self.inspect(yargs_code)
        self.assertTrue(any("--transport" in c and "stdio, http" in c for c in y_conds))
        self.assertTrue(any("--token" in c for c in y_conds))
        self.assertTrue(any("--stdio" in c and "--port" in c for c in y_conds))

        parse_args_code = (
            'import { parseArgs } from "node:util";\n'
            'const { values, positionals } = parseArgs({\n'
            '  options: { "unsafe-disable-auth": { type: "boolean" } }\n'
            '});\n'
            'if (positionals.length === 0) { process.exit(1); }\n'
            'if (!values.unsafeDisableAuth) { app.use("/mcp", authMiddleware); }\n'
        )
        pa_conds = self.inspect(parse_args_code)
        self.assertEqual(len(pa_conds), 2)
        self.assertTrue(any("command-line argument" in c for c in pa_conds))
        self.assertTrue(any("--unsafe-disable-auth" in c and "/mcp" in c for c in pa_conds))

        cli_js = (
            'import { startServer } from "./server.js";\n'
            'const unsafeDisableAuth = process.argv.includes("--unsafe-disable-auth");\n'
            'startServer({ unsafeDisableAuth });\n'
        )
        server_js = (
            'export function startServer(opts) {\n'
            '  if (!opts.unsafeDisableAuth) { app.use("/mcp", authMw); }\n'
            '}\n'
        )
        cross_report = self.inspect_tree(
            {
                "package/dist/cli.js": cli_js,
                "package/dist/server.js": server_js,
            },
            entry="package/dist/cli.js",
        )
        cross_conds = cross_report["details"]["installationConditions"]
        self.assertEqual(len(cross_conds), 1)
        self.assertEqual(
            [e["member"] for e in cross_conds[0]["evidence"]],
            ["package/dist/cli.js", "package/dist/server.js", "package/dist/server.js"],
        )

    def test_python_startup_conditions_and_credentials(self):
        import ast

        from mcp_radar.install_conditions import collect_python_conditions

        main_py = (
            'import argparse, os, sys, click\n'
            'def run():\n'
            '    api_key = os.getenv("REQUIRED_API_KEY")\n'
            '    if not api_key:\n'
            '        sys.exit(1)\n'
            '    opt_pat = os.getenv("OPTIONAL_PAT")\n'
            '    headers = {}\n'
            '    if opt_pat:\n'
            '        headers["Authorization"] = f"Bearer {opt_pat}"\n'
            '    direct = os.environ["DIRECT_SECRET"]\n'
            '    parser = argparse.ArgumentParser()\n'
            '    parser.add_argument("--transport", choices=["stdio", "sse"])\n'
            '    parser.add_argument("--config", required=True)\n'
            '    parser.parse_args()\n'
            '@click.option("--mode", type=click.Choice(["read", "write"]))\n'
            '@click.option("--token", envvar="CLICK_TOKEN", required=True)\n'
            'def cli(mode, token): pass\n'
        )
        report = {"details": {}, "coverage": {}}
        collect_python_conditions(report, [("pkg/main.py", ast.parse(main_py))])
        self.assertEqual(report["coverage"]["installation_conditions"], "partial")
        joined = "\n".join(report["conditions"])
        self.assertIn("REQUIRED_API_KEY", joined)
        self.assertIn("DIRECT_SECRET", joined)
        self.assertIn("--transport", joined)
        self.assertIn("stdio, sse", joined)
        self.assertIn("--config", joined)
        self.assertIn("--mode", joined)
        self.assertIn("CLICK_TOKEN", joined)
        self.assertNotIn("OPTIONAL_PAT", joined)
        reqs = {r["variable"]: r for r in report["details"]["credentialRequirements"]}
        self.assertEqual(reqs["REQUIRED_API_KEY"]["requirement"], "required")
        self.assertEqual(reqs["DIRECT_SECRET"]["requirement"], "required")
        self.assertEqual(reqs["OPTIONAL_PAT"]["requirement"], "optional")
        self.assertEqual(reqs["OPTIONAL_PAT"]["tokenScope"], "unknown")

    def test_environment_constant_requires_a_matching_binding(self):
        from mcp_radar.install_conditions import collect_python_conditions

        for code, expected in [
            ("from .settings import KEY as TOKEN\nvalue = os.environ[TOKEN]", ["REAL_TOKEN"]),
            ("from demo.settings import KEY\nvalue = os.environ[KEY]", ["REAL_TOKEN"]),
            ("def setup(KEY): return os.environ[KEY]", []),
            ("from other import KEY\nvalue = os.environ[KEY]", []),
            ("KEY = 'OLD_KEY'\nKEY = read()\nvalue = os.environ[KEY]", []),
        ]:
            with self.subTest(code=code):
                report = {"coverage": {}, "details": {}}
                collect_python_conditions(report, [
                    ("demo/settings.py", ast.parse('KEY = "REAL_TOKEN"')),
                    ("demo/cli.py", ast.parse("import os\n" + code)),
                ])
                rows = report["details"].get("credentialRequirements", [])
                self.assertEqual([r["variable"] for r in rows], expected)

    def test_python_cross_module_constants_and_scope_flags(self):
        import ast

        from mcp_radar.install_conditions import collect_python_conditions

        transport_py = 'TRANSPORTS = ("stdio", "streamable-http")\nTIMEOUT_ENV = "FETCH_TIMEOUT_MS"\n'
        cli_py = (
            'import argparse, os, click\n'
            'from .transport import TRANSPORTS, TIMEOUT_ENV\n'
            'def main():\n'
            '    raw = os.environ.get(TIMEOUT_ENV, "").strip()\n'
            '    os.environ[TIMEOUT_ENV] = str(raw)\n'
            '    parser = argparse.ArgumentParser()\n'
            '    parser.add_argument("--transport", choices=TRANSPORTS, default="stdio")\n'
            '    parser.add_argument("--allowed-hosts", nargs="+")\n'
            '    parser.add_argument("--allow-private-ips", action="store_true")\n'
            '    args = parser.parse_args()\n'
            '    serve(args.allowed_hosts, args.allow_private_ips, args.transport)\n'
            '@click.option("--repository", "-r")\n'
            '@click.option("--transport", type=click.Choice(TRANSPORTS))\n'
            'def git_cli(repository, transport):\n'
            '    serve(repository, transport)\n'
        )
        report = {"details": {}, "coverage": {}}
        collect_python_conditions(
            report,
            [
                ("pkg/transport.py", ast.parse(transport_py)),
                ("pkg/__init__.py", ast.parse(cli_py)),
            ],
        )
        joined = "\n".join(report["conditions"])
        self.assertIn("--transport", joined)
        self.assertIn("stdio, streamable-http", joined)
        self.assertIn("--allowed-hosts", joined)
        self.assertIn("--allow-private-ips", joined)
        self.assertIn("--repository", joined)
        reqs = {r["variable"]: r for r in report["details"]["credentialRequirements"]}
        self.assertEqual(reqs["FETCH_TIMEOUT_MS"]["requirement"], "unconfirmed")

    def test_js_env_file_existence_and_dangerous_override(self):
        gdrive_report = self.inspect_tree(
            {
                "package/package.json": '{"name":"gdrive-like","bin":{"g":"./dist/index.js"}}',
                "package/dist/index.js": (
                    'const credentialsPath = process.env.GDRIVE_CREDENTIALS_PATH || "/tmp/creds.json";\n'
                    'async function load() {\n'
                    '  if (!fs.existsSync(credentialsPath)) {\n'
                    '    process.exit(1);\n'
                    '  }\n'
                    '}\n'
                ),
            }
        )
        g_joined = "\n".join(gdrive_report["conditions"])
        self.assertIn("GDRIVE_CREDENTIALS_PATH", g_joined)
        self.assertIn("existing file path", g_joined)
        g_reqs = {r["variable"]: r for r in gdrive_report["details"]["credentialRequirements"]}
        self.assertEqual(g_reqs["GDRIVE_CREDENTIALS_PATH"]["requirement"], "optional")

        pup_report = self.inspect_tree(
            {
                "package/package.json": '{"name":"pup-like","bin":{"p":"./dist/index.js"}}',
                "package/dist/index.js": (
                    'if (dangerousArgs?.length > 0 && !(allowDangerous || (process.env.ALLOW_DANGEROUS === "true"))) {\n'
                    '  throw new Error("blocked");\n'
                    '}\n'
                ),
            }
        )
        p_joined = "\n".join(pup_report["conditions"])
        self.assertIn("ALLOW_DANGEROUS=true", p_joined)
        self.assertIn("override the default safety check", p_joined)
