"""Tool names bound through constants and enums, as written by the official SDK examples."""

import ast
import tempfile
import unittest
from pathlib import Path

from mcp_radar.artifacts import _py_explicit_tools, _py_imports, audit_artifact
from mcp_radar.js_analysis import analyze_js, import_resolver


class JSConstantNameTests(unittest.TestCase):
    def test_register_tool_with_constant_name(self):
        source = """const name = "get-sum";
const config = { description: "Returns the sum" };
export const register = (server) => {
    server.registerTool(name, config, async (args) => ({ content: [] }));
};
"""
        tools = analyze_js(source, "dist/tools/get-sum.js")["toolDeclarations"]
        self.assertEqual([t["name"] for t in tools], ["get-sum"])
        self.assertEqual(tools[0]["evidence"]["line"], 4)
        self.assertEqual(tools[0]["nameBinding"]["line"], 1)

    def test_ambiguous_constants_are_not_resolved(self):
        source = """let other = "a"; other = "b";
server.registerTool(other, config, async () => 1);
function f() { const dup = "x"; }
function g() { const dup = "y"; server.registerTool(dup, config, async () => 1); }
const param = "p";
function h(param) { server.registerTool(param, config, async () => 1); }
const pattern = "q";
const k = ({ pattern }) => server.registerTool(pattern, config, async () => 1);
"""
        self.assertEqual(analyze_js(source, "x.js")["toolDeclarations"], [])


class PythonEnumNameTests(unittest.TestCase):
    ENUM = """
from enum import Enum

class TimeTools(str, Enum):
    GET_CURRENT_TIME = "get_current_time"
    CONVERT_TIME = "convert_time"
"""

    def test_low_level_tool_with_enum_name(self):
        code = self.ENUM + """
async def serve():
    server = Server("time")

    @server.list_tools()
    async def list_tools():
        return [
            Tool(name=TimeTools.GET_CURRENT_TIME.value, description="d", inputSchema={}),
            Tool(name=TimeTools.CONVERT_TIME, description="d", inputSchema={}),
            Tool(name=Unknown.VALUE, description="d", inputSchema={}),
        ]
"""
        tree = ast.parse(code)
        names = [t["name"] for t in _py_explicit_tools(tree, "time/server.py", _py_imports(tree))]
        self.assertEqual(names, ["get_current_time", "convert_time"])

    def test_decorator_tool_with_enum_name(self):
        code = self.ENUM + """
def build(server):
    @server.tool(name=TimeTools.CONVERT_TIME.value)
    def convert(source, target):
        return source
"""
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "time_server"
            pkg.mkdir()
            (pkg / "server.py").write_text(code)
            report = audit_artifact("source", pkg)
        self.assertEqual([t["name"] for t in report["details"]["toolDeclarations"]], ["convert_time"])


def _names(source, member="x.js", resolve_import=None):
    return [t["name"] for t in analyze_js(source, member, resolve_import)["toolDeclarations"]]


class JSLowLevelBoundArrayTests(unittest.TestCase):
    def test_return_shorthand_of_local_const_array(self):
        source = """class S {
  setup() {
    this.server.setRequestHandler(ListToolsRequestSchema, async () => {
      const tools = [{ name: "web_search", inputSchema: {} }, { name: "extract" }];
      return { tools };
    });
  }
}
const tools = ["unrelated"];
"""
        self.assertEqual(_names(source), ["web_search", "extract"])

    def test_module_array_of_const_tool_objects(self):
        source = """const SEARCH = { name: "search", inputSchema: {} };
const FETCH = { name: "fetch", inputSchema: {} };
const TOOLS = [SEARCH, FETCH];
server.setRequestHandler(ListToolsRequestSchema, async () => { return { tools: TOOLS }; });
"""
        self.assertEqual(_names(source), ["search", "fetch"])

    def test_unprovable_arrays_stay_unresolved(self):
        cases = [
            # Reassigned in the handler.
            """server.setRequestHandler(ListToolsRequestSchema, async () => {
  let tools = [{ name: "a" }]; tools = other(); return { tools };
});""",
            # A second declaration in a nested scope of the declaring block.
            """server.setRequestHandler(ListToolsRequestSchema, async () => {
  const tools = [{ name: "a" }];
  if (x) { const tools = [{ name: "b" }]; }
  return { tools };
});""",
            # The literal is only the receiver of a larger expression.
            """server.setRequestHandler(ListToolsRequestSchema, async () => {
  const tools = [{ name: "a" }].filter(enabled);
  return { tools };
});""",
            # Passed somewhere else, which may mutate or replace entries.
            """const TOOLS = [{ name: "a" }]; register(TOOLS);
server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));""",
            # Bound as a parameter, not to a literal.
            """function list(tools) {
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }));
}""",
        ]
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(_names(source), [])


class JSAddToolTests(unittest.TestCase):
    def test_fastmcp_add_tool_object(self):
        source = """const LIB = "library_search";
server.addTool({
  name: "scrape",
  description: `Fetch ${kind ? `one ${kind}` : "a page"} from ${url.replace(/^\\/\\//, "")}`,
  execute: async (args) => { return fetch("https://example.test/api"); },
});
server.addTool({ name: LIB, async execute() { return 1; } });
const mapTool = { name: "map", execute: async () => ({}) };
server.addTool(mapTool);
"""
        tools = analyze_js(source, "dist/index.js")["toolDeclarations"]
        self.assertEqual([t["name"] for t in tools], ["scrape", "library_search", "map"])
        self.assertEqual(tools[0]["destinationIndicators"][0]["callee"], "fetch")
        self.assertEqual(tools[1]["nameBinding"]["line"], 1)

    def test_add_tool_without_provable_name(self):
        source = """server.addTool({ ...base, extra: 1 });
server.addTool({ name: "shadowed", ...override });
server.addTool({ name: computeName() });
server.addTool(maybe ? a : b);
let t = { name: "mutable" }; t = other; server.addTool(t);
registry.addTool("x", {});
"""
        self.assertEqual(_names(source), [])


_NAME_FILES = {
    "package/dist/names.js": 'export const QUERY = "query-docs";\nexport const RESOLVE = "resolve-id";\n'
    'export let MUTABLE = "m";\nconst PRIVATE = "p";\n',
}


class JSImportedNameTests(unittest.TestCase):
    def resolver(self, files=None):
        return import_resolver((_NAME_FILES if files is None else files).get)

    def test_relative_import_of_exported_constant(self):
        source = """import { QUERY, RESOLVE as RID } from "./names.js";
server.registerTool(QUERY, {}, async () => ({}));
server.registerTool(RID, {}, async () => ({}));
"""
        tools = analyze_js(source, "package/dist/index.js", self.resolver())["toolDeclarations"]
        self.assertEqual([t["name"] for t in tools], ["query-docs", "resolve-id"])
        self.assertEqual(tools[0]["evidence"]["member"], "package/dist/index.js")
        self.assertEqual(tools[0]["nameBinding"], {
            "member": "package/dist/names.js", "line": 1, "column": 22, "layer": "static"})

    def test_typescript_source_extension(self):
        files = {"src/names.ts": 'export const QUERY = "query-docs";\n'}
        source = 'import { QUERY } from "./names.js";\nserver.tool(QUERY, {}, async () => 1);\n'
        self.assertEqual(_names(source, "src/index.ts", self.resolver(files)), ["query-docs"])

    def test_unprovable_imports_stay_unresolved(self):
        cases = [
            'import { QUERY } from "names";\nserver.registerTool(QUERY, {}, h);',
            'import { MUTABLE } from "./names.js";\nserver.registerTool(MUTABLE, {}, h);',
            'import { PRIVATE } from "./names.js";\nserver.registerTool(PRIVATE, {}, h);',
            'import { QUERY } from "../../outside.js";\nserver.registerTool(QUERY, {}, h);',
            'import { QUERY } from "./names.js";\nfunction f(QUERY) { server.registerTool(QUERY, {}, h); }',
            'import { QUERY } from "./names.js";\nQUERY = "x";\nserver.registerTool(QUERY, {}, h);',
            'import { QUERY } from "./names.js";\nconst f = ({ QUERY }) => server.registerTool(QUERY, {}, h);',
            'import { QUERY } from "./missing.js";\nserver.registerTool(QUERY, {}, h);',
        ]
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(_names(source, "package/dist/index.js", self.resolver()), [])
        # Without a resolver, or when the specifier fits more than one member.
        self.assertEqual(_names(cases[0].replace('"names"', '"./names.js"'), "package/dist/index.js"), [])
        twice = {"src/names.js": 'export const QUERY = "a";', "src/names/index.js": 'export const QUERY = "b";'}
        source = 'import { QUERY } from "./names";\nserver.registerTool(QUERY, {}, h);'
        self.assertEqual(_names(source, "src/index.js", self.resolver(twice)), [])


class PythonImportedToolObjectTests(unittest.TestCase):
    SERVER = """import mcp.types as types
from mcp.server import Server
from .tools import search_tool, fetch_tool, local_tool, absolute_tool
from .tools.fetch import other_tool

server = Server("demo")
local_tool = None

@server.list_tools()
async def list_tools():
    shadow_tool = None
    return [search_tool, fetch_tool, local_tool, absolute_tool, other_tool, shadow_tool]

@server.call_tool()
async def call_tool(name, arguments):
    try:
        if name == "search":
            return await handle_search(arguments)
        elif name == "fetch":
            return await handle_fetch(arguments)
    except Exception:
        raise
"""

    def audit(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "demo_server"
            for rel, text in files.items():
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            return audit_artifact("source", root)["details"]["toolDeclarations"]

    def test_tools_imported_from_sibling_modules(self):
        tools = self.audit({
            "server.py": self.SERVER,
            "tools/__init__.py": "from .search import search_tool\nfrom .fetch import fetch_tool\n"
            "from demo_server.elsewhere import absolute_tool\n",
            "tools/search.py": 'import mcp.types as types\nsearch_tool = types.Tool(name="search", inputSchema={})\n',
            "tools/fetch.py": 'from mcp.types import Tool\nfetch_tool = Tool(name="fetch", inputSchema={})\n'
            'other_tool = Tool(name="other", inputSchema={})\nother_tool = Tool(name="replaced", inputSchema={})\n',
            "elsewhere.py": 'from mcp.types import Tool\nabsolute_tool = Tool(name="absolute", inputSchema={})\n',
        })
        self.assertEqual([t["name"] for t in tools], ["search", "fetch"])
        self.assertEqual(tools[0]["evidence"], {"member": "server.py", "layer": "static", "line": 12})
        self.assertEqual(tools[0]["nameBinding"]["member"], "tools/search.py")
        self.assertIn("handlerCallIndicators", tools[0])

    def test_same_module_tool_object(self):
        code = """from mcp.types import Tool
SEARCH = Tool(name="search", inputSchema={})

@server.list_tools()
async def list_tools():
    return [SEARCH]
"""
        tree = ast.parse(code)
        names = [t["name"] for t in _py_explicit_tools(tree, "s.py", _py_imports(tree))]
        self.assertEqual(names, ["search"])


class PythonServerMethodCallTests(unittest.TestCase):
    def test_fastmcp_subclass_and_module_server_calls(self):
        code = """from fastmcp import FastMCP

class MyServer(FastMCP):
    def setup(self):
        async def find(query: str):
            return query
        self.tool(find, name="store-find", description="d")
        self.add_tool(find, name="store-add")
        self.tool(find)

class NotAServer:
    def setup(self):
        self.tool(find, name="not-a-tool")

mcp = FastMCP("demo")
mcp.tool(helper, name="module-tool")
other.tool(helper, name="unknown-receiver")

@mcp.tool(name="decorated")
def decorated():
    pass
"""
        tree = ast.parse(code)
        names = [t["name"] for t in _py_explicit_tools(tree, "s.py", _py_imports(tree))]
        self.assertEqual(names, ["module-tool", "store-find", "store-add"])

    def test_rebound_module_server_is_not_trusted(self):
        code = """from fastmcp import FastMCP
mcp = FastMCP("demo")
mcp = make_proxy()
mcp.tool(helper, name="proxied")
"""
        tree = ast.parse(code)
        self.assertEqual(_py_explicit_tools(tree, "s.py", _py_imports(tree)), [])


if __name__ == "__main__":
    unittest.main()
