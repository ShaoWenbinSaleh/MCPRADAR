"""Tool names bound through constants and enums, as written by the official SDK examples."""

import ast
import tempfile
import unittest
from pathlib import Path

from mcp_radar.artifacts import _py_explicit_tools, _py_imports, audit_artifact
from mcp_radar.js_analysis import analyze_js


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


if __name__ == "__main__":
    unittest.main()
