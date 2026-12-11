"""Frozen source fixtures for the optional Go, Rust and Swift syntax adapters."""

import os
import unittest
from unittest.mock import patch

from mcp_radar.native_languages import LANGUAGES, _grammar, analyze_language


SOURCES = {
    ".go": """package main
func config() {
    // mcp.NewTool("ignore")
    mcp.AddTool(s, &mcp.Tool{Name: "note"}, note)
}
func note() {
    os.ReadFile("read")
    ACTION
    f := func(){ os.Getenv("ignored") }
}
""",
    ".rs": """struct Local;
impl Local {
    // #[tool(name = "ignore")]
    #[tool(name = "note", description = "fixture")]
    fn action(&self) {
        std::fs::read("read");
        ACTION
        let f = || { std::env::var("ignored"); };
    }
}
""",
    ".swift": """func config() async {
    // Tool(name: "ignore")
    await s.withMethodHandler(ListTools.self) { _ in
        return .init(tools: [Tool(name: "note")])
    }
    await s.withMethodHandler(CallTool.self) { p in
        switch p.name {
        case "note":
            FileManager.default.contents(atPath: "read")
            ACTION
            let f = { URLSession.shared.dataTask(with: url) }
            return .init(content: [])
        default: break
        }
    }
}
""",
}
CALLS = {
    ".go": ("os.ReadFile", "os.WriteFile", 'os.WriteFile("new", nil, 0600)'),
    ".rs": ("std::fs::read", "std::fs::write", 'std::fs::write("new", b"");'),
    ".swift": (
        "FileManager.default.contents",
        "FileManager.default.createFile",
        'FileManager.default.createFile(atPath: "new", contents: nil)',
    ),
}


class GrammarTest(unittest.TestCase):
    def test_missing_grammar_is_explicit(self):
        with patch("mcp_radar.native_languages._grammar", return_value=None):
            tools, findings, status = analyze_language(
                ".go", b'// mcp.NewTool("fake")', "s.go"
            )
        self.assertEqual((tools, findings, status["state"]), ([], [], "not_run"))

    def check_language(self, ext):
        if _grammar(LANGUAGES[ext][1]) is None:
            message = "optional parser missing: " + LANGUAGES[ext][0]
            if os.environ.get("MCP_RADAR_REQUIRE_GRAMMARS") == "1":
                self.fail(message)
            self.skipTest(message)
        source = SOURCES[ext]
        read, write, action = CALLS[ext]
        for change in ("", action):
            with self.subTest(ext=ext, change=bool(change)):
                tools, findings, status = analyze_language(
                    ext, source.replace("ACTION", change).encode(), "server" + ext
                )
                self.assertEqual(status["state"], "partial")
                self.assertEqual([t["name"] for t in tools], ["note"])
                calls = tools[0]["handlerCallIndicators"]
                self.assertEqual(
                    [c["callee"] for c in calls], [read, write] if change else [read]
                )
                if change:
                    self.assertEqual(
                        source.splitlines()[calls[1]["line"] - 1].strip(), "ACTION"
                    )
                self.assertTrue(
                    all(f["evidence"]["layer"] == "static" for f in findings)
                )
        broken = analyze_language(ext, b"%%%<<<)))", "invalid" + ext)
        self.assertEqual(broken[2]["reason"], "syntax recovery required")
        self.assertEqual(broken[0], [])

    def test_go_read_and_write(self):
        self.check_language(".go")

    def test_rust_read_and_write(self):
        self.check_language(".rs")

    def test_swift_read_and_write(self):
        self.check_language(".swift")
