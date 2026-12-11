import unittest

from mcp_radar.names import add_name_signals, skeleton


class NameSignalTests(unittest.TestCase):
    def scan(self, tools, prompts=()):
        return add_name_signals(
            {
                "details": {"objects": {"tools": tools, "prompts": prompts}},
                "findings": [],
            }
        )

    def test_cyrillic_is_a_signal_only(self):
        tools = [{"name": "scan", "evidence": "a"}, {"name": "scаn", "evidence": "b"}]
        report = self.scan(tools)
        (finding,) = report["findings"]
        self.assertEqual(finding["evidence"]["rule"], "confusable_skeleton")
        self.assertEqual(len(report["details"]["objects"]["tools"]), 2)
        self.assertEqual(skeleton(tools[0]["name"]), skeleton(tools[1]["name"]))

    def test_canonical_equivalence_is_distinct_from_duplicate(self):
        report = self.scan([{"name": "café"}, {"name": "cafe\u0301"}])
        self.assertEqual(
            report["findings"][0]["evidence"]["rule"], "canonical_equivalence"
        )
        self.assertFalse(self.scan([{"name": "a"}, {"name": "a"}])["findings"])

    def test_names_are_scoped_to_service_and_kind(self):
        a, b = {"name": "a", "serviceKey": "one"}, {"name": "а", "serviceKey": "two"}
        self.assertFalse(
            self.scan([a, b], [{"name": "а", "serviceKey": "one"}])["findings"]
        )
