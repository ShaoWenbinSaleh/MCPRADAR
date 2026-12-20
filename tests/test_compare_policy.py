import unittest

from mcp_radar.compare import compare_reports, object_inventory
from mcp_radar.report import first_report


def observation(name, sig, coverage="complete", identity="anonymous"):
    raw = {
        "source": {"kind": "url"},
        "coverage": {"tools/list": coverage},
        "findings": [],
        "details": {
            "objects": {
                "tools": [
                    {
                        "name": name,
                        "declarationDigest": sig,
                        "evidence": "tools/list#/tools/0",
                    }
                ]
            }
        },
    }
    doc = first_report(raw, "url")
    doc.update(
        reportId=sig,
        subjectId="service",
        sourceKind="endpoint",
        context={"identityScope": identity},
    )
    doc["inventory"] = object_inventory(doc, "service", "key")
    return doc


class DiffPolicy(unittest.TestCase):
    def test_moving_a_name_constant_does_not_change_the_tool(self):
        a, b = observation("read", "a"), observation("read", "b")
        for doc, line in ((a, 1), (b, 5)):
            doc["details"] = {"toolDeclarations": [{
                "name": "read", "evidence": {"member": "cli.js", "line": 8},
                "nameBinding": {"member": "names.js", "line": line, "column": 4},
            }]}
            doc["inventory"] = object_inventory(doc, "service", "key")
        self.assertFalse(compare_reports(a, b)["details"]["changes"])

    def test_alternative_groups_compare_by_membership(self):
        a, b = observation("read", "a"), observation("read", "a")
        for doc, group in [(a, ["PRIMARY", "BACKUP"]), (b, ["BACKUP", "PRIMARY"])]:
            doc["details"]["credentialRequirements"] = [
                {"variable": "PRIMARY", "requirement": "required", "anyOf": group}
            ]
        self.assertFalse(compare_reports(a, b)["details"]["installationChanges"])
        del b["details"]["credentialRequirements"][0]["anyOf"]
        result = compare_reports(a, b)
        self.assertEqual(result["action"], "review_upgrade")
        self.assertEqual(result["details"]["installationChanges"][0]["state"], "modified")

    def test_not_applicable_requires_basis_for_decision_and_removal(self):
        left = observation("old", "a")
        right = observation("unused", "b")
        right["inventory"] = {}
        right["coverage"]["tools/list"] = "not_applicable"
        self.assertEqual(compare_reports(left, right)["details"]["changes"][0]["state"], "unknown")
        right["details"]["notApplicableReasons"] = {"tools/list": "capability absent"}
        self.assertEqual(compare_reports(left, right)["details"]["changes"][0]["state"], "removed")
        raw = {"source": {"kind": "config"}, "findings": [], "details": {},
               "coverage": {"config_projection": "complete", "extra": "not_applicable"}}
        self.assertEqual(first_report(raw, "config")["action"], "insufficient_evidence")
        raw["details"]["notApplicableReasons"] = {"extra": "unsupported for this client version"}
        self.assertEqual(first_report(raw, "config")["action"], "no_issue_found")

    def test_object_decision_with_missing_required_check(self):
        from mcp_radar.decisions import attach_decisions
        doc = observation("read", "a")
        obj = next(iter(doc["inventory"]))
        row = next(d for d in attach_decisions(doc)["decisions"] if d["objectId"] == obj)
        self.assertEqual(row["action"], "insufficient_evidence")

    def test_tool_credential_parameter_diff(self):
        def snapshot(sig, parameters):
            doc = observation("query", sig)
            doc["details"] = {"toolDeclarations": [{
                "name": "query", "evidence": {"member": "server.py", "line": 2},
                "credentialLikeParameters": [
                    {"name": name, "argumentRequirement": requirement} for name, requirement in parameters
                ],
            }]}
            doc["inventory"] = object_inventory(doc, "service", "key")
            return doc

        left = snapshot("a", [("api_key", "optional"), ("old_password", "required")])
        right = snapshot("b", [("api_key", "required"), ("new_password", "optional")])
        result = compare_reports(left, right)
        change, = result["details"]["changes"]
        self.assertEqual(change["credentialLikeParameterChanges"], [
            {"name": "api_key", "before": "optional", "after": "required"},
            {"name": "new_password", "before": None, "after": "optional"},
            {"name": "old_password", "before": "required", "after": None},
        ])
        self.assertEqual(result["action"], "review_upgrade")
        self.assertFalse(compare_reports(left, left)["details"]["changes"])

    def test_html_tool_parameter_change_and_legacy_reports(self):
        from mcp_radar.report import html_text

        report = {"observation": "comparison", "observedAt": "", "action": "review_upgrade",
                  "scope": "", "details": {"changes": [{"new": [{"key": "query<tool>"}]}]}}
        self.assertNotIn("Credential-like tool parameter changes", html_text(report))
        report["details"]["changes"][0]["credentialLikeParameterChanges"] = [
            {"name": "api_key", "before": "optional", "after": "required"},
            {"name": "client<secret>", "before": None, "after": "optional"},
            {"name": "old_password", "before": "unconfirmed", "after": None},
        ]
        table = html_text(report).split("</table>")[0]
        self.assertIn("query&lt;tool&gt;</td><th scope='row'>api_key</th><td>optional</td><td>required</td>", table)
        self.assertIn("client&lt;secret&gt;</th><td>Not recorded</td><td>optional</td>", table)
        self.assertIn("old_password</th><td>unconfirmed</td><td>Not recorded</td>", table)

    def test_metadata_change_stable_id(self):
        left = observation("read", "first")
        right = observation("read", "second")
        diff = compare_reports(left, right)
        self.assertEqual(diff["action"], "review_upgrade")
        self.assertEqual([c["state"] for c in diff["details"]["changes"]], ["modified"])

    def test_unattributed_declaration_cannot_prove_service_change(self):
        before, after = observation("read", "a"), observation("read", "b")
        key, = before["inventory"]
        before["inventory"][key][0]["attribution"] = "ambiguous"
        for other_id in (key, "resolved-id"):
            after["inventory"] = {other_id: next(iter(after["inventory"].values()))}
            for left, right in ((before, after), (after, before)):
                comparison = compare_reports(left, right)
                self.assertEqual(comparison["action"], "insufficient_evidence")
                self.assertEqual({c["state"] for c in comparison["details"]["changes"]}, {"ambiguous"})
        independent = observation("write", "c")
        states = {c["state"] for c in compare_reports(before, independent)["details"]["changes"]}
        self.assertEqual(states, {"added", "ambiguous"})

    def test_partial_page_cannot_prove_removed(self):
        diff = compare_reports(
            observation("read", "a"), observation("new", "b", "partial")
        )
        self.assertEqual(
            {c["state"] for c in diff["details"]["changes"]}, {"unknown", "added"}
        )

    def test_different_context(self):
        diff = compare_reports(
            observation("read", "a"), observation("new", "b", identity="other")
        )
        self.assertEqual(diff["details"]["changes"], [])
        self.assertEqual(diff["details"]["incomparableFields"], ["identityScope"])
        self.assertEqual(diff["action"], "insufficient_evidence")

    def test_missing_required_check(self):
        raw = {
            "source": {},
            "coverage": {"input": "complete", "entry": "not_run"},
            "details": {},
            "findings": [],
        }
        self.assertEqual(
            first_report(raw, "extension")["action"], "insufficient_evidence"
        )

    def test_same_subject_different_endpoint_is_incomparable(self):
        a, b = observation("read", "a"), observation("write", "b")
        for report, route in ((a, "/a"), (b, "/b")):
            report["source"]["url"] = "https://example.invalid" + route
        diff = compare_reports(a, b)
        self.assertEqual(diff["details"]["incomparableFields"], ["endpoint"])
        self.assertFalse(diff["details"]["changes"])

    def test_vm_comparison_requires_guest_os_and_arch(self):
        a, b = observation("read", "a"), observation("write", "b")
        for doc in (a, b):
            doc["source"]["kind"] = "runtime"
            doc["context"].update(guestOS="linux", arch="arm64")
        self.assertFalse(compare_reports(a, b)["details"]["incomparableFields"])
        b["context"]["guestOS"] = "macos"
        self.assertEqual(
            compare_reports(a, b)["details"]["incomparableFields"], ["guestOS"]
        )
        for doc in (a, b):
            doc["context"].pop("guestOS")
            doc["context"]["arch"] = "null"
        self.assertEqual(
            set(compare_reports(a, b)["details"]["incomparableFields"]),
            {"guestOS", "arch"},
        )

    def test_ruleset_change_requires_rescan(self):
        baseline = observation("read", "a")
        candidate = observation("write", "b")
        baseline["scannerVersion"] = "older-policy"
        diff = compare_reports(baseline, candidate)
        self.assertEqual(diff["details"]["changes"], [])
        self.assertEqual(diff["action"], "insufficient_evidence")

    def test_schema_change_points_to_fields(self):
        a = observation("read", "a")
        b = observation("read", "b")
        for report, hint, required in ((a, True, []), (b, False, ["target"])):
            obj = next(iter(report["inventory"].values()))[0]
            obj["attributes"].update(hints={"readOnlyHint": hint}, required=required)
        paths = compare_reports(a, b)["details"]["changes"][0]["changedPointers"]
        self.assertEqual(paths, ["/annotations/readOnlyHint", "/inputSchema/required"])

    def test_installation_changes_distinguish_requirement_from_evidence(self):
        old, new = observation("read", "a"), observation("read", "b")
        for doc, requirement, line in ((old, "optional", 2), (new, "required", 9)):
            doc["sourceKind"] = "pypi"
            doc["inventory"] = {}
            doc["details"]["credentialRequirements"] = [
                {"variable": "DEMO_KEY", "requirement": requirement, "evidence": [{"line": line}]}
            ]
            doc["details"]["installationConditions"] = [{"condition": "Use a config file.", "evidence": [{"line": line}]}]
            doc["coverage"] = {"installation_conditions": "partial"}
            doc["requiredChecks"] = ["installation_conditions"]
        result = compare_reports(old, new)
        change, = result["details"]["installationChanges"]
        self.assertEqual((change["key"], change["state"], result["action"]), ("DEMO_KEY", "modified", "review_upgrade"))
        self.assertEqual(change["old"]["evidence"], [{"line": 2}])
        self.assertEqual(change["new"]["evidence"], [{"line": 9}])
        old["details"]["credentialRequirements"].clear()
        result = compare_reports(old, new)
        self.assertEqual(result["details"]["installationChanges"][0]["state"], "unknown")
        self.assertEqual(result["action"], "insufficient_evidence")
        old["coverage"]["installation_conditions"] = "complete"
        self.assertEqual(compare_reports(old, new)["details"]["installationChanges"][0]["state"], "added")
        new["scannerVersion"] = "different"
        self.assertEqual(compare_reports(old, new)["details"]["installationChanges"], [])

    def test_credential_use_conditions_compare_independently_of_requirement(self):
        old, new = observation("read", "a"), observation("read", "b")
        for doc, paths, line in ((old, ["runtime", "config"], 3), (new, ["config", "runtime"], 12)):
            doc["inventory"] = {}
            doc["coverage"]["installation_conditions"] = "partial"
            doc["details"]["credentialRequirements"] = [{
                "variable": "DEMO_TOKEN", "requirement": "required",
                "uses": [{"kind": "conditional_resolver", "method": "token",
                          "whenFalsy": paths, "evidence": [{"line": line}]}],
            }]
        self.assertFalse(compare_reports(old, new)["details"]["installationChanges"])
        uses = new["details"]["credentialRequirements"][0]["uses"]
        uses[0]["whenFalsy"].remove("runtime")
        diff = compare_reports(old, new)
        self.assertEqual(diff["details"]["installationChanges"][0]["state"], "modified")
        self.assertEqual(diff["action"], "review_upgrade")
        uses.clear()
        self.assertEqual(compare_reports(old, new)["details"]["installationChanges"][0]["state"], "unknown")

    def test_environment_settings_compare_role_and_option(self):
        old, new = observation("read", "a"), observation("read", "b")
        for doc, line in ((old, 1), (new, 9)):
            doc["details"]["environmentSettings"] = [
                {"variable": "HOST", "kind": "cli_option", "flag": "--host", "evidence": [{"line": line}]}
            ]
        self.assertEqual(compare_reports(old, new)["details"]["installationChanges"], [])
        new["details"]["environmentSettings"][0]["flag"] = "--hostname"
        change, = compare_reports(old, new)["details"]["installationChanges"]
        self.assertEqual((change["state"], change["field"]), ("modified", "environmentSettings"))
        old["details"]["environmentSettings"].clear()
        self.assertEqual(compare_reports(old, new)["details"]["installationChanges"][0]["state"], "unknown")

    def test_comparison_html_renders_escaped_evidence(self):
        from mcp_radar.report import html_text
        report = {"observation": "comparison", "observedAt": "", "action": "insufficient_evidence",
                  "scope": "", "details": {"installationChanges": [{
                      "key": "option<a>", "state": "unknown", "old": None,
                      "new": {"kind": "cli_option", "flag": "--path",
                              "evidence": [{"member": "a<b>.py", "line": 2, "column": 4}]},
                  }]}}
        html = html_text(report)
        self.assertIn("option&lt;a&gt;</th>", html)
        self.assertIn("a&lt;b&gt;.py:2:4</td>", html)
        self.assertIn("<td>No recorded evidence</td>", html)
        self.assertNotIn("a<b>.py", html)

    def test_html_shows_credential_alternatives_in_corresponding_cells(self):
        from mcp_radar.report import html_text

        old = {"requirement": "required", "uses": [{"kind": "conditional_resolver",
               "method": "resolve", "whenFalsy": ["runtime", "config<file>"]}]}
        new = {"requirement": "required", "uses": [{"kind": "conditional_resolver",
               "method": "resolve", "whenFalsy": ["runtime"]}]}
        report = {"observation": "comparison", "observedAt": "", "action": "review_upgrade",
                  "scope": "", "details": {"installationChanges": [
                      {"key": "TOKEN", "state": "modified", "old": old, "new": new}]}}
        table = html_text(report).split("</table>")[0]
        self.assertIn("config&lt;file&gt;, runtime</td><td>required<br>resolve", table)
        self.assertIn("unset or false: runtime</td>", table)
        self.assertNotIn("config<file>", table)

    def test_scanner_build_must_match_even_at_same_version(self):
        for field in ("scannerDigest", "inspectorDigest"):
            for old, new in (("a" * 64, "b" * 64), (None, "b" * 64), (None, None)):
                with self.subTest(field=field, old=old, new=new):
                    a, b = observation("old", "a"), observation("new", "b")
                    a[field], b[field] = old, new
                    result = compare_reports(a, b)
                    self.assertIn(field, result["details"]["incomparableFields"])
                    self.assertEqual(result["details"]["changes"], [])
                    self.assertEqual(result["action"], "insufficient_evidence")
                    self.assertEqual(result["details"]["ruleSetChanged"], bool(old and new))

    def test_only_shared_language_grammar_identity_affects_comparability(self):
        a, b = observation("old", "a"), observation("new", "b")
        active = {"parser": "tree-sitter", "language": "JavaScript", "state": "partial",
                  "grammarDigest": "a" * 64}
        a["details"]["languageParsers"] = [active]
        for row in ({**active, "grammarDigest": "b" * 64},
                    {**active, "state": "not_run", "reason": "optional grammar unavailable"}):
            b["details"]["languageParsers"] = [row]
            diff = compare_reports(a, b)
            self.assertEqual(diff["details"]["incomparableFields"], ["grammar:JavaScript"])
            self.assertEqual(diff["details"]["changes"], [])
        b["details"]["languageParsers"] = [{**active, "reason": "syntax recovery required"},
                                           {**active, "language": "Go"}]
        self.assertFalse(compare_reports(a, b)["details"]["incomparableFields"])
