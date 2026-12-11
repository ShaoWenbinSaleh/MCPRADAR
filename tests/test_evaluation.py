import json
import tempfile
import unittest
from pathlib import Path

from mcp_radar.evaluation import evaluate


class EvaluationTest(unittest.TestCase):
    def test_independent_cohorts(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "labels.json"
            reviews = [
                {
                    "reviewer": "alice",
                    "evidence": "e1",
                    "fact": True,
                    "judgment": False,
                },
                {"reviewer": "bob", "evidence": "e2", "fact": True, "judgment": True},
            ]
            path.write_text(
                json.dumps(
                    {
                        "cases": [
                            {
                                "id": "A",
                                "cohort": "natural",
                                "suggestedSeverity": "high",
                                "reviews": reviews,
                            },
                            {"id": "B", "cohort": "holdout", "hit": False},
                        ]
                    }
                )
            )
            out = evaluate(path)
            self.assertEqual(out["natural"]["fact"]["denominator"], 1)
            self.assertIsNone(out["natural"]["judgment"]["rate"])
            self.assertEqual(out["natural"]["judgment"]["undecided"], 1)
            self.assertEqual(out["holdout"]["passed"], 0)
            self.assertEqual(out["naturalHigh"]["fact"]["passed"], 1)
            self.assertEqual(out["holdout"]["threshold"], "insufficient_evidence")
            self.assertEqual(out["pilot"]["threshold"], "insufficient_evidence")

    def test_duplicates_cannot_inflate_thresholds(self):
        team = {"id": "T", "usedForUpgradeDecision": True, "continueUse": True}
        case = {"cohort": "holdout", "id": "A", "hit": True}
        vote = {"reviewer": "Lee", "evidence": "receipt", "fact": True}
        for ledger in [
            {"cases": [case, {**case, "id": " A"}]},
            {"cases": [], "teams": [team, {**team, "id": "T "}]},
            {"cases": [{"id": "A", "cohort": "natural", "suggestedSeverity": "critical",
                        "reviews": [vote, {**vote, "reviewer": " Lee"}]}]},
        ]:
            with self.subTest(ledger=ledger), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "ledger.json"
                path.write_text(json.dumps(ledger))
                with self.assertRaises(ValueError):
                    evaluate(path)

    def test_single_review_is_separate_and_whitespace_is_not_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.json"
            reviews = [{"reviewer": "A", "evidence": "artifact", "fact": True},
                       {"reviewer": "B", "evidence": "   ", "fact": True}]
            path.write_text(json.dumps({"cases": [{"id": "A", "cohort": "natural",
                "suggestedSeverity": "critical", "reviews": reviews}]}))
            result = evaluate(path)["natural"]["fact"]
            self.assertEqual((result["denominator"], result["undecided"], result["singleReviewer"]), (0, 1, 1))
