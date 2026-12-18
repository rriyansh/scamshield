import json
import unittest
from pathlib import Path

from rules import run_rules


class RuleChecks(unittest.TestCase):
    def test_labeled_examples(self):
        samples = json.loads((Path(__file__).parent / "tests" / "samples.json").read_text(encoding="utf-8"))
        self.assertTrue(samples)
        for index, sample in enumerate(samples):
            with self.subTest(sample=index):
                findings = run_rules(sample["text"])
                predicted = "scam" if len(findings) >= 2 else "genuine"
                self.assertEqual(predicted, sample["label"], findings)

    def test_unrelated_word_fragments_do_not_raise_findings(self):
        self.assertEqual(run_rules("Go shopping with the payroll team. Take the express lane."), [])
        self.assertEqual(run_rules("Add feedback about the depositions to the spinning display."), [])

    def test_free_email_requires_exact_provider_domain(self):
        self.assertEqual(run_rules("Email help@gmail.com.example.org or hi@outlook.com-support.net."), [])
        findings = run_rules("Please email help+course@gmail.com.")
        self.assertTrue(any("free email" in finding for finding in findings))

    def test_standalone_variants_are_still_recognized(self):
        findings = run_rules("Urgently pay the fees. The PIN expires.")
        self.assertEqual(len(findings), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
