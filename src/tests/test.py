"""Run focused tests and a labeled benchmark for the C buffer scanner."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from typing import NamedTuple

PROJECT_DIRECTORY = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_DIRECTORY))

from cbuff import scan_source  # noqa: E402


class BenchmarkCase(NamedTuple):
    name: str
    source: str
    expected_finding: bool


CASES = (
    BenchmarkCase("gets call", "gets(buffer);", True),
    BenchmarkCase("strcpy call", "strcpy(destination, source);", True),
    BenchmarkCase("strcat call", "strcat(destination, source);", True),
    BenchmarkCase("sprintf call", 'sprintf(buffer, "%s", source);', True),
    BenchmarkCase("vsprintf call", "vsprintf(buffer, format, arguments);", True),
    BenchmarkCase(
        "comments and literals",
        '/* gets(buffer); */\n// strcpy(destination, source);\nchar *s = "strcat(a, b)";',
        False,
    ),
    BenchmarkCase("bounded formatting", 'snprintf(buffer, sizeof buffer, "%s", source);', False),
    BenchmarkCase("similarly named function", "my_strcpy(destination, source);", False),
    BenchmarkCase("bounded input", "fgets(buffer, sizeof buffer, stdin);", False),
    BenchmarkCase("ordinary function", "copy_text(destination, source);", False),
)


def benchmark_results() -> dict[str, int | float]:
    """Return confusion-matrix counts and accuracy metrics for the fixed corpus."""
    true_positives = false_positives = true_negatives = false_negatives = 0

    for case in CASES:
        predicted_finding = bool(scan_source(case.source))
        if case.expected_finding and predicted_finding:
            true_positives += 1
        elif case.expected_finding:
            false_negatives += 1
        elif predicted_finding:
            false_positives += 1
        else:
            true_negatives += 1

    total = len(CASES)
    return {
        "cases": total,
        "true_positives": true_positives,
        "false_positives": false_positives,
        "true_negatives": true_negatives,
        "false_negatives": false_negatives,
        "accuracy": (true_positives + true_negatives) / total,
        "precision": (
            true_positives / (true_positives + false_positives)
            if true_positives + false_positives
            else 0.0
        ),
        "recall": (
            true_positives / (true_positives + false_negatives)
            if true_positives + false_negatives
            else 0.0
        ),
    }


class CbuffBenchmarkTests(unittest.TestCase):
    def test_labeled_cases(self) -> None:
        for case in CASES:
            with self.subTest(case=case.name):
                self.assertEqual(bool(scan_source(case.source)), case.expected_finding)

    def test_confusion_matrix_for_fixed_corpus(self) -> None:
        results = benchmark_results()
        self.assertEqual(results["true_positives"], 5)
        self.assertEqual(results["false_positives"], 0)
        self.assertEqual(results["true_negatives"], 5)
        self.assertEqual(results["false_negatives"], 0)


def print_results() -> None:
    results = benchmark_results()
    print("\nLabeled synthetic benchmark (10 snippets)")
    print("| Metric | Result |")
    print("| --- | ---: |")
    print(f"| True positives | {results['true_positives']} |")
    print(f"| False positives | {results['false_positives']} |")
    print(f"| True negatives | {results['true_negatives']} |")
    print(f"| False negatives | {results['false_negatives']} |")
    print(f"| Accuracy | {results['accuracy']:.0%} |")
    print(f"| Precision | {results['precision']:.0%} |")
    print(f"| Recall | {results['recall']:.0%} |")
    print("Interpretation: these scores apply only to this hand-built test corpus.")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CbuffBenchmarkTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if result.wasSuccessful():
        print_results()
    raise SystemExit(not result.wasSuccessful())