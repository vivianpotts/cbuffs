"""Run focused tests and a labeled benchmark for the C buffer scanner."""

from __future__ import annotations

import io
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import NamedTuple
from unittest.mock import patch

SOURCE_DIRECTORY = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE_DIRECTORY))

from cbuffs import main, scan_source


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


SCALE_SOURCE_FILE_COUNT = 500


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

    def run_cli(self, paths: list[Path]) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = main([str(path) for path in paths])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_scans_a_single_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            source_file = Path(temporary_directory) / "single.c"
            source_file.write_text("void f(void) { strcpy(dst, src); }\n", encoding="utf-8")

            status, stdout, stderr = self.run_cli([source_file])

        self.assertEqual(status, 1)
        self.assertIn(f"{source_file}:1: strcpy()", stdout)
        self.assertEqual(stderr, "")

    def test_recurses_through_mixed_directory_and_ignores_non_c_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            nested_directory = root / "nested"
            nested_directory.mkdir()
            c_file = root / "unsafe.c"
            header_file = nested_directory / "safe.h"
            text_file = root / "notes.txt"
            c_file.write_text("strcpy(dst, src);\n", encoding="utf-8")
            header_file.write_text("fgets(buf, sizeof buf, stdin);\n", encoding="utf-8")
            text_file.write_text("strcpy(dst, src);\n", encoding="utf-8")

            status, stdout, stderr = self.run_cli([root])

        self.assertEqual(status, 1)
        self.assertIn(str(c_file), stdout)
        self.assertNotIn(str(header_file), stdout)
        self.assertNotIn(str(text_file), stdout)
        self.assertEqual(stderr, "")

    def test_missing_path_is_reported_as_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            missing_path = Path(temporary_directory) / "missing.c"
            status, stdout, stderr = self.run_cli([missing_path])

        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("error: path does not exist", stderr)

    def test_unreadable_file_is_reported_as_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            source_file = Path(temporary_directory) / "unreadable.c"
            source_file.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            with patch.object(Path, "read_text", side_effect=PermissionError("permission denied")):
                status, stdout, stderr = self.run_cli([source_file])

        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("error: cannot read", stderr)

    def test_empty_directory_without_c_sources_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            (root / "notes.txt").write_text("no C source here\n", encoding="utf-8")
            status, stdout, stderr = self.run_cli([root])

        self.assertEqual(status, 2)
        self.assertEqual(stdout, "")
        self.assertIn("no .c or .h files found", stderr)

    def test_generated_500_file_directory_scan_reports_elapsed_time(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            for index in range(SCALE_SOURCE_FILE_COUNT):
                extension = ".c" if index % 2 == 0 else ".h"
                subdirectory = root / f"module-{index % 10}"
                subdirectory.mkdir(exist_ok=True)
                source_file = subdirectory / f"source-{index}{extension}"
                source_file.write_text(
                    f"void function_{index}(void) {{ strcpy(dst, src); }}\n",
                    encoding="utf-8",
                )
            (root / "ignored.txt").write_text("strcpy(dst, src);\n", encoding="utf-8")

            start = time.perf_counter()
            status, stdout, stderr = self.run_cli([root])
            elapsed_seconds = time.perf_counter() - start

        self.assertEqual(status, 1)
        self.assertEqual(stdout.count("strcpy()"), SCALE_SOURCE_FILE_COUNT)
        self.assertIn(f"Found {SCALE_SOURCE_FILE_COUNT} potential issue(s)", stdout)
        self.assertNotIn("ignored.txt", stdout)
        self.assertEqual(stderr, "")
        print(
            f"\nGenerated directory benchmark: {SCALE_SOURCE_FILE_COUNT} C/header "
            f"files scanned in {elapsed_seconds:.3f} seconds"
        )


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