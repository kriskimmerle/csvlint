#!/usr/bin/env python3
"""Tests for csvlint — CSV File Quality Auditor."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

TOOL = os.path.join(os.path.dirname(__file__), "csvlint.py")


def run_tool(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, TOOL, *args],
        capture_output=True, text=True,
    )


def audit_csv(content: str, filename: str = "test.csv", binary: bool = False, **kwargs) -> dict:
    """Write CSV to temp file, audit, return JSON results."""
    mode = "wb" if binary else "w"
    with tempfile.NamedTemporaryFile(mode=mode, suffix=f"_{filename}", delete=False) as f:
        if binary:
            f.write(content)
        else:
            f.write(content)
        f.flush()
        try:
            extra_args = []
            for k, v in kwargs.items():
                extra_args.extend([f"--{k}", str(v)])
            result = run_tool("--json", *extra_args, f.name)
            return json.loads(result.stdout)
        finally:
            os.unlink(f.name)


def get_rules(results: dict) -> list[str]:
    return [f["rule"] for f in results.get("findings", [])]


class TestCL01InconsistentRowLength(unittest.TestCase):
    """CL01: Inconsistent number of columns."""

    def test_inconsistent_rows(self):
        results = audit_csv("a,b,c\n1,2,3\n4,5\n6,7,8,9\n")
        self.assertIn("CL01", get_rules(results))

    def test_consistent_rows(self):
        results = audit_csv("a,b,c\n1,2,3\n4,5,6\n")
        self.assertNotIn("CL01", get_rules(results))


class TestCL02DuplicateHeaders(unittest.TestCase):
    """CL02: Duplicate column headers."""

    def test_duplicate_headers(self):
        results = audit_csv("name,age,name\nAlice,30,Smith\n")
        self.assertIn("CL02", get_rules(results))

    def test_unique_headers(self):
        results = audit_csv("name,age,email\nAlice,30,a@b.c\n")
        self.assertNotIn("CL02", get_rules(results))


class TestCL03EmptyHeaders(unittest.TestCase):
    """CL03: Empty column headers."""

    def test_empty_header(self):
        results = audit_csv("name,,age\nAlice,,30\n")
        self.assertIn("CL03", get_rules(results))

    def test_all_headers_present(self):
        results = audit_csv("name,city,age\nAlice,NYC,30\n")
        self.assertNotIn("CL03", get_rules(results))


class TestCL04MixedTypes(unittest.TestCase):
    """CL04: Mixed data types in a column."""

    def test_mixed_types(self):
        results = audit_csv("id,value\n1,hello\n2,42\n3,world\n4,99\n")
        # 'value' column has string and integer
        self.assertIn("CL04", get_rules(results))

    def test_consistent_types(self):
        results = audit_csv("id,name\n1,Alice\n2,Bob\n3,Charlie\n")
        self.assertNotIn("CL04", get_rules(results))

    def test_int_float_mix_ok(self):
        """Integer + float mix is acceptable (both numeric)."""
        results = audit_csv("id,value\n1,42\n2,3.14\n3,100\n")
        self.assertNotIn("CL04", get_rules(results))


class TestCL05HighNullRate(unittest.TestCase):
    """CL05: High null rate in a column."""

    def test_high_null_rate(self):
        rows = "id,optional\n" + "\n".join(f"{i}," for i in range(20))
        results = audit_csv(rows)
        self.assertIn("CL05", get_rules(results))

    def test_low_null_rate(self):
        results = audit_csv("id,name\n1,Alice\n2,Bob\n3,Charlie\n")
        self.assertNotIn("CL05", get_rules(results))


class TestCL06Whitespace(unittest.TestCase):
    """CL06: Trailing/leading whitespace in values."""

    def test_whitespace_in_values(self):
        results = audit_csv('name,city\n"Alice ","NYC"\n" Bob","LA"\n')
        self.assertIn("CL06", get_rules(results))

    def test_clean_values(self):
        results = audit_csv("name,city\nAlice,NYC\nBob,LA\n")
        self.assertNotIn("CL06", get_rules(results))


class TestCL07MixedLineEndings(unittest.TestCase):
    """CL07: Mixed line endings."""

    def test_mixed_endings(self):
        content = b"name,city\r\nAlice,NYC\nBob,LA\r\n"
        results = audit_csv(content, binary=True)
        self.assertIn("CL07", get_rules(results))

    def test_consistent_endings(self):
        content = b"name,city\nAlice,NYC\nBob,LA\n"
        results = audit_csv(content, binary=True)
        self.assertNotIn("CL07", get_rules(results))


class TestCL08Encoding(unittest.TestCase):
    """CL08: Non-UTF-8 encoding."""

    def test_latin1_encoding(self):
        content = "name,city\nAlice,Zürich\n".encode("latin-1")
        results = audit_csv(content, binary=True)
        self.assertIn("CL08", get_rules(results))

    def test_utf8_clean(self):
        results = audit_csv("name,city\nAlice,Zürich\n")
        self.assertNotIn("CL08", get_rules(results))


class TestCL09DuplicateRows(unittest.TestCase):
    """CL09: Duplicate rows."""

    def test_duplicates(self):
        results = audit_csv("a,b\n1,2\n1,2\n3,4\n")
        self.assertIn("CL09", get_rules(results))

    def test_no_duplicates(self):
        results = audit_csv("a,b\n1,2\n3,4\n5,6\n")
        self.assertNotIn("CL09", get_rules(results))


class TestCL15EmptyOrHeaderOnly(unittest.TestCase):
    """CL15: Empty file or header-only."""

    def test_empty_file(self):
        results = audit_csv("")
        self.assertIn("CL15", get_rules(results))

    def test_header_only(self):
        results = audit_csv("name,age,city\n")
        self.assertIn("CL15", get_rules(results))

    def test_with_data(self):
        results = audit_csv("name,age\nAlice,30\n")
        self.assertNotIn("CL15", get_rules(results))


class TestCL16BOM(unittest.TestCase):
    """CL16: BOM character."""

    def test_utf8_bom(self):
        content = b"\xef\xbb\xbfname,age\nAlice,30\n"
        results = audit_csv(content, binary=True)
        self.assertIn("CL16", get_rules(results))

    def test_no_bom(self):
        results = audit_csv("name,age\nAlice,30\n")
        self.assertNotIn("CL16", get_rules(results))


class TestTypeDetection(unittest.TestCase):
    """Test data type inference."""

    def test_integer_column(self):
        results = audit_csv("id\n1\n2\n3\n4\n5\n")
        col = results["columns"][0]
        self.assertIn("integer", col["types"])

    def test_float_column(self):
        results = audit_csv("price\n1.99\n2.50\n3.14\n")
        col = results["columns"][0]
        self.assertIn("float", col["types"])

    def test_date_column(self):
        results = audit_csv("date\n2026-01-01\n2026-02-01\n2026-03-01\n")
        col = results["columns"][0]
        self.assertIn("date", col["types"])

    def test_email_column(self):
        results = audit_csv("email\nalice@test.com\nbob@test.com\n")
        col = results["columns"][0]
        self.assertIn("email", col["types"])

    def test_url_column(self):
        results = audit_csv("url\nhttps://example.com\nhttp://test.org\n")
        col = results["columns"][0]
        self.assertIn("url", col["types"])


class TestCLI(unittest.TestCase):
    """CLI interface tests."""

    def test_help(self):
        result = run_tool("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("csvlint", result.stdout)

    def test_version(self):
        result = run_tool("--version")
        self.assertEqual(result.returncode, 0)
        self.assertIn("0.1.0", result.stdout)

    def test_json_output(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False) as f:
            f.write("a,b\n1,2\n3,4\n")
            f.flush()
            try:
                result = run_tool("--json", f.name)
                data = json.loads(result.stdout)
                self.assertIn("grade", data)
                self.assertIn("columns", data)
                self.assertIn("findings", data)
            finally:
                os.unlink(f.name)

    def test_directory_scan(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "test.csv"), "w") as f:
                f.write("a,b\n1,2\n")
            result = run_tool("--json", d)
            data = json.loads(result.stdout)
            self.assertIn("grade", data)

    def test_no_files(self):
        with tempfile.TemporaryDirectory() as d:
            result = run_tool(d)
            self.assertEqual(result.returncode, 1)

    def test_ci_mode_pass(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False) as f:
            f.write("id,name\n1,Alice\n2,Bob\n")
            f.flush()
            try:
                result = run_tool("--ci", "--threshold", "C", f.name)
                self.assertEqual(result.returncode, 0)
            finally:
                os.unlink(f.name)

    def test_ignore_rules(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False) as f:
            f.write("a,b,a\n1,2,3\n")  # Duplicate header
            f.flush()
            try:
                result = run_tool("--json", "--ignore-rules", "CL02", f.name)
                data = json.loads(result.stdout)
                self.assertNotIn("CL02", get_rules(data))
            finally:
                os.unlink(f.name)


class TestCleanCSV(unittest.TestCase):
    """A well-formed CSV should get a clean grade."""

    def test_clean_csv(self):
        results = audit_csv(
            "id,name,age,email,created_at\n"
            "1,Alice,30,alice@example.com,2026-01-01\n"
            "2,Bob,25,bob@example.com,2026-01-02\n"
            "3,Charlie,35,charlie@example.com,2026-01-03\n"
        )
        # Should have few or no critical/high findings
        critical_high = [f for f in results["findings"]
                        if f["severity"] in ("critical", "high")]
        self.assertEqual(len(critical_high), 0)
        self.assertEqual(results["row_count"], 3)
        self.assertEqual(results["column_count"], 5)


class TestColumnStats(unittest.TestCase):
    """Column statistics accuracy."""

    def test_null_rate(self):
        results = audit_csv("id,val\n1,a\n2,\n3,c\n4,\n5,e\n")
        val_col = next(c for c in results["columns"] if c["name"] == "val")
        self.assertEqual(val_col["null_count"], 2)
        self.assertAlmostEqual(val_col["null_rate"], 40.0)

    def test_unique_values(self):
        results = audit_csv("color\nred\nblue\nred\ngreen\nblue\n")
        col = results["columns"][0]
        self.assertEqual(col["unique_values"], 3)


if __name__ == "__main__":
    unittest.main()
