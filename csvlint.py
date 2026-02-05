#!/usr/bin/env python3
"""csvlint — CSV File Quality Auditor

Comprehensive quality analysis of CSV files: encoding, structure,
consistency, data types, and common problems. Zero dependencies.

Python 3.9+ stdlib only.
"""

from __future__ import annotations

import argparse
import codecs
import csv
import io
import json
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from typing import Any


__version__ = "0.1.0"

MAX_SAMPLE_ROWS = 10_000  # Max rows to analyze for type detection


# ─── Data ───────────────────────────────────────────────────────────

@dataclass
class Finding:
    severity: str      # critical, high, medium, low, info
    rule: str          # CL01-CL16
    title: str
    detail: str
    line: int = 0
    column: str = ""
    remediation: str = ""


@dataclass
class ColumnStats:
    name: str
    index: int
    types: Counter = field(default_factory=Counter)
    null_count: int = 0
    total_count: int = 0
    unique_values: int = 0
    min_length: int = 0
    max_length: int = 0
    has_whitespace_issues: bool = False


@dataclass
class FileStats:
    file_path: str
    file_size: int = 0
    encoding: str = "unknown"
    has_bom: bool = False
    delimiter: str = ","
    row_count: int = 0
    column_count: int = 0
    line_ending: str = ""
    columns: list[ColumnStats] = field(default_factory=list)


# ─── Detection Helpers ──────────────────────────────────────────────


def detect_encoding(filepath: str) -> tuple[str, bool]:
    """Detect file encoding. Returns (encoding, has_bom)."""
    with open(filepath, "rb") as f:
        raw = f.read(4)

    # Check BOMs
    if raw[:3] == b"\xef\xbb\xbf":
        return "utf-8-sig", True
    if raw[:2] == b"\xff\xfe":
        return "utf-16-le", True
    if raw[:2] == b"\xfe\xff":
        return "utf-16-be", True

    # Try UTF-8
    try:
        with open(filepath, encoding="utf-8") as f:
            f.read()
        return "utf-8", False
    except UnicodeDecodeError:
        pass

    # Try common encodings
    for enc in ("latin-1", "windows-1252", "iso-8859-1"):
        try:
            with open(filepath, encoding=enc) as f:
                f.read()
            return enc, False
        except (UnicodeDecodeError, LookupError):
            continue

    return "utf-8", False  # Fallback


def detect_line_endings(filepath: str) -> str:
    """Detect line ending style."""
    with open(filepath, "rb") as f:
        chunk = f.read(65536)

    crlf = chunk.count(b"\r\n")
    lf = chunk.count(b"\n") - crlf
    cr = chunk.count(b"\r") - crlf

    endings = []
    if crlf > 0:
        endings.append("CRLF")
    if lf > 0:
        endings.append("LF")
    if cr > 0:
        endings.append("CR")

    if not endings:
        return "none"
    return "+".join(endings)


def detect_delimiter(filepath: str, encoding: str) -> str:
    """Detect CSV delimiter."""
    try:
        with open(filepath, encoding=encoding, errors="replace") as f:
            sample = f.read(8192)
        sniffer = csv.Sniffer()
        dialect = sniffer.sniff(sample, delimiters=",;\t|")
        return dialect.delimiter
    except csv.Error:
        return ","


def infer_type(value: str) -> str:
    """Infer the data type of a string value."""
    if not value or value.strip() == "":
        return "null"

    v = value.strip()

    # Integer (check before boolean — "1" and "0" are integers first)
    try:
        int(v)
        return "integer"
    except ValueError:
        pass

    # Boolean (only unambiguous text booleans)
    if v.lower() in ("true", "false", "yes", "no", "y", "n"):
        return "boolean"

    # Float
    try:
        float(v)
        if "." in v or "e" in v.lower():
            return "float"
    except ValueError:
        pass

    # Date patterns
    date_patterns = [
        r"^\d{4}-\d{2}-\d{2}$",                    # YYYY-MM-DD
        r"^\d{2}/\d{2}/\d{4}$",                    # MM/DD/YYYY or DD/MM/YYYY
        r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}",     # ISO datetime
        r"^\d{2}-\d{2}-\d{4}$",                    # DD-MM-YYYY
    ]
    for pattern in date_patterns:
        if re.match(pattern, v):
            return "date"

    # Email
    if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", v):
        return "email"

    # URL
    if re.match(r"^https?://", v, re.IGNORECASE):
        return "url"

    # UUID
    if re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", v, re.IGNORECASE):
        return "uuid"

    return "string"


# ─── Analysis Rules ────────────────────────────────────────────────


def audit_csv(filepath: str, max_rows: int = MAX_SAMPLE_ROWS) -> tuple[list[Finding], FileStats]:
    """Audit a CSV file for quality issues."""
    findings: list[Finding] = []

    # Basic file checks
    if not os.path.isfile(filepath):
        return [Finding("critical", "CL00", f"File not found: {filepath}", "", 0)], FileStats(filepath)

    file_size = os.path.getsize(filepath)
    if file_size == 0:
        return [Finding("high", "CL15", "Empty file", "File has zero bytes", 0,
                        remediation="Add headers and data to the CSV file.")], FileStats(filepath)

    # Detect encoding
    encoding, has_bom = detect_encoding(filepath)

    stats = FileStats(
        file_path=filepath,
        file_size=file_size,
        encoding=encoding,
        has_bom=has_bom,
    )

    # CL16: BOM character
    if has_bom:
        findings.append(Finding(
            severity="low", rule="CL16",
            title="BOM character detected",
            detail=f"File has a Byte Order Mark ({encoding}). Some tools may not handle this correctly.",
            remediation="Save as UTF-8 without BOM for maximum compatibility.",
        ))

    # CL08: Encoding issues
    if encoding not in ("utf-8", "utf-8-sig"):
        findings.append(Finding(
            severity="medium", rule="CL08",
            title=f"Non-UTF-8 encoding: {encoding}",
            detail=f"File appears to use {encoding} encoding. UTF-8 is recommended.",
            remediation=f"Convert from {encoding} to UTF-8 for universal compatibility.",
        ))

    # Detect line endings
    line_ending = detect_line_endings(filepath)
    stats.line_ending = line_ending

    # CL07: Mixed line endings
    if "+" in line_ending:
        findings.append(Finding(
            severity="medium", rule="CL07",
            title=f"Mixed line endings: {line_ending}",
            detail="File contains multiple line ending styles",
            remediation="Normalize to a single line ending style (LF recommended).",
        ))

    # Detect delimiter
    delimiter = detect_delimiter(filepath, encoding)
    stats.delimiter = delimiter

    # Read and analyze
    try:
        with open(filepath, encoding=encoding, errors="replace", newline="") as f:
            reader = csv.reader(f, delimiter=delimiter)

            # Read header
            try:
                headers = next(reader)
            except StopIteration:
                findings.append(Finding(
                    severity="high", rule="CL15",
                    title="No data rows",
                    detail="File has no content or only empty lines",
                    remediation="Add headers and data rows.",
                ))
                return findings, stats

            stats.column_count = len(headers)

            # CL14: Single column detection
            if len(headers) == 1 and delimiter == ",":
                # Check if tab or semicolon might be the real delimiter
                with open(filepath, encoding=encoding, errors="replace") as f2:
                    first_line = f2.readline()
                    if "\t" in first_line:
                        findings.append(Finding(
                            severity="medium", rule="CL14",
                            title="Possible wrong delimiter",
                            detail="Only 1 column detected with comma delimiter, but tabs found in data. Try tab delimiter.",
                            remediation="Verify the delimiter (tab, semicolon, pipe).",
                        ))
                    elif ";" in first_line:
                        findings.append(Finding(
                            severity="medium", rule="CL14",
                            title="Possible wrong delimiter",
                            detail="Only 1 column detected with comma delimiter, but semicolons found in data.",
                            remediation="Verify the delimiter (tab, semicolon, pipe).",
                        ))

            # ── Header Analysis ──

            # CL02: Duplicate headers
            header_counts = Counter(h.strip().lower() for h in headers)
            dupes = {h: c for h, c in header_counts.items() if c > 1 and h}
            for h, count in dupes.items():
                findings.append(Finding(
                    severity="high", rule="CL02",
                    title=f"Duplicate header: '{h}' ({count}x)",
                    detail=f"Column name '{h}' appears {count} times",
                    remediation="Rename duplicate columns to be unique.",
                ))

            # CL03: Empty headers
            empty_headers = [i for i, h in enumerate(headers) if not h.strip()]
            if empty_headers:
                findings.append(Finding(
                    severity="high", rule="CL03",
                    title=f"Empty header(s) at position(s): {', '.join(str(i+1) for i in empty_headers)}",
                    detail=f"{len(empty_headers)} column(s) have empty headers",
                    remediation="Add meaningful names to all columns.",
                ))

            # CL10: Header naming issues
            for i, h in enumerate(headers):
                if h != h.strip():
                    findings.append(Finding(
                        severity="low", rule="CL12",
                        title=f"Whitespace in header: '{h}'",
                        detail=f"Column {i+1} header has leading/trailing whitespace",
                        line=1, column=h,
                        remediation="Trim whitespace from headers.",
                    ))
                if len(h) > 100:
                    findings.append(Finding(
                        severity="low", rule="CL10",
                        title=f"Header too long ({len(h)} chars): column {i+1}",
                        detail=f"Column header exceeds 100 characters",
                        line=1, column=h[:50],
                        remediation="Shorten header name.",
                    ))
                if h and re.search(r'[^\w\s._-]', h):
                    findings.append(Finding(
                        severity="info", rule="CL10",
                        title=f"Special characters in header: '{h[:40]}'",
                        detail=f"Column {i+1} header contains special characters",
                        line=1, column=h,
                        remediation="Use alphanumeric characters, underscores, hyphens.",
                    ))

            # ── Row Analysis ──
            expected_cols = len(headers)
            column_values: list[list[str]] = [[] for _ in range(expected_cols)]
            inconsistent_rows: list[tuple[int, int]] = []
            row_hashes: Counter = Counter()
            row_count = 0
            whitespace_issues = 0

            for row_idx, row in enumerate(reader, start=2):
                row_count += 1

                # CL01: Inconsistent row length
                if len(row) != expected_cols:
                    inconsistent_rows.append((row_idx, len(row)))

                # Collect column values (up to sample limit)
                if row_count <= max_rows:
                    # Track row duplicates
                    row_hash = tuple(row)
                    row_hashes[row_hash] += 1

                    for col_idx in range(min(len(row), expected_cols)):
                        val = row[col_idx]
                        column_values[col_idx].append(val)

                        # CL06: Trailing whitespace
                        if val != val.strip() and val.strip():
                            whitespace_issues += 1

            stats.row_count = row_count

            # Report inconsistent rows
            if inconsistent_rows:
                sample = inconsistent_rows[:5]
                detail_parts = [f"row {r}: {c} cols (expected {expected_cols})" for r, c in sample]
                extra = f" ...and {len(inconsistent_rows) - 5} more" if len(inconsistent_rows) > 5 else ""
                findings.append(Finding(
                    severity="high", rule="CL01",
                    title=f"Inconsistent row length: {len(inconsistent_rows)} rows",
                    detail=f"{', '.join(detail_parts)}{extra}",
                    remediation="Ensure all rows have the same number of columns as the header.",
                ))

            # CL15: Header only
            if row_count == 0:
                findings.append(Finding(
                    severity="medium", rule="CL15",
                    title="Header only — no data rows",
                    detail="File has headers but zero data rows",
                    remediation="Add data rows or check if the file was truncated.",
                ))

            # CL06: Whitespace issues
            if whitespace_issues > 0:
                findings.append(Finding(
                    severity="low", rule="CL06",
                    title=f"Whitespace issues in {whitespace_issues} values",
                    detail=f"{whitespace_issues} cell(s) have leading/trailing whitespace",
                    remediation="Trim whitespace from values.",
                ))

            # CL09: Duplicate rows
            dupe_rows = sum(c - 1 for c in row_hashes.values() if c > 1)
            if dupe_rows > 0:
                dupe_pct = dupe_rows / max(row_count, 1) * 100
                sev = "high" if dupe_pct > 10 else "medium" if dupe_pct > 1 else "low"
                findings.append(Finding(
                    severity=sev, rule="CL09",
                    title=f"Duplicate rows: {dupe_rows} ({dupe_pct:.1f}%)",
                    detail=f"{dupe_rows} duplicate row(s) found in the first {min(row_count, max_rows)} rows",
                    remediation="Remove duplicate rows or verify they're intentional.",
                ))

            # ── Column Analysis ──
            for col_idx in range(expected_cols):
                if col_idx >= len(column_values):
                    break

                values = column_values[col_idx]
                col_name = headers[col_idx] if col_idx < len(headers) else f"col_{col_idx}"

                col_stats = ColumnStats(
                    name=col_name,
                    index=col_idx,
                    total_count=len(values),
                )

                # Type analysis
                type_counter: Counter = Counter()
                unique_set: set = set()
                lengths: list[int] = []

                for val in values:
                    t = infer_type(val)
                    type_counter[t] += 1
                    if t == "null":
                        col_stats.null_count += 1
                    unique_set.add(val)
                    lengths.append(len(val))

                col_stats.types = type_counter
                col_stats.unique_values = len(unique_set)
                col_stats.min_length = min(lengths) if lengths else 0
                col_stats.max_length = max(lengths) if lengths else 0

                stats.columns.append(col_stats)

                # CL04: Mixed types in column
                non_null_types = {t: c for t, c in type_counter.items() if t != "null"}
                if len(non_null_types) > 1:
                    # Allow integer+float mix (numeric)
                    type_set = set(non_null_types.keys())
                    if type_set != {"integer", "float"} and len(type_set) > 1:
                        type_desc = ", ".join(f"{t}({c})" for t, c in sorted(non_null_types.items(), key=lambda x: -x[1]))
                        findings.append(Finding(
                            severity="medium", rule="CL04",
                            title=f"Mixed types in column '{col_name}': {type_desc}",
                            detail=f"Column {col_idx+1} has inconsistent data types",
                            column=col_name,
                            remediation="Standardize the column to a single data type.",
                        ))

                # CL05: High null rate
                if col_stats.total_count > 0:
                    null_rate = col_stats.null_count / col_stats.total_count * 100
                    if null_rate > 50:
                        sev = "high" if null_rate > 90 else "medium"
                        findings.append(Finding(
                            severity=sev, rule="CL05",
                            title=f"High null rate in '{col_name}': {null_rate:.1f}%",
                            detail=f"Column {col_idx+1} has {col_stats.null_count}/{col_stats.total_count} null/empty values",
                            column=col_name,
                            remediation="Review column — may be optional, or data extraction failed.",
                        ))

            # CL13: Large file info
            if row_count > 1_000_000:
                findings.append(Finding(
                    severity="info", rule="CL13",
                    title=f"Large file: {row_count:,} rows ({file_size/1024/1024:.1f} MB)",
                    detail="Large file detected. Analysis was performed on a sample.",
                    remediation="Consider splitting or using columnar format (Parquet).",
                ))

    except csv.Error as e:
        findings.append(Finding(
            severity="critical", rule="CL00",
            title=f"CSV parse error: {e}",
            detail=str(e),
            remediation="Fix CSV formatting issues.",
        ))
    except Exception as e:
        findings.append(Finding(
            severity="critical", rule="CL00",
            title=f"Error reading file: {e}",
            detail=str(e),
        ))

    return findings, stats


# ─── Scoring ────────────────────────────────────────────────────────

SEVERITY_WEIGHTS = {"critical": 25, "high": 10, "medium": 3, "low": 1, "info": 0}


def calculate_grade(findings: list[Finding]) -> tuple[str, int]:
    score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    if score == 0:
        return "A", score
    elif score <= 5:
        return "B", score
    elif score <= 15:
        return "C", score
    elif score <= 30:
        return "D", score
    else:
        return "F", score


# ─── Output Formatting ──────────────────────────────────────────────

SEVERITY_COLORS = {
    "critical": "\033[91m", "high": "\033[93m", "medium": "\033[33m",
    "low": "\033[36m", "info": "\033[90m",
}
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
GRADE_COLORS = {"A": "\033[92m", "B": "\033[93m", "C": "\033[33m", "D": "\033[91m", "F": "\033[91m"}


def format_size(size: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def format_text(findings: list[Finding], stats: FileStats, no_color: bool = False) -> str:
    if no_color:
        sc = {k: "" for k in SEVERITY_COLORS}
        gc = {k: "" for k in GRADE_COLORS}
        reset = bold = dim = ""
    else:
        sc = SEVERITY_COLORS
        gc = GRADE_COLORS
        reset = RESET
        bold = BOLD
        dim = DIM

    lines = []
    lines.append(f"{bold}csvlint v{__version__} — CSV File Quality Auditor{reset}")
    lines.append("")

    # File info
    lines.append(f"{bold}FILE INFO{reset}")
    lines.append(f"  Path:      {stats.file_path}")
    lines.append(f"  Size:      {format_size(stats.file_size)}")
    lines.append(f"  Encoding:  {stats.encoding}" + (" (BOM)" if stats.has_bom else ""))
    lines.append(f"  Delimiter: {repr(stats.delimiter)}")
    lines.append(f"  Endings:   {stats.line_ending}")
    lines.append(f"  Rows:      {stats.row_count:,}")
    lines.append(f"  Columns:   {stats.column_count}")
    lines.append("")

    # Grade
    grade, score = calculate_grade(findings)
    by_sev = Counter(f.severity for f in findings)

    lines.append(f"{bold}QUALITY{reset}")
    lines.append(f"  Findings: {len(findings)}")
    lines.append(f"  Grade:    {gc.get(grade, '')}{grade}{reset} (risk score: {score})")
    parts = [f"{sc.get(s, '')}{by_sev[s]} {s}{reset}" for s in ["critical", "high", "medium", "low", "info"] if s in by_sev]
    if parts:
        lines.append(f"  Breakdown: {', '.join(parts)}")
    lines.append("")

    if not findings:
        lines.append(f"  {gc['A']}✅ Clean CSV!{reset}")
        lines.append("")

    # Column summary
    if stats.columns:
        lines.append(f"{bold}COLUMNS{reset}")
        for col in stats.columns:
            non_null_types = {t: c for t, c in col.types.items() if t != "null"}
            dominant_type = max(non_null_types, key=non_null_types.get) if non_null_types else "null"
            null_pct = col.null_count / max(col.total_count, 1) * 100
            null_str = f" {dim}({null_pct:.0f}% null){reset}" if null_pct > 0 else ""
            type_info = dominant_type
            if len(non_null_types) > 1:
                type_info = f"{sc['medium']}mixed{reset} ({', '.join(non_null_types.keys())})"
            lines.append(f"  {col.index+1:>3}. {col.name:<30s} {type_info}{null_str}")
        lines.append("")

    # Findings
    if findings:
        lines.append(f"{bold}FINDINGS{reset}")
        for f in sorted(findings, key=lambda x: (
            list(SEVERITY_WEIGHTS.keys()).index(x.severity), x.line
        )):
            color = sc.get(f.severity, "")
            loc = f" (line {f.line})" if f.line else ""
            col = f" [{f.column}]" if f.column else ""
            lines.append(f"  {color}[{f.severity.upper():>8}]{reset} [{f.rule}] {f.title}{loc}{col}")
            if f.detail != f.title:
                lines.append(f"             {f.detail}")
            if f.remediation:
                lines.append(f"             → {f.remediation}")
        lines.append("")

    return "\n".join(lines)


def format_json_output(findings: list[Finding], stats: FileStats) -> str:
    grade, score = calculate_grade(findings)
    return json.dumps({
        "version": __version__,
        "file": stats.file_path,
        "file_size": stats.file_size,
        "encoding": stats.encoding,
        "has_bom": stats.has_bom,
        "delimiter": stats.delimiter,
        "line_ending": stats.line_ending,
        "row_count": stats.row_count,
        "column_count": stats.column_count,
        "grade": grade,
        "risk_score": score,
        "total_findings": len(findings),
        "columns": [
            {
                "name": c.name,
                "index": c.index,
                "types": dict(c.types),
                "null_count": c.null_count,
                "total_count": c.total_count,
                "null_rate": round(c.null_count / max(c.total_count, 1) * 100, 1),
                "unique_values": c.unique_values,
            }
            for c in stats.columns
        ],
        "findings": [
            {
                "severity": f.severity,
                "rule": f.rule,
                "title": f.title,
                "detail": f.detail,
                "line": f.line,
                "column": f.column,
                "remediation": f.remediation,
            }
            for f in findings
        ],
    }, indent=2)


# ─── Main ───────────────────────────────────────────────────────────


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="csvlint",
        description="CSV file quality auditor. Check structure, encoding, types, and data quality.",
        epilog="Examples:\n"
               "  csvlint data.csv             # Audit a CSV file\n"
               "  csvlint --json data.csv      # JSON output\n"
               "  csvlint --ci --threshold B .  # CI mode, check all CSVs\n"
               "  csvlint -d ';' export.csv    # Specify delimiter\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("paths", nargs="+", help="CSV files or directories to scan")
    parser.add_argument("--json", action="store_true", dest="json_output", help="JSON output")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    parser.add_argument("-d", "--delimiter", help="Force delimiter (default: auto-detect)")
    parser.add_argument("--ci", action="store_true", help="CI mode: exit 1 if grade below threshold")
    parser.add_argument("--threshold", default="C", help="Min passing grade (default: C)")
    parser.add_argument("--max-rows", type=int, default=MAX_SAMPLE_ROWS, help=f"Max rows to sample (default: {MAX_SAMPLE_ROWS})")
    parser.add_argument(
        "--min-severity", default="info",
        choices=["critical", "high", "medium", "low", "info"],
        help="Minimum severity to report",
    )
    parser.add_argument(
        "--ignore-rules", default="",
        help="Comma-separated rule IDs to ignore (e.g., CL06,CL16)",
    )
    parser.add_argument("-v", "--version", action="version", version=f"csvlint {__version__}")

    args = parser.parse_args()
    no_color = args.no_color or not sys.stdout.isatty()

    # Discover files
    files = []
    for path in args.paths:
        if os.path.isfile(path):
            files.append(path)
        elif os.path.isdir(path):
            for root, dirs, filenames in os.walk(path):
                dirs[:] = [d for d in dirs if d not in {"__pycache__", ".git", "node_modules", ".venv"}]
                for fn in filenames:
                    if fn.lower().endswith((".csv", ".tsv")):
                        files.append(os.path.join(root, fn))

    if not files:
        print("No CSV files found.", file=sys.stderr)
        return 1

    worst_grade = "A"
    grades_order = ["A", "B", "C", "D", "F"]

    for filepath in files:
        findings, stats = audit_csv(filepath, max_rows=args.max_rows)

        # Filter by severity
        sev_order = ["critical", "high", "medium", "low", "info"]
        min_idx = sev_order.index(args.min_severity)
        findings = [f for f in findings if sev_order.index(f.severity) <= min_idx]

        # Filter ignored rules
        if args.ignore_rules:
            ignore_set = {r.strip() for r in args.ignore_rules.split(",") if r.strip()}
            findings = [f for f in findings if f.rule not in ignore_set]

        if args.json_output:
            print(format_json_output(findings, stats))
        else:
            print(format_text(findings, stats, no_color=no_color))

        grade, _ = calculate_grade(findings)
        if grades_order.index(grade) > grades_order.index(worst_grade):
            worst_grade = grade

    if args.ci:
        if grades_order.index(worst_grade) > grades_order.index(args.threshold):
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
