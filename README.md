# csvlint 📊

**CSV File Quality Auditor — catch data problems before they catch you.**

Comprehensive quality analysis of CSV files: encoding, structure, consistency, data types, missing values, duplicates, and more. One command, zero dependencies.

## Why This Exists

Every data engineer has been bitten by:
- Mixed encodings in a CSV nobody checked
- Duplicate column headers breaking pandas
- A column that's 90% empty but nobody noticed
- "Age" column with `thirty-five` mixed in with integers
- Trailing whitespace causing failed joins
- Excel BOM characters breaking Unix pipelines

csvlint catches all of these in seconds.

## Installation

```bash
# Single file, zero dependencies
curl -O https://raw.githubusercontent.com/kriskimmerle/csvlint/main/csvlint.py
chmod +x csvlint.py

# Or clone
git clone https://github.com/kriskimmerle/csvlint.git
```

Requires Python 3.9+. No pip install needed.

## Quick Start

```bash
# Audit a CSV file
python3 csvlint.py data.csv

# Audit all CSVs in a directory
python3 csvlint.py data/

# JSON output
python3 csvlint.py --json data.csv

# CI mode — fail if grade below B
python3 csvlint.py --ci --threshold B data.csv
```

## Example Output

```
csvlint v0.1.0 — CSV File Quality Auditor

FILE INFO
  Path:      data.csv
  Size:      194.0 B
  Encoding:  utf-8
  Delimiter: ','
  Endings:   LF
  Rows:      6
  Columns:   6

QUALITY
  Findings: 6
  Grade:    F (risk score: 37)
  Breakdown: 3 high, 2 medium, 1 low

COLUMNS
    1. id                             integer
    2. name                           string (17% null)
    3. age                            mixed (integer, string) (17% null)
    4. name                           string (17% null)
    5. email                          mixed (email, string) (33% null)
    6.                                null (100% null)

FINDINGS
  [    HIGH] [CL02] Duplicate header: 'name' (2x)
             → Rename duplicate columns to be unique.
  [    HIGH] [CL03] Empty header(s) at position(s): 6
             → Add meaningful names to all columns.
  [    HIGH] [CL05] High null rate in '': 100.0%
             → Review column — may be optional, or data extraction failed.
  [  MEDIUM] [CL04] Mixed types in column 'age': integer(4), string(1)
             → Standardize the column to a single data type.
```

## What It Checks

### Structure
| Rule | Severity | Description |
|------|----------|-------------|
| **CL01** | High | Inconsistent row length (different column counts) |
| **CL02** | High | Duplicate column headers |
| **CL03** | High | Empty column headers |
| **CL14** | Medium | Wrong delimiter detection (tab/semicolon confusion) |
| **CL15** | High/Medium | Empty file or header-only |

### Data Quality
| Rule | Severity | Description |
|------|----------|-------------|
| **CL04** | Medium | Mixed data types in a column (string + integer) |
| **CL05** | High/Medium | High null rate (>50% empty values) |
| **CL06** | Low | Leading/trailing whitespace in values |
| **CL09** | High/Med/Low | Duplicate rows |

### Format & Encoding
| Rule | Severity | Description |
|------|----------|-------------|
| **CL07** | Medium | Mixed line endings (CRLF + LF) |
| **CL08** | Medium | Non-UTF-8 encoding |
| **CL10** | Low/Info | Header naming issues (special chars, too long) |
| **CL12** | Low | Whitespace in headers |
| **CL13** | Info | Large file warning (>1M rows) |
| **CL16** | Low | BOM character present |

### Data Type Detection

Automatically infers column types:
- **integer** — `42`, `-7`, `1000`
- **float** — `3.14`, `-0.5`, `1e10`
- **boolean** — `true/false`, `yes/no`, `y/n`
- **date** — `2026-01-01`, `01/15/2026`, ISO 8601
- **email** — `user@example.com`
- **url** — `https://example.com`
- **uuid** — `550e8400-e29b-41d4-a716-446655440000`
- **string** — everything else

## CLI Options

```
csvlint [OPTIONS] PATH [PATH...]

Options:
  --json              JSON output
  --no-color          Disable colored output
  -d, --delimiter     Force delimiter (default: auto-detect)
  --ci                CI mode: exit 1 if grade below threshold
  --threshold GRADE   Minimum passing grade (default: C)
  --max-rows N        Max rows to sample (default: 10000)
  --min-severity SEV  Minimum severity to report
  --ignore-rules IDs  Comma-separated rules to skip
  -v, --version       Show version
```

## CI/CD Integration

```yaml
- name: CSV Quality Check
  run: python3 csvlint.py --ci --threshold B data/
```

## Zero Dependencies

Single Python file. Uses only `csv`, `json`, `codecs` from stdlib. No pandas, no numpy, no nothing.

## License

MIT
