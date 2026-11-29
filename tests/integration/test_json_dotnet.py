"""Integration tests for .NET Snaffler-compatible JSON output.

Runs against a real scan DB produced by snaffler scanning the Samba share.
Validates that both `results --format json` and streaming `--log-format json`
emit the .NET nested eventProperties schema.
"""

import json
import os
import re
import sqlite3
import subprocess

import pytest

IN_DOCKER = os.environ.get("SNAFFLER_TEST_DOCKER") == "1"
pytestmark = pytest.mark.skipif(not IN_DOCKER, reason="Docker-only test")

SMB_HOST = os.environ.get("SMB_HOST", "samba")


def _get_findings(scan_db):
    conn = sqlite3.connect(scan_db)
    rows = conn.execute(
        "SELECT finding_id, file_path, triage, rule_name, match_text, context, "
        "size, mtime FROM finding ORDER BY triage LIMIT 10"
    ).fetchall()
    conn.close()
    return rows


class TestResultsJsonDotNet:
    """results --format json against a real scan DB."""

    def test_produces_valid_json(self, scan_db):
        result = subprocess.run(
            ["snaffler", "results", "--state", scan_db, "--format", "json"],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0
        data = json.loads(result.stdout)
        assert "stats" in data
        assert "findings" in data
        assert len(data["findings"]) > 0

    def test_every_finding_has_dotnet_envelope(self, scan_db):
        result = subprocess.run(
            ["snaffler", "results", "--state", scan_db, "--format", "json"],
            capture_output=True,
            text=True,
        )
        data = json.loads(result.stdout)

        for finding in data["findings"]:
            assert "time" in finding, "missing 'time' key"
            assert "level" in finding, "missing 'level' key"
            assert finding["level"] == "Warn"
            assert "message" in finding
            assert finding["message"].startswith("[File] <")
            assert "eventProperties" in finding

    def test_every_finding_has_file_result(self, scan_db):
        result = subprocess.run(
            ["snaffler", "results", "--state", scan_db, "--format", "json"],
            capture_output=True,
            text=True,
        )
        data = json.loads(result.stdout)

        for finding in data["findings"]:
            props = finding["eventProperties"]
            triage = next(iter(props))
            assert triage in ("Black", "Red", "Yellow", "Green")

            fr = props[triage]["FileResult"]
            assert "FileInfo" in fr
            assert "TextResult" in fr
            assert "MatchedRule" in fr
            assert "RwStatus" in fr

    def test_file_info_has_backslash_unc(self, scan_db):
        result = subprocess.run(
            ["snaffler", "results", "--state", scan_db, "--format", "json"],
            capture_output=True,
            text=True,
        )
        data = json.loads(result.stdout)

        for finding in data["findings"]:
            props = finding["eventProperties"]
            triage = next(iter(props))
            fi = props[triage]["FileResult"]["FileInfo"]

            assert fi["FullName"].startswith("\\\\"), f"expected backslash UNC: {fi['FullName']}"
            assert "/" not in fi["FullName"]
            assert "Name" in fi
            assert "Length" in fi

    def test_matched_rule_matches_db(self, scan_db):
        result = subprocess.run(
            ["snaffler", "results", "--state", scan_db, "--format", "json"],
            capture_output=True,
            text=True,
        )
        data = json.loads(result.stdout)

        db_rules = set()
        conn = sqlite3.connect(scan_db)
        for row in conn.execute("SELECT DISTINCT rule_name FROM finding").fetchall():
            db_rules.add(row[0])
        conn.close()

        json_rules = set()
        for finding in data["findings"]:
            props = finding["eventProperties"]
            triage = next(iter(props))
            json_rules.add(props[triage]["FileResult"]["MatchedRule"]["RuleName"])

        assert json_rules == db_rules

    def test_rw_status_has_can_read(self, scan_db):
        result = subprocess.run(
            ["snaffler", "results", "--state", scan_db, "--format", "json"],
            capture_output=True,
            text=True,
        )
        data = json.loads(result.stdout)

        for finding in data["findings"]:
            props = finding["eventProperties"]
            triage = next(iter(props))
            rw = props[triage]["FileResult"]["RwStatus"]
            assert rw["CanRead"] is True
            assert rw["CanWrite"] is False
            assert rw["CanModify"] is False

    def test_finding_count_matches_db(self, scan_db):
        result = subprocess.run(
            ["snaffler", "results", "--state", scan_db, "--format", "json"],
            capture_output=True,
            text=True,
        )
        data = json.loads(result.stdout)

        conn = sqlite3.connect(scan_db)
        db_count = conn.execute("SELECT COUNT(*) FROM finding").fetchone()[0]
        conn.close()

        assert len(data["findings"]) == db_count

    def test_timestamps_are_iso_format(self, scan_db):
        result = subprocess.run(
            ["snaffler", "results", "--state", scan_db, "--format", "json"],
            capture_output=True,
            text=True,
        )
        data = json.loads(result.stdout)
        iso_re = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z")

        for finding in data["findings"]:
            assert iso_re.fullmatch(finding["time"]), f"bad timestamp: {finding['time']}"

    def test_file_info_mtime_is_iso(self, scan_db):
        result = subprocess.run(
            ["snaffler", "results", "--state", scan_db, "--format", "json"],
            capture_output=True,
            text=True,
        )
        data = json.loads(result.stdout)

        for finding in data["findings"]:
            props = finding["eventProperties"]
            triage = next(iter(props))
            fi = props[triage]["FileResult"]["FileInfo"]
            if "LastWriteTime" in fi:
                assert fi["LastWriteTime"].endswith(".000Z")
                assert fi["LastWriteTimeUtc"].endswith(".000Z")


class TestStreamingJsonDotNet:
    """Streaming JSON output (-o file.json) against a real Samba scan."""

    def test_streaming_json_has_dotnet_schema(self, tmp_path):
        json_log = str(tmp_path / "findings.json")
        db_path = str(tmp_path / "scan.db")

        result = subprocess.run(
            [
                "snaffler",
                "--unc",
                f"\\\\{SMB_HOST}\\testdata",
                "--state",
                db_path,
                "--fresh",
                "--no-banner",
                "--log-level",
                "data",
                "-o",
                json_log,
            ],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0

        with open(json_log) as f:
            lines = [l.strip() for l in f if l.strip()]

        assert len(lines) > 0, "JSON log file has no findings"

        for line in lines:
            record = json.loads(line)
            assert "time" in record
            assert record["time"].endswith("Z")
            assert record["level"] == "Warn"
            assert "eventProperties" in record

            props = record["eventProperties"]
            triage = next(iter(props))
            fr = props[triage]["FileResult"]

            assert fr["FileInfo"]["FullName"].startswith("\\\\")
            assert "TextResult" in fr
            assert "MatchedRule" in fr
            assert "RwStatus" in fr
            assert fr["RwStatus"]["CanRead"] is True
            assert fr["RwStatus"]["CanWrite"] is False
            assert fr["RwStatus"]["CanModify"] is False

    def test_streaming_non_finding_records(self, tmp_path):
        json_log = str(tmp_path / "all.json")
        db_path = str(tmp_path / "scan.db")

        result = subprocess.run(
            [
                "snaffler",
                "--unc",
                f"\\\\{SMB_HOST}\\testdata",
                "--state",
                db_path,
                "--fresh",
                "--no-banner",
                "--log-level",
                "info",
                "-o",
                json_log,
            ],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0

        with open(json_log) as f:
            lines = [l.strip() for l in f if l.strip()]

        assert len(lines) > 0

        non_finding = [l for l in lines if "eventProperties" not in l]
        assert len(non_finding) > 0, "expected non-finding log lines with --log-level info"

        for line in non_finding:
            record = json.loads(line)
            assert "time" in record
            assert "level" in record
            assert "message" in record
            assert "eventProperties" not in record
