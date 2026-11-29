"""Tests for snaffler results export/import subcommands."""

import gzip
import shutil
import sqlite3
import tempfile
from pathlib import Path

from typer.testing import CliRunner

from snaffler.cli.main import app

runner = CliRunner()


def _open_exported_db(gz_path):
    """Decompress a gzip-exported DB and return an open sqlite3 connection.

    Returns (connection, tmp_path) — caller must close conn and delete tmp_path.
    """
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp_path = tmp.name
    tmp.close()
    with gzip.open(str(gz_path), "rb") as f_in, open(tmp_path, "wb") as f_out:
        shutil.copyfileobj(f_in, f_out)
    return sqlite3.connect(tmp_path), tmp_path


# ---------- helpers ----------


def _create_db(path, *, readable_column=True):
    """Create a minimal scan DB with schema matching SQLiteStateStore."""
    conn = sqlite3.connect(str(path))
    readable_col = "readable INTEGER DEFAULT NULL," if readable_column else ""
    conn.executescript(f"""
        CREATE TABLE sync (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE target_computer (
            name TEXT PRIMARY KEY COLLATE NOCASE,
            ip TEXT,
            done INTEGER DEFAULT 0
        );
        CREATE TABLE target_share (
            unc_path TEXT PRIMARY KEY COLLATE NOCASE,
            {readable_col}
            done INTEGER DEFAULT 0
        );
        CREATE TABLE target_dir (
            unc_path TEXT PRIMARY KEY COLLATE NOCASE,
            share TEXT NOT NULL COLLATE NOCASE,
            walked INTEGER DEFAULT 0
        );
        CREATE TABLE target_file (
            unc_path TEXT PRIMARY KEY COLLATE NOCASE,
            share TEXT NOT NULL COLLATE NOCASE,
            size INTEGER,
            mtime REAL,
            checked INTEGER DEFAULT 0
        );
        CREATE TABLE finding (
            finding_id TEXT PRIMARY KEY,
            file_path TEXT NOT NULL,
            triage TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            match_text TEXT,
            context TEXT,
            size INTEGER,
            mtime TEXT,
            ctime TEXT,
            atime TEXT,
            found_at TEXT NOT NULL
        );
    """)
    return conn


def _populate_db(conn):
    """Insert sample data for testing."""
    conn.executemany(
        "INSERT INTO target_computer (name, ip, done) VALUES (?, ?, ?)",
        [
            ("DC01", "10.0.0.1", 1),
            ("FS01", "10.0.0.2", 1),
            ("WEB01", None, 0),
        ],
    )
    conn.executemany(
        "INSERT INTO target_share (unc_path, readable, done) VALUES (?, ?, ?)",
        [
            ("//DC01/SYSVOL", 1, 1),
            ("//DC01/NETLOGON", 1, 1),
            ("//FS01/Data", 0, 0),
        ],
    )
    conn.executemany(
        "INSERT INTO target_file (unc_path, share, size, mtime, checked) VALUES (?, ?, ?, ?, ?)",
        [
            ("//DC01/SYSVOL/scripts/login.bat", "//DC01/SYSVOL", 512, 1700000000, 1),
            ("//DC01/SYSVOL/scripts/map.ps1", "//DC01/SYSVOL", 1024, 1700000000, 1),
            ("//FS01/Data/report.xlsx", "//FS01/Data", 50000, 1700000000, 0),
        ],
    )
    conn.executemany(
        "INSERT INTO finding (finding_id, file_path, triage, rule_name, "
        "match_text, context, size, mtime, found_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                "aaa",
                "//DC01/IT$/passwords.kdbx",
                "Black",
                "KeepPassKDBX",
                None,
                None,
                2200000,
                "2025-01-15",
                "2026-02-24T10:30:00",
            ),
            (
                "bbb",
                "//FS02/deploy$/id_rsa",
                "Black",
                "PrivateKey",
                None,
                "-----BEGIN RSA PRIVATE KEY-----",
                1700,
                "2025-02-01",
                "2026-02-24T10:31:00",
            ),
            (
                "ccc",
                "//WEB01/wwwroot$/web.config",
                "Red",
                "WebConfig",
                None,
                'connectionString="Server=sql01;..."',
                4300,
                "2025-03-10",
                "2026-02-24T10:32:00",
            ),
            (
                "ddd",
                "//FS01/Data/notes.txt",
                "Yellow",
                "InterestingFile",
                None,
                None,
                800,
                "2025-04-01",
                "2026-02-24T10:33:00",
            ),
            (
                "eee",
                "//FS01/Data/readme.md",
                "Green",
                "MildlyInteresting",
                None,
                None,
                200,
                "2025-05-01",
                "2026-02-24T10:34:00",
            ),
        ],
    )
    conn.commit()


# ───────────────────────────── DB Export ─────────────────────────────


class TestExportDB:
    def test_export_db_creates_valid_sqlite(self, tmp_path):
        db_path = tmp_path / "snaffler.db"
        conn = _create_db(db_path)
        _populate_db(conn)
        conn.close()

        out_path = tmp_path / "exported.db"
        result = runner.invoke(app, ["results", "export", str(out_path), "--state-file", str(db_path)])

        assert result.exit_code == 0
        assert "Exported state DB to" in result.output

        # Verify the exported file is gzip-compressed valid SQLite
        exp_conn, tmp_db = _open_exported_db(out_path)
        try:
            findings = exp_conn.execute("SELECT COUNT(*) FROM finding").fetchone()[0]
            computers = exp_conn.execute("SELECT COUNT(*) FROM target_computer").fetchone()[0]
            shares = exp_conn.execute("SELECT COUNT(*) FROM target_share").fetchone()[0]
        finally:
            exp_conn.close()
            Path(tmp_db).unlink(missing_ok=True)

        assert findings == 5
        assert computers == 3
        assert shares == 3

    def test_export_db_is_gzip(self, tmp_path):
        """Exported DB should be gzip compressed."""
        db_path = tmp_path / "snaffler.db"
        conn = _create_db(db_path)
        _populate_db(conn)
        conn.close()

        out_path = tmp_path / "exported.db"
        runner.invoke(app, ["results", "export", str(out_path), "--state-file", str(db_path)])

        # Check gzip magic bytes
        with open(out_path, "rb") as f:
            assert f.read(2) == b"\x1f\x8b"

    def test_export_db_preserves_data_integrity(self, tmp_path):
        """All finding data should be preserved exactly."""
        db_path = tmp_path / "snaffler.db"
        conn = _create_db(db_path)
        _populate_db(conn)
        conn.close()

        out_path = tmp_path / "exported.db"
        runner.invoke(app, ["results", "export", str(out_path), "--state-file", str(db_path)])

        exp_conn, tmp_db = _open_exported_db(out_path)
        try:
            row = exp_conn.execute(
                "SELECT file_path, triage, rule_name, context FROM finding WHERE finding_id = 'bbb'"
            ).fetchone()
        finally:
            exp_conn.close()
            Path(tmp_db).unlink(missing_ok=True)

        assert row[0] == "//FS02/deploy$/id_rsa"
        assert row[1] == "Black"
        assert row[2] == "PrivateKey"
        assert row[3] == "-----BEGIN RSA PRIVATE KEY-----"


# ───────────────────────────── Export is DB-only ─────────────────────────────


# ───────────────────────────── Error Handling ─────────────────────────────


class TestExportErrors:
    def test_export_nonexistent_state_file(self, tmp_path):
        out_path = tmp_path / "exported.db"
        result = runner.invoke(
            app,
            ["results", "export", str(out_path), "--state-file", str(tmp_path / "no_such.db")],
        )

        assert result.exit_code != 0
        assert "not found" in result.output


# ───────────────────────────── DB Import ─────────────────────────────


class TestImportDB:
    def test_import_db_merges_findings(self, tmp_path):
        # Create source DB with findings
        src_path = tmp_path / "source.db"
        src_conn = _create_db(src_path)
        _populate_db(src_conn)
        src_conn.close()

        # Create target DB (empty)
        tgt_path = tmp_path / "target.db"
        tgt_conn = _create_db(tgt_path)
        tgt_conn.close()

        result = runner.invoke(
            app,
            ["results", "import", str(src_path), "--state-file", str(tgt_path)],
        )

        assert result.exit_code == 0
        assert "Imported 5 new findings" in result.output

        # Verify findings exist in target
        conn = sqlite3.connect(str(tgt_path))
        count = conn.execute("SELECT COUNT(*) FROM finding").fetchone()[0]
        conn.close()
        assert count == 5

    def test_import_db_deduplicates_findings(self, tmp_path):
        """Duplicate finding_ids should be skipped."""
        src_path = tmp_path / "source.db"
        src_conn = _create_db(src_path)
        _populate_db(src_conn)
        src_conn.close()

        # Create target with one overlapping finding
        tgt_path = tmp_path / "target.db"
        tgt_conn = _create_db(tgt_path)
        tgt_conn.execute(
            "INSERT INTO finding (finding_id, file_path, triage, rule_name, found_at) "
            "VALUES ('aaa', '//DC01/IT$/passwords.kdbx', 'Black', 'KeepPassKDBX', '2026-01-01T00:00:00')"
        )
        tgt_conn.commit()
        tgt_conn.close()

        result = runner.invoke(
            app,
            ["results", "import", str(src_path), "--state-file", str(tgt_path)],
        )

        assert result.exit_code == 0
        assert "Imported 4 new findings" in result.output

        # Total should be 5 (1 existing + 4 new), not 6
        conn = sqlite3.connect(str(tgt_path))
        count = conn.execute("SELECT COUNT(*) FROM finding").fetchone()[0]
        conn.close()
        assert count == 5

    def test_import_db_merges_computers_and_shares(self, tmp_path):
        src_path = tmp_path / "source.db"
        src_conn = _create_db(src_path)
        _populate_db(src_conn)
        src_conn.close()

        tgt_path = tmp_path / "target.db"
        tgt_conn = _create_db(tgt_path)
        tgt_conn.close()

        runner.invoke(
            app,
            ["results", "import", str(src_path), "--state-file", str(tgt_path)],
        )

        conn = sqlite3.connect(str(tgt_path))
        computers = conn.execute("SELECT COUNT(*) FROM target_computer").fetchone()[0]
        shares = conn.execute("SELECT COUNT(*) FROM target_share").fetchone()[0]
        conn.close()

        assert computers == 3
        assert shares == 3

    def test_import_into_nonexistent_db_creates_it(self, tmp_path):
        """Importing into a non-existent state file should create it."""
        src_path = tmp_path / "source.db"
        src_conn = _create_db(src_path)
        _populate_db(src_conn)
        src_conn.close()

        tgt_path = tmp_path / "new_target.db"
        assert not tgt_path.exists()

        result = runner.invoke(
            app,
            ["results", "import", str(src_path), "--state-file", str(tgt_path)],
        )

        assert result.exit_code == 0
        assert tgt_path.exists()

        conn = sqlite3.connect(str(tgt_path))
        count = conn.execute("SELECT COUNT(*) FROM finding").fetchone()[0]
        conn.close()
        assert count == 5


# ───────────────────────────── Import Errors ─────────────────────────────


class TestImportErrors:
    def test_import_nonexistent_input(self, tmp_path):
        result = runner.invoke(
            app,
            ["results", "import", str(tmp_path / "no_such.db"), "--state-file", str(tmp_path / "target.db")],
        )

        assert result.exit_code != 0
        assert "not found" in result.output


# ───────────────────────────── Round-trip ─────────────────────────────


def _create_db_old_schema(path):
    """Create a DB with the old 9-column finding schema (no ctime/atime)."""
    conn = sqlite3.connect(str(path))
    conn.executescript("""
        CREATE TABLE sync (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE target_computer (
            name TEXT PRIMARY KEY COLLATE NOCASE, ip TEXT, done INTEGER DEFAULT 0
        );
        CREATE TABLE target_share (
            unc_path TEXT PRIMARY KEY COLLATE NOCASE,
            readable INTEGER DEFAULT NULL,
            done INTEGER DEFAULT 0
        );
        CREATE TABLE target_dir (
            unc_path TEXT PRIMARY KEY COLLATE NOCASE,
            share TEXT NOT NULL COLLATE NOCASE, walked INTEGER DEFAULT 0
        );
        CREATE TABLE target_file (
            unc_path TEXT PRIMARY KEY COLLATE NOCASE,
            share TEXT NOT NULL COLLATE NOCASE,
            size INTEGER, mtime REAL, checked INTEGER DEFAULT 0
        );
        CREATE TABLE finding (
            finding_id TEXT PRIMARY KEY,
            file_path TEXT NOT NULL,
            triage TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            match_text TEXT,
            context TEXT,
            size INTEGER,
            mtime TEXT,
            found_at TEXT NOT NULL
        );
    """)
    return conn


def _populate_old_schema(conn):
    conn.execute(
        "INSERT INTO finding (finding_id, file_path, triage, rule_name, "
        "match_text, context, size, mtime, found_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "old1",
            "//DC01/IT$/secret.txt",
            "Black",
            "KeepPassKDBX",
            None,
            None,
            1000,
            "2025-01-15",
            "2026-02-24T10:30:00",
        ),
    )
    conn.commit()


class TestImportColumnIntersection:
    """Import between DBs with mismatched finding schemas (ctime/atime presence)."""

    def test_old_source_into_new_target(self, tmp_path):
        src_path = tmp_path / "old.db"
        src_conn = _create_db_old_schema(src_path)
        _populate_old_schema(src_conn)
        src_conn.close()

        tgt_path = tmp_path / "new.db"
        tgt_conn = _create_db(tgt_path)
        tgt_conn.close()

        result = runner.invoke(app, ["results", "import", str(src_path), "--state-file", str(tgt_path)])
        assert result.exit_code == 0
        assert "Imported 1 new finding" in result.output

        conn = sqlite3.connect(str(tgt_path))
        row = conn.execute("SELECT ctime, atime FROM finding WHERE finding_id = 'old1'").fetchone()
        conn.close()
        assert row[0] is None
        assert row[1] is None

    def test_new_source_into_old_target(self, tmp_path):
        src_path = tmp_path / "new.db"
        src_conn = _create_db(src_path)
        src_conn.execute(
            "INSERT INTO finding (finding_id, file_path, triage, rule_name, "
            "match_text, context, size, mtime, ctime, atime, found_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "new1",
                "//FS01/Data/secret.key",
                "Red",
                "PrivateKey",
                None,
                "-----BEGIN RSA PRIVATE KEY-----",
                1700,
                "2025-02-01",
                "2025-01-01",
                "2025-01-15",
                "2026-02-24T10:31:00",
            ),
        )
        src_conn.commit()
        src_conn.close()

        tgt_path = tmp_path / "old.db"
        tgt_conn = _create_db_old_schema(tgt_path)
        tgt_conn.close()

        result = runner.invoke(app, ["results", "import", str(src_path), "--state-file", str(tgt_path)])
        assert result.exit_code == 0
        assert "Imported 1 new finding" in result.output

        conn = sqlite3.connect(str(tgt_path))
        row = conn.execute("SELECT file_path, triage FROM finding WHERE finding_id = 'new1'").fetchone()
        conn.close()
        assert row[0] == "//FS01/Data/secret.key"
        assert row[1] == "Red"

    def test_identical_schemas_preserves_all_columns(self, tmp_path):
        src_path = tmp_path / "src.db"
        src_conn = _create_db(src_path)
        src_conn.execute(
            "INSERT INTO finding (finding_id, file_path, triage, rule_name, "
            "match_text, context, size, mtime, ctime, atime, found_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "id1",
                "//DC01/SYSVOL/login.bat",
                "Yellow",
                "InterestingFile",
                None,
                None,
                512,
                "2025-01-15",
                "2025-01-01",
                "2025-01-14",
                "2026-02-24T10:30:00",
            ),
        )
        src_conn.commit()
        src_conn.close()

        tgt_path = tmp_path / "tgt.db"
        tgt_conn = _create_db(tgt_path)
        tgt_conn.close()

        result = runner.invoke(app, ["results", "import", str(src_path), "--state-file", str(tgt_path)])
        assert result.exit_code == 0

        conn = sqlite3.connect(str(tgt_path))
        row = conn.execute("SELECT ctime, atime FROM finding WHERE finding_id = 'id1'").fetchone()
        conn.close()
        assert row[0] == "2025-01-01"
        assert row[1] == "2025-01-14"


class TestRoundTrip:
    def test_export_db_then_import(self, tmp_path):
        """Export as DB, then import into a fresh DB — all findings preserved."""
        src_path = tmp_path / "source.db"
        src_conn = _create_db(src_path)
        _populate_db(src_conn)
        src_conn.close()

        exported_path = tmp_path / "exported.db"
        runner.invoke(app, ["results", "export", str(exported_path), "--state-file", str(src_path)])

        tgt_path = tmp_path / "fresh.db"
        result = runner.invoke(app, ["results", "import", str(exported_path), "--state-file", str(tgt_path)])

        assert result.exit_code == 0
        conn = sqlite3.connect(str(tgt_path))
        count = conn.execute("SELECT COUNT(*) FROM finding").fetchone()[0]
        conn.close()
        assert count == 5
