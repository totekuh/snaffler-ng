"""Import/export helpers for scan result databases."""

import sqlite3
from pathlib import Path


def _export_db(state_file: str, output: str) -> None:
    """Export state DB as a gzip-compressed, clean SQLite file (no WAL sidecar)."""
    import gzip
    import shutil
    import tempfile

    output_path = Path(output)
    if output_path.exists():
        output_path.unlink()

    conn = sqlite3.connect(state_file)
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

        # VACUUM INTO a temp file first, then gzip to output
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
            tmp_path = tmp.name
        try:
            try:
                conn.execute("VACUUM INTO ?", (tmp_path,))
            except sqlite3.OperationalError:
                conn.close()
                shutil.copy2(state_file, tmp_path)
                copy_conn = sqlite3.connect(tmp_path)
                try:
                    copy_conn.execute("PRAGMA journal_mode=DELETE")
                finally:
                    copy_conn.close()

            # Gzip compress
            with open(tmp_path, "rb") as f_in, gzip.open(output, "wb") as f_out:
                shutil.copyfileobj(f_in, f_out)
        finally:
            Path(tmp_path).unlink(missing_ok=True)
    finally:
        try:
            conn.close()
        except Exception:
            pass



def _is_gzip(path: str) -> bool:
    """Check if a file starts with the gzip magic bytes."""
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"\x1f\x8b"
    except OSError:
        return False


def _decompress_to_temp(path: str) -> str:
    """Decompress a gzip file to a temp file. Caller must delete it."""
    import gzip
    import shutil
    import tempfile

    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_path = tmp.name
    try:
        with gzip.open(path, "rb") as f_in, open(tmp_path, "wb") as f_out:
            shutil.copyfileobj(f_in, f_out)
    except Exception:
        Path(tmp_path).unlink(missing_ok=True)
        raise
    return tmp_path


def _import_db(input_path: str, state_file: str) -> int:
    """Merge findings from another scan DB (plain or gzip-compressed)."""
    if _is_gzip(input_path):
        actual_path = _decompress_to_temp(input_path)
        cleanup = True
    else:
        actual_path = input_path
        cleanup = False

    try:
        conn = sqlite3.connect(state_file)
        try:
            conn.execute("ATTACH DATABASE ? AS import_db", (actual_path,))

            src_cols = {row[1] for row in conn.execute("PRAGMA import_db.table_info(finding)").fetchall()}
            tgt_cols = {row[1] for row in conn.execute("PRAGMA table_info(finding)").fetchall()}
            shared = sorted(src_cols & tgt_cols)
            col_list = ", ".join(shared)
            imported = conn.execute(
                f"INSERT OR IGNORE INTO finding ({col_list}) SELECT {col_list} FROM import_db.finding"
            ).rowcount

            conn.execute(
                "INSERT OR IGNORE INTO target_computer (name, ip, done) "
                "SELECT name, ip, done FROM import_db.target_computer"
            )

            conn.execute(
                "INSERT OR IGNORE INTO target_share (unc_path, readable, done) "
                "SELECT unc_path, readable, done FROM import_db.target_share"
            )

            conn.commit()
            conn.execute("DETACH DATABASE import_db")
        finally:
            conn.close()
    finally:
        if cleanup:
            Path(actual_path).unlink(missing_ok=True)

    return imported



def _ensure_state_db(state_file: str) -> None:
    """Create the state DB with schema if it doesn't exist (for imports)."""
    from snaffler.resume.scan_state import SQLiteStateStore

    store = SQLiteStateStore(state_file)
    store.close()
