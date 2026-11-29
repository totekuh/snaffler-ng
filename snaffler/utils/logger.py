"""
Logging utilities for Snaffler Linux
"""

import hashlib
import json
import logging
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, ClassVar

NO_COLOR = False
DB_TIMESTAMP_FMT = "%Y-%m-%d %H:%M:%S"

_finding_store: Callable[..., Any] | None = None
_finding_store_warned = False


def set_finding_store(fn: Callable[..., Any] | None) -> None:
    global _finding_store
    _finding_store = fn


class FindingsOnlyFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return bool(getattr(record, "is_data", False))


class Colors:
    BLACK = "\033[90m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    GREEN = "\033[92m"
    GRAY = "\033[37m"
    RESET = "\033[0m"
    BOLD = "\033[1m"


def _logger_has_file_handler(logger: logging.Logger) -> bool:
    return any(isinstance(h, logging.FileHandler) for h in logger.handlers)


class SnafflerFormatter(logging.Formatter):
    LEVEL_COLORS: ClassVar[dict[str, str]] = {
        "DEBUG": Colors.GRAY,
        "INFO": Colors.GREEN,
        "WARNING": Colors.YELLOW,
        "ERROR": Colors.RED,
        "CRITICAL": Colors.RED + Colors.BOLD,
    }

    def __init__(self, logger: logging.Logger):
        super().__init__()
        self.logger = logger

    def format(self, record: logging.LogRecord) -> str:
        timestamp = datetime.fromtimestamp(record.created).strftime(DB_TIMESTAMP_FMT)
        level = record.levelname
        message = record.getMessage()

        use_colors = not NO_COLOR and sys.stdout.isatty() and not _logger_has_file_handler(self.logger)

        if use_colors:
            color = self.LEVEL_COLORS.get(level, "")
            return f"{Colors.GRAY}[{timestamp}]{Colors.RESET} {color}[{level}]{Colors.RESET} {message}"
        return f"[{timestamp}] [{level}] {message}"


def _to_iso_timestamp(ts: str) -> str:
    for fmt in (DB_TIMESTAMP_FMT, "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(ts, fmt)
            return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        except ValueError:
            continue
    return ts


def _format_dotnet_file_result(
    *,
    timestamp: str,
    level: str = "Warn",
    file_path: str,
    triage: str,
    rule_name: str,
    match: str | None = None,
    match_context: str | None = None,
    size: int | None = None,
    mtime: str | None = None,
    ctime: str | None = None,
    atime: str | None = None,
) -> dict[str, Any]:
    unc_path = file_path.replace("/", "\\")
    basename = file_path.rsplit("/", 1)[-1] if "/" in file_path else file_path

    file_info: dict[str, Any] = {
        "FullName": unc_path,
        "Name": basename,
        "Length": size if size is not None else 0,
    }

    if ctime:
        iso = _to_iso_timestamp(ctime)
        file_info["CreationTime"] = iso
        file_info["CreationTimeUtc"] = iso
    if mtime:
        iso = _to_iso_timestamp(mtime)
        file_info["LastWriteTime"] = iso
        file_info["LastWriteTimeUtc"] = iso
    if atime:
        iso = _to_iso_timestamp(atime)
        file_info["LastAccessTime"] = iso
        file_info["LastAccessTimeUtc"] = iso

    return {
        "time": timestamp,
        "level": level,
        "message": f"[File] <{triage}>{unc_path}</{triage}>",
        "eventProperties": {
            triage: {
                "FileResult": {
                    "FileInfo": file_info,
                    "TextResult": {
                        "MatchContext": match_context or "",
                        "MatchedStrings": [match] if match else [],
                    },
                    "MatchedRule": {
                        "RuleName": rule_name,
                        "Triage": triage,
                    },
                    "RwStatus": {
                        "CanRead": True,
                        "CanWrite": False,
                        "CanModify": False,
                    },
                }
            }
        },
    }


class SnafflerJSONFormatter(logging.Formatter):
    LEVEL_MAP: ClassVar[dict[str, str]] = {
        "DEBUG": "Debug",
        "INFO": "Info",
        "WARNING": "Warn",
        "ERROR": "Error",
        "CRITICAL": "Fatal",
    }

    def format(self, record: logging.LogRecord) -> str:
        timestamp = (
            datetime.fromtimestamp(record.created, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(record.msecs):03d}Z"
        )
        level = self.LEVEL_MAP.get(record.levelname, record.levelname)

        if getattr(record, "is_data", False):
            return json.dumps(
                _format_dotnet_file_result(
                    timestamp=timestamp,
                    level=level,
                    file_path=getattr(record, "file_path", ""),
                    triage=getattr(record, "triage", "Green"),
                    rule_name=getattr(record, "rule_name", ""),
                    match=getattr(record, "match", None),
                    match_context=getattr(record, "match_context", None),
                    size=getattr(record, "size", None),
                    mtime=getattr(record, "mtime", None),
                    ctime=getattr(record, "ctime", None),
                    atime=getattr(record, "atime", None),
                )
            )

        return json.dumps(
            {
                "time": timestamp,
                "level": level,
                "message": record.getMessage(),
            }
        )


class SnafflerTSVFormatter(logging.Formatter):
    FIELDS = (
        "timestamp",
        "triage",
        "rule_name",
        "file_path",
        "size",
        "mtime",
        "ctime",
        "atime",
        "finding_id",
        "match_context",
    )

    def format(self, record: logging.LogRecord) -> str:
        values = {
            "timestamp": datetime.fromtimestamp(record.created).isoformat(),
        }

        row = []
        for field in self.FIELDS:
            val = values.get(field, getattr(record, field, ""))
            if val is None:
                val = ""

            # normalize FIRST
            val = str(val).replace("\r\n", "\n").replace("\n\r", "\n")

            # then escape
            val = val.replace("\t", " ").replace("\n", "\\n")

            row.append(val)

        return "\t".join(row)


def setup_logging(
    log_level: str = "info",
    log_to_file: bool = False,
    log_file_path: str | None = None,
    log_to_console: bool = True,
    log_type: str = "plain",
) -> logging.Logger:

    level_map = {
        "trace": logging.DEBUG,
        "debug": logging.DEBUG,
        "info": logging.INFO,
        "data": logging.WARNING,
    }

    level = level_map.get(log_level.lower(), logging.INFO)

    logger = logging.getLogger("snaffler")
    logger.setLevel(logging.DEBUG)
    # Close existing handlers before removing them to avoid file descriptor leaks
    for h in logger.handlers[:]:
        try:
            h.close()
        except Exception:
            pass
    logger.handlers.clear()

    if log_to_console:
        ch = logging.StreamHandler(sys.stdout)
        ch.setLevel(level)
        ch.setFormatter(SnafflerFormatter(logger))
        logger.addHandler(ch)

    if log_to_file and log_file_path:
        Path(log_file_path).parent.mkdir(parents=True, exist_ok=True)

        if log_type == "tsv":
            tsv_path = Path(log_file_path)
            if not tsv_path.exists() or tsv_path.stat().st_size == 0:
                with open(log_file_path, "w", encoding="utf-8") as f:
                    f.write(
                        "timestamp\ttriage\trule_name\tfile_path\tsize\tmtime\tctime\tatime\tfinding_id\tmatch_context\n"
                    )

            fh = logging.FileHandler(log_file_path, mode="a", encoding="utf-8", errors="replace")
            fh.setLevel(logging.DEBUG)
            fh.addFilter(FindingsOnlyFilter())
            fh.setFormatter(SnafflerTSVFormatter())
        else:
            fh = logging.FileHandler(log_file_path, mode="a", encoding="utf-8", errors="replace")

            if log_level == "data":
                fh.setLevel(logging.DEBUG)
                fh.addFilter(FindingsOnlyFilter())
            else:
                fh.setLevel(level)

            if log_type == "json":
                fh.setFormatter(SnafflerJSONFormatter())
            else:
                fh.setFormatter(SnafflerFormatter(logger))

        logger.addHandler(fh)

    return logger


def _make_finding_id(file_path: str, rule_name: str) -> str:
    h = hashlib.sha1()
    h.update(f"{file_path}:{rule_name}".encode())
    return h.hexdigest()


def log_file_result(
    logger: logging.Logger,
    file_path: str,
    triage: str,
    rule_name: str,
    match: str | None = None,
    context: str | None = None,
    size: int | None = None,
    modified: str | None = None,
    suppress_log: bool = False,
    created: str | None = None,
    accessed: str | None = None,
) -> None:

    use_colors = not NO_COLOR and sys.stdout.isatty() and not _logger_has_file_handler(logger)

    triage_colors = {
        "Black": Colors.BLACK + Colors.BOLD,
        "Red": Colors.RED + Colors.BOLD,
        "Yellow": Colors.YELLOW + Colors.BOLD,
        "Green": Colors.GREEN,
        "Gray": Colors.GRAY,
    }

    color = triage_colors.get(triage, "") if use_colors else ""
    reset = Colors.RESET if use_colors else ""
    bold = Colors.BOLD if use_colors else ""

    parts = [f"{color}[{triage}]{reset}", f"[{rule_name}]"]

    if size is not None:
        parts.append(f"[{format_size(size)}]")
    if modified:
        parts.append(f"[mtime:{modified}]")
    if created:
        parts.append(f"[ctime:{created}]")
    if accessed:
        parts.append(f"[atime:{accessed}]")

    parts.append(f"{bold}{file_path}{reset}")

    if match:
        parts.append(f"Match: {match}")
    if context:
        ctx_display = context[:200] + ("..." if len(context) > 200 else "")
        parts.append(f"Context: {ctx_display}")

    message = " ".join(parts)

    extra: dict[str, Any] = {
        "file_path": file_path,
        "triage": triage,
        "rule_name": rule_name,
        "finding_id": _make_finding_id(file_path, rule_name),
        "is_data": True,
    }

    if match:
        extra["match"] = match
    if context:
        extra["match_context"] = context
    if size is not None:
        extra["size"] = size
    if modified:
        extra["mtime"] = modified
    if created:
        extra["ctime"] = created
    if accessed:
        extra["atime"] = accessed

    if not suppress_log:
        logger.warning(message, extra=extra)

        if _finding_store is not None:
            try:
                _finding_store(
                    finding_id=extra["finding_id"],
                    file_path=file_path,
                    triage=triage,
                    rule_name=rule_name,
                    match_text=match,
                    context=context,
                    size=size,
                    mtime=modified,
                    ctime=created,
                    atime=accessed,
                )
            except Exception as e:
                global _finding_store_warned
                if not _finding_store_warned:
                    logger.warning(f"Finding store write failed (will suppress repeats): {e}")
                    _finding_store_warned = True


def print_completion_stats(start_time: datetime | None, progress: Any = None) -> None:
    if not start_time:
        return

    logger = logging.getLogger("snaffler")
    end_time = datetime.now()
    duration = end_time - start_time

    seconds = int(duration.total_seconds())
    h, r = divmod(seconds, 3600)
    m, s = divmod(r, 60)

    logger.info("-" * 60)
    logger.info(f"Started:  {start_time:%Y-%m-%d %H:%M:%S}")
    logger.info(f"Finished: {end_time:%Y-%m-%d %H:%M:%S}")
    logger.info(f"Duration: {h}h {m}m {s}s" if h else f"Duration: {m}m {s}s" if m else f"Duration: {s}s")
    if progress:
        parts = []
        if progress.computers_total:
            parts.append(f"Computers: {progress.computers_done}/{progress.computers_total}")
        if progress.shares_found:
            parts.append(f"Shares: {progress.shares_found}")
        if progress.files_total:
            parts.append(f"Files scanned: {progress.files_scanned}/{progress.files_total}")
        if progress.files_matched:
            parts.append(f"Matched: {progress.files_matched}")
        if parts:
            logger.info(" | ".join(parts))
        sev = progress._format_severity()
        if sev:
            logger.info(f"Findings: {sev}")
    logger.info("-" * 60)


def format_size(size_bytes: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size_bytes < 1024:
            return f"{size_bytes:.1f}{unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f}PB"
