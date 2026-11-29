"""
SMB-based directory tree walking using impacket SMBConnection.
"""

import logging
import threading
from collections.abc import Callable
from concurrent.futures import CancelledError
from typing import Any

from impacket.smbconnection import SessionError

from snaffler.config.configuration import SnafflerConfiguration
from snaffler.discovery.sccm import is_contentlib_dir, walk_contentlib
from snaffler.discovery.tree import TreeWalker
from snaffler.transport.smb import SMBTransport
from snaffler.utils.connection_cache import ThreadLocalConnectionCache, default_max_size
from snaffler.utils.fatal import check_fatal_os_error

logger = logging.getLogger("snaffler")


class SMBTreeWalker(TreeWalker):
    def __init__(self, cfg: SnafflerConfiguration):
        super().__init__(
            dir_rules=cfg.rules.directory,
            exclude_unc=cfg.targets.exclude_unc,
        )
        self.smb_transport = SMBTransport(cfg)
        self._cache = ThreadLocalConnectionCache(
            connect_fn=lambda server: self.smb_transport.connect(server),
            health_check_fn=lambda smb: smb.getServerName(),
            disconnect_fn=lambda smb: smb.close(),
            cache_attr="connections",
            max_size=default_max_size(cfg.advanced.tree_threads),
        )

    def close(self) -> None:
        """Close all cached SMB connections across all threads."""
        self._cache.close_all()

    @staticmethod
    def _parse_unc(unc_path: str) -> tuple[str, str, str] | None:
        """Parse UNC path into (server, share, path) or None on invalid input."""
        normalized = unc_path.replace("\\", "/")
        parts = [p for p in normalized.split("/") if p]

        if len(parts) < 2:
            return None

        server = parts[0]
        share = parts[1]
        path = "/" + "/".join(parts[2:]) if len(parts) > 2 else "/"
        return server, share, path

    def walk_directory(
        self,
        unc_path: str,
        on_file: Callable[..., object] | None = None,
        on_dir: Callable[[str], object] | None = None,
        cancel: threading.Event | None = None,
    ) -> list[str]:
        """Walk a single directory (non-recursive) and return subdirectory UNC paths.

        Args:
            unc_path: Full UNC path to the directory (e.g. //HOST/SHARE/subdir)
            on_file: callable(unc_path, size, mtime_epoch) -- called for each file
            on_dir: callable(unc_path) -- called for each subdirectory
            cancel: optional threading.Event -- checked before listing

        Returns:
            List of subdirectory UNC paths discovered.
        """
        parsed = self._parse_unc(unc_path)
        if parsed is None:
            logger.error(f"Invalid UNC path: {unc_path}; example: //10.10.10.10/SHARE$")
            return []

        server, share, path = parsed
        try:
            smb = self._cache.get(server)
            if path == "/" and is_contentlib_dir(share):
                walk_contentlib(smb, server, share, "", on_file)
                return []
            subdir_paths = self._list_directory(
                smb,
                server,
                share,
                path,
                on_file,
                on_dir,
                cancel,
            )
            # Convert relative paths to full UNC paths
            return [f"//{server}/{share}{p}" for p in subdir_paths]
        except SessionError as e:
            # SMB-level error (ACCESS_DENIED, etc.) — connection is still valid,
            # don't invalidate it.  Re-raise so the caller can track the failure.
            logger.debug(f"Cannot list {unc_path}: {e}")
            raise
        except Exception as e:
            check_fatal_os_error(e)
            self._cache.invalidate(server)
            logger.debug(f"Error walking directory {unc_path}: {e}")
            raise

    def _list_directory(
        self,
        smb: Any,
        server: str,
        share: str,
        path: str,
        on_file: Callable[..., object] | None,
        on_dir: Callable[[str], object] | None,
        cancel: threading.Event | None = None,
    ) -> list[str]:
        """List one directory: call on_file for files, on_dir for subdirs.

        Returns list of relative subdirectory paths within the share
        (e.g. ['/subdir1', '/subdir2']). Does NOT recurse.
        """
        if cancel and cancel.is_set():
            raise CancelledError("walk cancelled")

        if not path.endswith("/"):
            path += "/"

        unc_dir = f"//{server}/{share}{path}"
        logger.debug(f"Walking directory: {unc_dir}")

        subdir_paths = []
        entries = smb.listPath(share, path + "*")

        for entry in entries:
            name = entry.get_longname()
            if name in (".", ".."):
                continue

            entry_path = path + name
            unc_full = f"//{server}/{share}{entry_path}"

            if entry.is_directory():
                if not self._should_scan_directory(unc_full):
                    continue
                if is_contentlib_dir(name):
                    walk_contentlib(smb, server, share, entry_path, on_file)
                    continue
                subdir_paths.append(entry_path)
                if on_dir:
                    on_dir(unc_full)
            else:
                try:
                    size = entry.get_filesize()
                except Exception:
                    size = 0
                try:
                    mtime = entry.get_mtime_epoch()
                except Exception:
                    mtime = 0.0
                try:
                    ctime = entry.get_ctime_epoch()
                except Exception:
                    ctime = 0.0
                try:
                    atime = entry.get_atime_epoch()
                except Exception:
                    atime = 0.0
                if on_file:
                    on_file(unc_full, size, mtime, ctime, atime)

        return subdir_paths
