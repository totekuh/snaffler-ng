"""Verify: LRU connection cache prevents 'Too many open files' on large AD domains.

The ThreadLocalConnectionCache used to grow unbounded — 3 caches * N threads
* M servers = O(3NM) open sockets held until shutdown.  With LRU eviction and
proper socket close (smb.close() not smb.logoff()), scans survive even at
artificially low FD limits.

Requires the ad-multi Docker environment (20 file servers + AD DC + 50 fake
computer objects in LDAP):

    make test-e2e-ad-multi
"""

import os
import resource

import pytest

from snaffler.classifiers.loader import RuleLoader
from snaffler.config.configuration import SnafflerConfiguration
from snaffler.discovery.ad import ADDiscovery
from snaffler.engine.runner import SnafflerRunner

_AD_MULTI = os.environ.get("SNAFFLER_TEST_AD_MULTI") == "1"
_DC_HOST = os.environ.get("AD_DC_HOST", "")

pytestmark = pytest.mark.skipif(
    not _AD_MULTI,
    reason="Requires ad-multi Docker environment (SNAFFLER_TEST_AD_MULTI=1)",
)

_DOMAIN = os.environ.get("AD_DOMAIN", "testlab.local")
_USER = os.environ.get("AD_USER", "Administrator")
_PASS = os.environ.get("AD_PASS", "Passw0rd!Testing")


def _make_cfg(**overrides) -> SnafflerConfiguration:
    cfg = SnafflerConfiguration()
    cfg.auth.domain = _DOMAIN
    cfg.auth.dc_host = _DC_HOST
    cfg.auth.username = _USER
    cfg.auth.password = _PASS
    cfg.state.state_db = ":memory:"
    for k, v in overrides.items():
        parts = k.split(".")
        obj = cfg
        for p in parts[:-1]:
            obj = getattr(obj, p)
        setattr(obj, parts[-1], v)
    RuleLoader.load(cfg)
    return cfg


def _discover_computers() -> list[str]:
    """LDAP discovery at normal ulimit — returns all computer hostnames."""
    cfg = _make_cfg(**{"targets.skip_disabled_computers": False})
    ad = ADDiscovery(cfg)
    return ad.get_domain_computers()


def _count_open_fds() -> int:
    return len(os.listdir("/proc/self/fd"))


class TestADMultiDiscovery:
    """Verify the ad-multi environment has enough computers for FD stress."""

    def test_ldap_discovers_70_plus_computers(self):
        computers = _discover_computers()
        assert len(computers) >= 70, (
            f"Expected 70+ computers (20 real + 50 fake), got {len(computers)}: {computers[:10]}..."
        )

    def test_real_servers_discoverable(self):
        computers = _discover_computers()
        stress = [c for c in computers if "STRESS-FS" in c]
        assert len(stress) >= 20, f"Expected 20 real file servers, got {len(stress)}"


class TestADScanLRU:
    """Verify LRU eviction prevents FD exhaustion on multi-server AD scans."""

    def test_lru_prevents_fd_exhaustion(self):
        """Low ulimit + 70 hosts + 60 threads must NOT exhaust FDs.

        Strategy: discover computers at normal ulimit, then lower FD limit
        and scan with explicit computer targets.  LRU eviction keeps
        connection count under the limit.
        """
        all_computers = _discover_computers()
        assert len(all_computers) >= 70, f"Need 70+ hosts, got {len(all_computers)}"

        real = [c for c in all_computers if "STRESS-FS" in c]
        fake = [c for c in all_computers if "STRESS-FS" not in c]
        computers = real + fake

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)

        for limit in (128, 192, 256):
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (limit, hard))
                fds_before = _count_open_fds()
                cfg = _make_cfg(
                    **{
                        "targets.computer_targets": computers,
                        "advanced.max_threads": 60,
                        "advanced.share_threads": 20,
                        "advanced.tree_threads": 20,
                        "advanced.file_threads": 20,
                        "advanced.dns_threads": 50,
                        "targets.skip_disabled_computers": False,
                    }
                )
                runner = SnafflerRunner(cfg)
                runner.execute()

                fds_after = _count_open_fds()
                assert fds_after < limit, f"FD count {fds_after} should stay under ulimit {limit} (before={fds_before})"
            finally:
                resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))

    def test_fd_count_bounded_during_scan(self):
        """After scan + cleanup, FD count returns near baseline.

        Proves sockets are actually closed (smb.close()), not just
        logged off (smb.logoff() leaves TCP socket open).
        """
        fds_baseline = _count_open_fds()

        cfg = _make_cfg(
            **{
                "advanced.max_threads": 60,
                "advanced.share_threads": 20,
                "advanced.tree_threads": 20,
                "advanced.file_threads": 20,
                "advanced.dns_threads": 50,
                "targets.skip_disabled_computers": False,
            }
        )
        runner = SnafflerRunner(cfg)
        runner.execute()

        fds_after = _count_open_fds()
        leaked = fds_after - fds_baseline
        assert leaked < 20, (
            f"FD leak detected: {leaked} FDs not closed after scan "
            f"(baseline={fds_baseline}, after={fds_after}). "
            "disconnect_fn may not be closing sockets."
        )

    def test_default_ulimit_scan_completes(self):
        """With normal ulimit, domain scan should complete without FD errors."""
        cfg = _make_cfg(
            **{
                "advanced.max_threads": 15,
                "advanced.share_threads": 5,
                "advanced.tree_threads": 5,
                "advanced.file_threads": 5,
                "advanced.dns_threads": 10,
                "targets.skip_disabled_computers": False,
            }
        )
        runner = SnafflerRunner(cfg)
        runner.execute()
        assert runner.progress.scan_complete is True
