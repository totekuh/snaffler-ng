#!/usr/bin/env python3
"""Provision bulk computer objects in Samba AD for stress testing.

Called inside the DC container after domain is up.

Environment:
    STRESS_REAL_HOSTS  — comma-separated IPs of real file servers
    STRESS_FAKE_COUNT  — number of fake (unreachable) computer objects (default: 90)
    STRESS_FAKE_SUBNET — /24 prefix for fake IPs (default: 10.99.99)
    ADMIN_PASS         — domain admin password
    REALM              — AD realm (e.g. TESTLAB.LOCAL)
"""

import os
import subprocess
import sys

REAL_HOSTS = os.environ.get("STRESS_REAL_HOSTS", "")
FAKE_COUNT = int(os.environ.get("STRESS_FAKE_COUNT", "90"))
FAKE_SUBNET = os.environ.get("STRESS_FAKE_SUBNET", "10.99.99")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "Passw0rd!Testing")
REALM = os.environ.get("REALM", "TESTLAB.LOCAL")

DOMAIN = REALM.lower()
BASE_DN = ",".join(f"DC={part}" for part in DOMAIN.split("."))
SAM_DB = "/var/lib/samba/private/sam.ldb"
ADMIN_CRED = f"Administrator%{ADMIN_PASS}"


def run(cmd: list[str], check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def create_computer(name: str, ip: str) -> None:
    fqdn = f"{name.lower()}.{DOMAIN}"

    run(["samba-tool", "computer", "create", name])

    # Set dNSHostName so snaffler LDAP discovery finds this computer
    ldif = (
        f"dn: CN={name},CN=Computers,{BASE_DN}\n"
        f"changetype: modify\n"
        f"replace: dNSHostName\n"
        f"dNSHostName: {fqdn}\n"
    )
    proc = subprocess.run(
        ["ldbmodify", "-H", SAM_DB],
        input=ldif, capture_output=True, text=True,
    )
    if proc.returncode != 0 and "already exists" not in (proc.stderr or ""):
        print(f"  ldbmodify warning for {name}: {proc.stderr.strip()}", file=sys.stderr)

    # DNS A record so hostname resolves to the IP
    run(["samba-tool", "dns", "add", "localhost", DOMAIN,
         name.lower(), "A", ip, "-U", ADMIN_CRED])


def main() -> None:
    hosts = [h.strip() for h in REAL_HOSTS.split(",") if h.strip()]

    print(f"[provision] Creating {len(hosts)} real computer objects")
    for i, ip in enumerate(hosts, 1):
        name = f"STRESS-FS-{i:02d}"
        create_computer(name, ip)
        print(f"[provision]   {name} -> {ip}")

    print(f"[provision] Creating {FAKE_COUNT} fake computers ({FAKE_SUBNET}.0/24)")
    for j in range(1, FAKE_COUNT + 1):
        name = f"FAKE-PC-{j:03d}"
        ip = f"{FAKE_SUBNET}.{j % 254 + 1}"
        create_computer(name, ip)

    # Verify count
    result = run(["ldbsearch", "-H", SAM_DB,
                  "-b", f"CN=Computers,{BASE_DN}",
                  "(dNSHostName=*)", "dNSHostName"])
    count = result.stdout.count("dNSHostName:")
    print(f"[provision] Done. Computers with dNSHostName: {count}")


if __name__ == "__main__":
    main()
