#!/usr/bin/env python3
"""Deploy Capstone Snort rules to the pfSense inline Snort instance over SSH.

Rules live in a managed block of the instance's ``custom.rules``::

    # BEGIN CAPSTONE MANAGED
    drop tcp any any -> any 5021 (...)
    # END CAPSTONE MANAGED

Lines outside the block are never touched. A deploy:

1. reads the current file and merges the new rules into the block;
2. uploads the candidate and installs it (keeping a ``.bak``);
3. validates the whole configuration with ``snort -T``; on failure the backup
   is restored and Snort is NOT reloaded, so the running instance keeps its
   last good rules;
4. sends SIGHUP so the running Snort loads the new rules.

After a successful deploy the installed ``custom.rules`` is also saved into
the instance's ``customrules`` field in ``/conf/config.xml`` (``write_config``),
so the rules appear in the web UI (Services > Snort > WAN Rules >
custom.rules) and survive Snort restarts/resyncs, which regenerate
``custom.rules`` from the saved configuration.

CLI (for checking/cleaning up during a demo)::

    python3 pfsense_deployer.py --show
    python3 pfsense_deployer.py --alerts
    python3 pfsense_deployer.py --remove 1125968
    python3 pfsense_deployer.py --clear
    python3 pfsense_deployer.py --sync-config
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
import shlex
import subprocess
import threading
from pathlib import Path
from typing import Iterable, List, Optional

LOG = logging.getLogger("pfsense_deployer")

BEGIN = "# BEGIN CAPSTONE MANAGED"
END = "# END CAPSTONE MANAGED"


def managed_rules(text: str) -> List[str]:
    """Rules currently inside the managed block."""
    rules, inside = [], False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == BEGIN:
            inside = True
        elif stripped == END:
            inside = False
        elif inside and stripped and not stripped.startswith("#"):
            rules.append(stripped)
    return rules


def _sid(rule: str) -> Optional[str]:
    match = re.search(r"\bsid:\s*(\d+)\s*;", rule)
    return match.group(1) if match else None


def merge_managed_block(text: str, rules: Iterable[str], replace: bool = False) -> str:
    """Return ``text`` with ``rules`` merged into (or replacing) the managed block."""
    new_rules = [r.strip() for r in rules if r.strip()]
    for rule in new_rules:
        if "\n" in rule or not rule.startswith(("alert ", "drop ", "pass ", "reject ")):
            raise ValueError(f"Refusing malformed rule: {rule!r}")
    existing = [] if replace else managed_rules(text)
    # A regenerated rule (same sid, new text) replaces the old one: Snort
    # rejects duplicate sids.
    new_sids = {_sid(rule) for rule in new_rules} - {None}
    existing = [rule for rule in existing if _sid(rule) not in new_sids]
    merged = list(dict.fromkeys(existing + new_rules))
    block = [BEGIN, *merged, END]

    outside, inside = [], False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == BEGIN:
            inside = True
            continue
        if stripped == END:
            inside = False
            continue
        if not inside:
            outside.append(line)
    while outside and not outside[-1].strip():
        outside.pop()
    return "\n".join([*outside, *block]) + "\n"


def expand_user_path(path: str) -> str:
    """Expand ``~`` against the invoking user's home, even under ``sudo``.

    The sniffer pipeline needs root for packet capture, but the pfSense SSH
    key and known_hosts belong to the normal user. Plain ``expanduser`` would
    resolve ``~`` to ``/root`` under sudo.
    """
    sudo_user = os.environ.get("SUDO_USER")
    if path.startswith("~") and os.geteuid() == 0 and sudo_user and sudo_user != "root":
        path = "~" + sudo_user + path[1:] if path == "~" or path.startswith("~/") else path
    return str(Path(path).expanduser())


class PfSenseDeployer:
    """SSH deployer for one pfSense Snort instance."""

    def __init__(self, host: str, user: str, key: Optional[str], instance: str,
                 port: int = 22, known_hosts: Optional[str] = None, timeout: float = 60.0):
        self.host, self.user, self.port = host, user, port
        self.key = expand_user_path(key) if key else None
        self.known_hosts = expand_user_path(known_hosts) if known_hosts else None
        self.instance = instance  # e.g. "snort_23719_em0"
        self.timeout = timeout
        self._lock = threading.Lock()

    @classmethod
    def from_config(cls, path: str, instance: str) -> "PfSenseDeployer":
        with open(path, encoding="utf-8") as handle:
            cfg = json.load(handle)
        return cls(cfg["host"], cfg.get("user", "admin"), cfg.get("key"), instance,
                   port=int(cfg.get("port", 22)), known_hosts=cfg.get("known_hosts"))

    @property
    def instance_dir(self) -> str:
        return f"/usr/local/etc/snort/{self.instance}"

    @property
    def rules_path(self) -> str:
        return f"{self.instance_dir}/rules/custom.rules"

    @property
    def pid_file(self) -> str:
        # snort_<id>_<iface> -> /var/run/snort_<id>.pid (pfSense naming)
        uuid = self.instance.split("_")[1]
        return f"/var/run/snort_{uuid}.pid"

    @property
    def alert_log(self) -> str:
        parts = self.instance.split("_")  # snort, 23719, em0
        return f"/var/log/snort/snort_{parts[2]}{parts[1]}/alert"

    def _ssh(self, remote_command: str, stdin: Optional[str] = None) -> str:
        cmd = ["ssh", "-p", str(self.port), "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
        if self.key:
            cmd += ["-i", self.key]
        if self.known_hosts:
            cmd += ["-o", f"UserKnownHostsFile={self.known_hosts}"]
        cmd += [f"{self.user}@{self.host}", remote_command]
        done = subprocess.run(cmd, input=stdin, text=True, capture_output=True,
                              timeout=self.timeout)
        if done.returncode != 0:
            raise RuntimeError(f"pfSense command failed ({done.returncode}): "
                               f"{(done.stderr or done.stdout).strip()[-400:]}")
        return done.stdout

    def read_rules_file(self) -> str:
        return self._ssh(f"cat {shlex.quote(self.rules_path)}")

    def deploy(self, rules: Iterable[str], replace: bool = False) -> List[str]:
        """Merge ``rules`` into the managed block, validate, reload. Returns the block."""
        with self._lock:
            current = self.read_rules_file()
            candidate = merge_managed_block(current, rules, replace=replace)
            if candidate == current:
                return managed_rules(current)
            q = shlex.quote
            tmp = "/tmp/capstone-custom.rules"
            script = (
                f"set -e; cat > {tmp}; "
                f"cp {q(self.rules_path)} {q(self.rules_path)}.bak; "
                f"install -m 0644 {tmp} {q(self.rules_path)}; rm -f {tmp}; "
                f"mkdir -p /tmp/capstone-snort-test; "
                f"if ! /usr/local/bin/snort -T -q -c {q(self.instance_dir)}/snort.conf "
                f"-l /tmp/capstone-snort-test -i {q(self.instance.split('_')[2])} "
                f">/tmp/capstone-snort-test/out.txt 2>&1; then "
                f"cp {q(self.rules_path)}.bak {q(self.rules_path)}; "
                f"echo VALIDATION_FAILED; tail -5 /tmp/capstone-snort-test/out.txt; exit 3; fi; "
                f"kill -HUP $(cat {q(self.pid_file)}); echo DEPLOYED"
            )
            output = self._ssh(f"sh -c {q(script)}", stdin=candidate)
            if "DEPLOYED" not in output:
                raise RuntimeError(f"Unexpected pfSense deploy output: {output.strip()}")
            # The running Snort now enforces the rules. Also store them in the
            # pfSense configuration so the web UI shows them and a Snort
            # restart/resync regenerates custom.rules with them.
            try:
                self._persist_to_config()
                self.last_persist_error = None
            except Exception as exc:
                self.last_persist_error = str(exc)
                LOG.warning("Rules active but not saved to pfSense config: %s", exc)
            return managed_rules(candidate)

    last_persist_error: Optional[str] = None

    def _persist_to_config(self) -> None:
        """Copy the installed custom.rules into this instance's ``customrules``
        field in /conf/config.xml (what Services > Snort > WAN Rules shows)."""
        uuid = self.instance.split("_")[1]
        if not uuid.isdigit():
            raise ValueError(f"unexpected instance name {self.instance!r}")
        php = (
            '<?php\n'
            'require_once("config.inc");\n'
            f'$rules = file_get_contents({json.dumps(self.rules_path)});\n'
            'if ($rules === false) { echo "NO_RULES_FILE"; exit(3); }\n'
            '$found = false;\n'
            'foreach (config_get_path("installedpackages/snortglobal/rule", []) as $i => $r) {\n'
            f'  if (($r["uuid"] ?? "") === "{uuid}") {{\n'
            '    config_set_path("installedpackages/snortglobal/rule/$i/customrules",'
            ' base64_encode($rules));\n'
            '    $found = true;\n'
            '  }\n'
            '}\n'
            f'if (!$found) {{ echo "NO_INSTANCE"; exit(4); }}\n'
            'write_config("Capstone: sync deployed Snort custom.rules");\n'
            'echo "PERSISTED";\n'
        )
        output = self._ssh("php", stdin=php)
        if "PERSISTED" not in output:
            raise RuntimeError(f"config update failed: {output.strip()[-200:]}")

    def remove(self, sids: Iterable[int]) -> List[str]:
        """Remove managed rules with these sids, validate, reload. Returns the block."""
        wanted = {f"sid:{int(sid)};" for sid in sids}
        current = managed_rules(self.read_rules_file())
        keep = [rule for rule in current if not any(tag in rule.replace(" ", "") for tag in wanted)]
        return self.deploy(keep, replace=True)

    def alerts(self, lines: int = 20) -> str:
        return self._ssh(f"tail -n {int(lines)} {shlex.quote(self.alert_log)} 2>/dev/null || true")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", default="pfsense-deployment.json")
    parser.add_argument("--instance", default="snort_23719_em0",
                        help="Snort instance directory under /usr/local/etc/snort")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--show", action="store_true", help="Print the managed rules on pfSense")
    action.add_argument("--alerts", action="store_true", help="Print the latest Snort alerts")
    action.add_argument("--clear", action="store_true",
                        help="Empty the managed block (validates, then reloads Snort)")
    action.add_argument("--remove", type=int, nargs="+", metavar="SID",
                        help="Remove the managed rule(s) with these sids (validates, reloads)")
    action.add_argument("--deploy", type=Path, help="Merge rules from this file and reload")
    action.add_argument("--sync-config", action="store_true",
                        help="Save the active custom.rules into the pfSense config "
                             "(shows them in the web UI, survives Snort restarts)")
    args = parser.parse_args()

    deployer = PfSenseDeployer.from_config(args.config, args.instance)
    if args.show:
        rules = managed_rules(deployer.read_rules_file())
        print(f"{deployer.host}:{deployer.rules_path} — {len(rules)} Capstone rule(s)")
        for rule in rules:
            print("  " + rule)
    elif args.alerts:
        print(deployer.alerts() or "(no alerts)")
    elif args.remove:
        block = deployer.remove(args.remove)
        print(f"Removed sid(s) {args.remove}; managed block now has {len(block)} rule(s)")
    elif args.sync_config:
        deployer._persist_to_config()
        print("custom.rules saved to pfSense config (Services > Snort > WAN Rules > custom.rules)")
    elif args.clear:
        deployer.deploy([], replace=True)
        print("Managed block cleared; Snort reloaded")
    else:
        rules = [line for line in args.deploy.read_text(encoding="utf-8").splitlines()
                 if line.strip() and not line.startswith("#")]
        block = deployer.deploy(rules)
        print(f"Deployed; managed block now has {len(block)} rule(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
