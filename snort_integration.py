"""Translate detected network signatures into Snort custom rules.

The project deliberately keeps rule generation separate from pfSense's GUI
state.  The generated file can be reviewed/imported as ``custom.rules``.  An
optional, explicitly configured command may reload a local Snort installation
after the file is written.
"""

from __future__ import annotations

import ipaddress
import hashlib
import os
import shlex
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional


class SnortRuleManager:
    """Generate and persist conservative rules from network signatures."""

    def __init__(
        self,
        rules_path: str = "snort_custom.rules",
        blocking: bool = False,
        expiration_seconds: int = 300,
        apply_command: Optional[str] = None,
        allow_ip_fallback: bool = False,
    ) -> None:
        self.rules_path = Path(rules_path).expanduser()
        self.blocking = blocking
        self.expiration_seconds = expiration_seconds
        self.apply_command = apply_command
        self.deployer = None
        # IP-only blocking is disabled by default to avoid false positives.
        self.allow_ip_fallback = allow_ip_fallback
        self._rules: Dict[str, str] = {}
        self._rule_expiry: Dict[str, datetime] = {}

    @staticmethod
    def _ip(value: str) -> str:
        """Validate an IPv4/IPv6 address before placing it in a rule."""
        return str(ipaddress.ip_address(value))

    @staticmethod
    def _ports(signature: Dict) -> Iterable[int]:
        for value in signature.get("ports", []):
            try:
                port = int(value)
            except (TypeError, ValueError):
                continue
            if 1 <= port <= 65535:
                yield port

    # Only these commands may become line-protocol rules; anything else would
    # need escaping/review before it is placed in a Snort pcre.
    # ``PUMP ON`` must not also match a timed ``PUMP ON <seconds>``.
    LINE_COMMAND_PATTERNS = {
        "PUMP ON": r"PUMP\s+ON(?!\s*\d)",
        "PUMP OFF": r"PUMP\s+OFF(?!\s*\d)",
    }
    # Commands that may carry a duration: run time (``PUMP ON 60``) or
    # hold-off time (``PUMP OFF 600``).
    TIMED_LINE_COMMANDS = {"PUMP ON": r"PUMP\s+ON\s+0*", "PUMP OFF": r"PUMP\s+OFF\s+0*"}
    MAX_DURATION_S = 3600
    # Standard Snort classification (classification.config) and priority:
    # an unauthorised write to a process actuator is an admin-level attempt.
    RULE_CLASS = "classtype:attempted-admin; priority:1;"

    @staticmethod
    def integer_at_least_regex(minimum: int) -> str:
        """Regex matching decimal integers >= ``minimum`` (no leading zeros).

        Used so a rule generated from ``PUMP ON 60`` also matches longer runs
        (``PUMP ON 61``, ``PUMP ON 600``) but not shorter, normal ones.
        """
        if minimum < 1:
            return r"\d+"
        digits = str(minimum)
        width = len(digits)
        options = [rf"[1-9]\d{{{width},}}"]  # more digits
        for i, ch in enumerate(digits):
            d = int(ch)
            if d == 9:
                continue
            low = d + 1
            rest = width - i - 1
            options.append(digits[:i] + (f"[{low}-9]" if low < 9 else "9")
                           + (rf"\d{{{rest}}}" if rest else ""))
        options.append(digits)  # exactly the minimum
        return "(?:" + "|".join(options) + r")(?!\d)"

    def _line_command_rule(self, command: Dict) -> Optional[str]:
        text = str(command.get("command", "")).strip().upper()
        text = " ".join(text.split())
        try:
            port = int(command.get("dst_port"))
        except (TypeError, ValueError):
            return None
        if not 1 <= port <= 65535:
            return None
        duration = command.get("duration_s")
        if duration is not None:
            prefix = self.TIMED_LINE_COMMANDS.get(text)
            try:
                duration = int(duration)
            except (TypeError, ValueError):
                return None
            if prefix is None or not 1 <= duration <= self.MAX_DURATION_S:
                return None
            pattern = prefix + self.integer_at_least_regex(duration)
            label = f"{text} >= {duration}s"
            identity = f"LINE_CMD_{text}_MIN{duration}_PORT{port}".encode()
        else:
            pattern = self.LINE_COMMAND_PATTERNS.get(text)
            if pattern is None:
                return None
            label = text
            identity = f"LINE_CMD_{text}_PORT{port}".encode()
        sid = 1000000 + (int(hashlib.sha256(identity).hexdigest()[:8], 16) % 899999)
        action = "drop" if self.blocking else "alert"
        first_word = text.split()[0]
        # content: fast-pattern prefilter; pcre: tolerate case/whitespace
        # variations of the same command.
        return (
            f'{action} tcp any any -> any {port} (msg:"Capstone DT command {label}"; '
            f'flow:to_server,established; content:"{first_word}"; nocase; '
            f'pcre:"/{pattern}/i"; {self.RULE_CLASS} sid:{sid}; rev:1;)'
        )

    # FC16 rules cover a multi-register write whose block puts the target
    # register at position 0..FC16_SLOTS-1 (one rule per position).
    FC16_SLOTS = 8

    def _modbus_write_rules(self, register: int, value: int) -> List[str]:
        """Rules for writing ``value`` to ``register`` via FC06 and FC16.

        Offsets are absolute in the TCP payload: MBAP header 0-6, function
        code 7, start register 8-9, quantity 10-11, byte count 12, register
        values from 13 (two bytes each).
        """
        action = "drop" if self.blocking else "alert"
        val_hex = " ".join(f"{b:02X}" for b in value.to_bytes(2, "big"))

        def sid_for(identity: str) -> int:
            return 1000000 + (int(hashlib.sha256(identity.encode()).hexdigest()[:8], 16) % 899999)

        fc06 = " ".join(f"{b:02X}" for b in bytes([6]) + register.to_bytes(2, "big")
                        + value.to_bytes(2, "big"))
        rules = [
            f'{action} tcp any any -> any 5020 (msg:"Capstone Modbus write register {register} '
            f'value {value}"; flow:to_server,established; content:"|{fc06}|"; offset:7; '
            f'depth:5; {self.RULE_CLASS} sid:{sid_for(f"MODBUS_FC6_REG{register}_VAL{value}")}; '
            f'rev:1;)'
        ]
        for slot in range(min(self.FC16_SLOTS, register + 1)):
            start = register - slot
            head = " ".join(f"{b:02X}" for b in bytes([16]) + start.to_bytes(2, "big"))
            # quantity > slot, and the value at that slot equals ``value``.
            rules.append(
                f'{action} tcp any any -> any 5020 (msg:"Capstone Modbus write-multiple register '
                f'{register} value {value} slot {slot}"; flow:to_server,established; '
                f'content:"|{head}|"; offset:7; depth:3; byte_test:2,>,{slot},10; '
                f'content:"|{val_hex}|"; offset:{13 + 2 * slot}; depth:2; {self.RULE_CLASS} '
                f'sid:{sid_for(f"MODBUS_FC16_REG{register}_VAL{value}_SLOT{slot}")}; rev:1;)'
            )
        return rules

    def rules_from_signature(self, signature: Dict) -> List[str]:
        """Return Snort rules for concrete source/destination/port tuples.

        A signature containing no concrete network indicators produces no
        packet rule; sensor-only statistical signatures must remain in the ML
        pipeline rather than becoming an unsafe catch-all rule.
        """
        # Prefer command-level Modbus signatures.  These match the protocol
        # payload and deliberately do not include a source IP.
        command_rules: List[str] = []
        for command in signature.get("modbus_commands", []):
            try:
                function = int(command["function"])
                register = int(command["register"])
                value = int(command["value"])
            except (KeyError, TypeError, ValueError):
                continue
            if not (0 <= function <= 255 and 0 <= register <= 65535 and 0 <= value <= 65535):
                continue
            # FC06 (Write Single Register) or FC16 (Write Multiple Registers)
            # writing one register: the same write in either encoding gets a
            # rule, so switching function code does not evade the block.
            if function not in (6, 16):
                continue
            command_rules.extend(self._modbus_write_rules(register, value))
        # Line-protocol commands (e.g. "PUMP ON" sent over TCP to the Digital
        # Twin command gateway). Like the Modbus rules they match the command
        # payload and destination port, never a source IP.
        for command in signature.get("line_commands", []):
            rule = self._line_command_rule(command)
            if rule:
                command_rules.append(rule)
        if command_rules:
            for rule in command_rules:
                self._rules[rule] = rule
                self._rule_expiry[rule] = datetime.now(timezone.utc) + timedelta(seconds=self.expiration_seconds)
            return command_rules

        # Do not turn a statistical/sensor anomaly into an IP block.  A
        # command-level signature is required unless the caller explicitly
        # opts into the legacy tuple rule behavior.
        if not self.allow_ip_fallback:
            return []

        sources = []
        destinations = []
        for value in signature.get("src_ips", []):
            try:
                sources.append(self._ip(value))
            except ValueError:
                pass
        for value in signature.get("dst_ips", []):
            try:
                destinations.append(self._ip(value))
            except ValueError:
                pass
        ports = list(dict.fromkeys(self._ports(signature)))
        if not sources or not destinations or not ports:
            return []

        action = "drop" if self.blocking else "alert"
        attack_type = str(signature.get("attack_type", "UNKNOWN"))[:48]
        identity = repr((attack_type, tuple(sources), tuple(destinations), tuple(ports))).encode()
        sid_base = 1000000 + (int(hashlib.sha256(identity).hexdigest()[:8], 16) % 899999)
        generated: List[str] = []
        for offset, (src, dst, port) in enumerate(
            ( (src, dst, port) for src in sources for dst in destinations for port in ports )
        ):
            sid = sid_base + offset
            msg = f"Capstone {attack_type} {src}:{port}"
            # Snort messages cannot contain quotes or newlines.
            msg = msg.replace('"', "'").replace("\n", " ")
            rule = f'{action} tcp {src} any -> {dst} {port} (msg:"{msg}"; sid:{sid}; rev:1;)'
            self._rules[str(sid)] = rule
            generated.append(rule)
        return generated

    def write(self) -> Path:
        """Atomically write the current rule set and return its path."""
        self.cleanup_expired()
        self.rules_path.parent.mkdir(parents=True, exist_ok=True)
        data = "# Generated by Capstone SnortRuleManager\n" + "\n".join(self._rules.values()) + "\n"
        fd, tmp_name = tempfile.mkstemp(prefix=".snort_custom.", dir=str(self.rules_path.parent), text=True)
        try:
            with os.fdopen(fd, "w") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.rules_path)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        return self.rules_path

    def cleanup_expired(self) -> int:
        """Remove expired generated rules before the next deployment."""
        now = datetime.now(timezone.utc)
        expired = [key for key, deadline in self._rule_expiry.items() if deadline <= now]
        for key in expired:
            self._rule_expiry.pop(key, None)
            self._rules.pop(key, None)
        return len(expired)

    def apply(self) -> Optional[str]:
        """Run the explicitly configured reload command, if any."""
        if self.deployer:
            return self.deployer(self.rules_path)
        if not self.apply_command:
            return None
        command = self.apply_command.replace("{rules_file}", shlex.quote(str(self.rules_path)))
        completed = subprocess.run(command, shell=True, check=True, text=True, capture_output=True, timeout=30)
        return completed.stdout.strip()

    def export_signature(self, signature: Dict) -> Dict:
        """Generate rules, persist them, and optionally reload Snort."""
        rules = self.rules_from_signature(signature)
        if not rules:
            return {"rules": [], "path": None, "applied": False, "reason": "no concrete network tuple"}
        path = self.write()
        output = self.apply()
        return {"rules": rules, "path": str(path), "applied": bool(self.apply_command or self.deployer), "command_output": output}
