import os
import socket
import threading
import unittest

from pfsense_deployer import BEGIN, END, managed_rules, merge_managed_block
from snort_integration import SnortRuleManager
from tests.test_uart_twin_gateway import FakeOrchestrator
from uart_twin_gateway import ClientInfo, DryRunForwarder, UartTwinGateway, make_tcp_server

EXISTING = (
    "# operator rule\n"
    "alert tcp any any -> any 80 (msg:\"keep me\"; sid:2000001; rev:1;)\n"
    f"{BEGIN}\n"
    "drop tcp any any -> any 5020 (msg:\"old\"; sid:1230916; rev:1;)\n"
    f"{END}\n"
)


class LineCommandRuleTests(unittest.TestCase):
    def test_pump_on_rule_matches_payload_and_port_not_source_ip(self):
        rules = SnortRuleManager(blocking=True).rules_from_signature(
            {"line_commands": [{"command": "pump  on", "dst_port": 5021}],
             "src_ips": ["192.168.56.10"]})
        self.assertEqual(len(rules), 1)
        rule = rules[0]
        self.assertTrue(rule.startswith("drop tcp any any -> any 5021 ("))
        self.assertIn('pcre:"/PUMP\\s+ON(?!\\s*\\d)/i"', rule)
        self.assertNotIn("192.168.56.10", rule)

    def test_sid_is_deterministic(self):
        sig = {"line_commands": [{"command": "PUMP ON", "dst_port": 5021}]}
        self.assertEqual(SnortRuleManager().rules_from_signature(sig),
                         SnortRuleManager().rules_from_signature(sig))

    def test_unknown_command_or_bad_port_gives_no_rule(self):
        manager = SnortRuleManager(blocking=True)
        self.assertEqual(manager.rules_from_signature(
            {"line_commands": [{"command": "rm -rf /", "dst_port": 5021}]}), [])
        self.assertEqual(manager.rules_from_signature(
            {"line_commands": [{"command": "PUMP ON", "dst_port": 0}]}), [])


class ManagedBlockTests(unittest.TestCase):
    def test_merge_keeps_outside_lines_and_existing_managed_rules(self):
        merged = merge_managed_block(EXISTING, ["drop tcp any any -> any 5021 (sid:1;)"])
        self.assertIn('msg:"keep me"', merged)
        self.assertEqual(managed_rules(merged), [
            'drop tcp any any -> any 5020 (msg:"old"; sid:1230916; rev:1;)',
            "drop tcp any any -> any 5021 (sid:1;)",
        ])

    def test_merge_is_idempotent(self):
        once = merge_managed_block(EXISTING, ["drop tcp any any -> any 5021 (sid:1;)"])
        self.assertEqual(merge_managed_block(once, ["drop tcp any any -> any 5021 (sid:1;)"]), once)

    def test_replace_empties_only_the_managed_block(self):
        cleared = merge_managed_block(EXISTING, [], replace=True)
        self.assertEqual(managed_rules(cleared), [])
        self.assertIn('msg:"keep me"', cleared)

    def test_block_is_created_when_missing(self):
        merged = merge_managed_block("", ["alert tcp any any -> any 1 (sid:2;)"])
        self.assertEqual(managed_rules(merged), ["alert tcp any any -> any 1 (sid:2;)"])

    def test_malformed_rule_refused(self):
        with self.assertRaises(ValueError):
            merge_managed_block(EXISTING, ["drop tcp any any -> any 1 (sid:3;)\nrm -rf /"])


class TcpGatewayTests(unittest.TestCase):
    def run_session(self, decisions, lines):
        blocked = []
        orchestrator = FakeOrchestrator(decisions)
        forwarder = DryRunForwarder()
        gateway = UartTwinGateway(orchestrator, forwarder,
                                  on_block=lambda cmd, client: blocked.append((cmd, client)))
        server = make_tcp_server("127.0.0.1", 0, gateway)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        port = server.server_address[1]
        replies = []
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                stream = sock.makefile("rwb")
                for line in lines:
                    stream.write(line + b"\n")
                    stream.flush()
                    sock.settimeout(1)
                    try:
                        replies.append(stream.readline().strip())
                    except socket.timeout:
                        replies.append(None)
        finally:
            server.shutdown()
            server.server_close()
        return replies, orchestrator, forwarder, blocked, port

    def test_normal_tcp_command_forwarded_with_real_network_tuple(self):
        replies, orchestrator, forwarder, blocked, port = self.run_session(["ALLOW"], [b"PUMP ON"])
        self.assertEqual(replies, [b"DRY-RUN: ACK: PUMP ON"])
        self.assertEqual(forwarder.sent, ["PUMP ON"])
        packet = orchestrator.batches[0][0]
        self.assertEqual((packet.src_ip, packet.dst_port, packet.protocol),
                         ("127.0.0.1", port, "tcp"))
        self.assertEqual(blocked, [])

    def test_anomalous_tcp_command_triggers_rule_hook_with_port(self):
        replies, _, forwarder, blocked, port = self.run_session(["BLOCK"], [b"PUMP ON", b"PUMP ON"])
        self.assertEqual(replies[0], b"ACK: PUMP ON")
        self.assertIsNone(replies[1])  # local fallback drop, no reply
        self.assertEqual(forwarder.sent, [])
        self.assertEqual(len(blocked), 1)
        command, client = blocked[0]
        self.assertEqual((command, client.dst_port, client.protocol), ("PUMP ON", port, "tcp"))


class RuleActivationTests(unittest.TestCase):
    def make(self, *decisions):
        hits = []
        gateway = UartTwinGateway(FakeOrchestrator(decisions), DryRunForwarder(),
                                  on_block=lambda cmd, client: hits.append(cmd))
        return gateway, hits

    def test_every_confirmed_anomaly_activates_rule_hook(self):
        gateway, hits = self.make("BLOCK", "BLOCK")
        tcp = ClientInfo(src_ip="192.168.56.10", dst_port=5021, protocol="tcp")
        gateway.handle(b"PUMP ON", tcp)
        gateway.handle(b"PUMP OFF", tcp)
        self.assertEqual(hits, ["PUMP ON", "PUMP OFF"])

    def test_fail_closed_block_does_not_activate_rule(self):
        gateway, hits = self.make(RuntimeError("model unavailable"))
        result = gateway.handle(b"PUMP ON", ClientInfo(protocol="tcp", dst_port=5021))
        self.assertEqual(result.decision, "BLOCK")
        self.assertFalse(result.anomaly_confirmed)
        self.assertEqual(hits, [])

    def test_normal_traffic_never_activates_rule(self):
        gateway, hits = self.make("ALLOW")
        gateway.handle(b"PUMP ON", ClientInfo(protocol="tcp", dst_port=5021))
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()


class SudoPathExpansionTests(unittest.TestCase):
    def test_tilde_uses_invoking_user_home_under_sudo(self):
        import pwd
        from unittest import mock
        import pfsense_deployer
        user = pwd.getpwuid(os.getuid()).pw_name if hasattr(os, "getuid") else "ubuntu"
        home = pwd.getpwnam(user).pw_dir
        with mock.patch.object(pfsense_deployer.os, "geteuid", return_value=0), \
                mock.patch.dict(pfsense_deployer.os.environ, {"SUDO_USER": user}):
            self.assertEqual(pfsense_deployer.expand_user_path("~/.ssh/key"),
                             f"{home}/.ssh/key")

    def test_absolute_path_unchanged(self):
        import pfsense_deployer
        self.assertEqual(pfsense_deployer.expand_user_path("/etc/key"), "/etc/key")


class PersistToConfigTests(unittest.TestCase):
    def make(self, persist_reply):
        from pfsense_deployer import PfSenseDeployer
        deployer = PfSenseDeployer("pf", "admin", None, "snort_23719_em0")
        calls = []

        def fake_ssh(cmd, stdin=None):
            calls.append((cmd, stdin))
            if cmd.startswith("cat "):
                return f"{BEGIN}\n{END}\n"
            if cmd == "php":
                return persist_reply
            return "DEPLOYED\n"
        deployer._ssh = fake_ssh
        return deployer, calls

    def test_deploy_saves_rules_to_instance_config(self):
        deployer, calls = self.make("PERSISTED")
        deployer.deploy(['drop tcp any any -> any 5021 (msg:"x"; sid:1; rev:1;)'])
        php = [stdin for cmd, stdin in calls if cmd == "php"]
        self.assertEqual(len(php), 1)
        self.assertIn('"uuid"] ?? "") === "23719"', php[0])
        self.assertIn("customrules", php[0])
        self.assertIn("write_config", php[0])
        self.assertIsNone(deployer.last_persist_error)

    def test_persist_failure_keeps_active_rules_and_reports(self):
        deployer, _ = self.make("NO_INSTANCE")
        block = deployer.deploy(['drop tcp any any -> any 5021 (msg:"x"; sid:1; rev:1;)'])
        self.assertEqual(len(block), 1)
        self.assertIn("NO_INSTANCE", deployer.last_persist_error)
