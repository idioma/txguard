import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location("txguard_monitor", Path(__file__).resolve().parents[1] / "scripts" / "monitor.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

PAYER = "0x" + "11" * 20
PAYER2 = "0x" + "22" * 20

def log(sender, recipient, block, n):
    return {"transactionHash": "0x" + f"{n:064x}", "logIndex": "0x0", "blockNumber": hex(block),
            "topics": [m.TRANSFER, m.pad(sender), m.pad(recipient)], "data": hex(1000)}

class MonitorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        m.CACHE = os.path.join(self.tmp.name, "cache.json")
        m.STATUS = os.path.join(self.tmp.name, "status.json")
        m.atomic_json(m.STATUS, {"live": {"txguard": "2.52.5 (f458a0d)", "swaprail": "old"}, "walletUSDC": 1.5,
                                 "updatedAt": "2026-12-31T20:00:00+01:00", "unrelated": 42})
        self.latest = m.START_BLOCK + 100
        self.logs = [log(PAYER, m.WALLET, self.latest - 1, 1), log(PAYER2, m.WALLET, self.latest - 1, 2)]
        for i in range(10):
            self.logs.append(log(PAYER, "0x" + f"{i + 100:040x}", self.latest - 2, 10 + i))
        self.fail_all = False
        self.fail_profiles = False
        self.fail_balance = False
        self.down_hosts = set()
        self.health_versions = {}
        self.calls = []
        m.reset_run()

    def fake_rpc(self, url, method, params, timeout=8):
        self.calls.append((url, method, params))
        if self.fail_all:
            raise RuntimeError("RPC unavailable")
        with m.LOCK:
            m.STATE["rpcUsed"].add(url)
        if method == "eth_blockNumber":
            return hex(self.latest)
        if method == "eth_call":
            if self.fail_balance:
                raise RuntimeError("balance unavailable")
            return hex(2000000)
        if method == "eth_getBlockByNumber":
            return {"timestamp": hex(1798761600)}
        if method == "eth_getLogs":
            f = params[0]
            a, b = int(f["fromBlock"], 16), int(f["toBlock"], 16)
            if url != m.PRIMARY and b - a + 1 > 10000:
                raise m.RangeError("Block range too large")
            topics = f["topics"]
            if self.fail_profiles and len(topics) > 1 and topics[1] is not None:
                raise RuntimeError("profile unavailable")
            out = []
            for x in self.logs:
                if not a <= int(x["blockNumber"], 16) <= b:
                    continue
                match = True
                for i, t in enumerate(topics):
                    if t is None:
                        continue
                    if x["topics"][i] not in (t if isinstance(t, list) else [t]):
                        match = False
                if match:
                    out.append(x)
            return out
        raise AssertionError(method)

    def fake_http(self, url, method="GET", body=None, timeout=10):
        host = "/".join(url.split("/")[:3])
        if url.endswith("/health"):
            if host in self.down_hosts:
                return None, {}, "timed out", 10
            v = self.health_versions.get(host, "0.6.5" if "swaprail" in host else "2.52.6")
            return 200, {}, json.dumps({"ok": True, "version": v}), 10
        return 402, {}, json.dumps({"accepts": [{"payTo": m.WALLET, "network": "eip155:8453", "resource": url}]}), 10

    def run_monitor(self, *args):
        out = io.StringIO()
        with mock.patch.object(m, "rpc", self.fake_rpc), mock.patch.object(m, "http", self.fake_http),              mock.patch.object(m, "blockscout_incoming", side_effect=RuntimeError("HTTP Error 403")),              mock.patch.object(m.time, "sleep", lambda _: None),              mock.patch.object(sys, "argv", ["monitor.py", *args]), contextlib.redirect_stdout(out):
            m.main()
        with open(m.STATUS) as f:
            return json.load(f)

    def test_live_versions_and_combined_profiles(self):
        st = self.run_monitor()
        self.assertEqual(st["live"], {"txguard": "2.52.6", "swaprail": "0.6.5"})
        self.assertEqual(st["walletUSDC"], 2)
        self.assertEqual(st["unrelated"], 42)
        self.assertEqual(st["monitorSources"]["status"], "ok")
        self.assertEqual(st["outsideSplit"]["payments"], 2)
        self.assertEqual(st["outsideSplit"]["monitorPayments"], 1)
        self.assertEqual(st["outsideSplit"]["nonMonitorPayments"], 1)
        profiles = [p for _, method, p in self.calls if method == "eth_getLogs" and p[0]["topics"][1] is not None]
        self.assertTrue(profiles)
        self.assertTrue(all(set(p[0]["topics"][1]) == {m.pad(PAYER), m.pad(PAYER2)} for p in profiles))
        self.assertLess(len(profiles), 100)

    def test_health_disagreement_and_missing_hosts(self):
        self.health_versions[m.HOSTS[1]] = "2.52.12"
        self.down_hosts = {m.HOSTS[3], m.HOSTS[4], m.HOSTS[2]}
        st = self.run_monitor()
        self.assertIn("mixed:", st["live"]["txguard"])
        self.assertIn("1/3 hosts unavailable", st["live"]["txguard"])
        self.assertEqual(st["live"]["swaprail"], "unavailable")
        self.assertEqual(st["monitorSources"]["health"]["status"], "degraded")

    def test_total_chain_outage_is_explicit_and_preserves_cache(self):
        self.run_monitor()
        with open(m.CACHE) as f:
            before = json.load(f)
        self.fail_all = True
        st = self.run_monitor()
        self.assertIsNone(st["walletUSDC"])
        self.assertEqual(st["lastKnownWalletBalance"]["usdc"], 2)
        self.assertFalse(st["monitor"]["scanComplete"])
        self.assertFalse(st["outsideSplit"]["complete"])
        src = st["monitorSources"]
        self.assertEqual(src["headBlock"]["status"], "unavailable")
        self.assertEqual(src["balance"]["status"], "unavailable")
        self.assertEqual(src["transfers"]["blockscoutFallback"]["status"], "unavailable")
        self.assertEqual(st["live"]["txguard"], "2.52.6")
        self.assertEqual(st["outsideIncomeUSDC"], 0.002)
        with open(m.CACHE) as f:
            after = json.load(f)
        self.assertEqual(before["logs"], after["logs"])
        self.assertEqual(before["scannedTo"], after["scannedTo"])

        self.fail_all = False
        st = self.run_monitor()
        self.assertEqual(st["monitorSources"]["status"], "ok")

    def test_failed_profile_is_unknown_not_non_monitor(self):
        self.fail_profiles = True
        st = self.run_monitor()
        self.assertEqual(st["outsideSplit"]["unknownPayments"], 2)
        self.assertEqual(st["outsideSplit"]["nonMonitorPayments"], 0)
        self.assertEqual(st["monitorSources"]["payerProfiles"]["status"], "degraded")

    def test_balance_failure_does_not_hide_transfers(self):
        self.fail_balance = True
        st = self.run_monitor()
        self.assertIsNone(st["walletUSDC"])
        self.assertEqual(st["monitorSources"]["balance"]["status"], "unavailable")
        self.assertTrue(st["monitor"]["scanComplete"])

    def test_range_errors_split_but_outages_do_not(self):
        calls = []
        def limited(url, method, params, timeout=8):
            f = params[0]
            a, b = int(f["fromBlock"], 16), int(f["toBlock"], 16)
            calls.append((url, a, b))
            if b - a + 1 > 1000:
                raise m.RangeError("exceed maximum block range")
            return []
        with mock.patch.object(m, "rpc", limited), mock.patch.object(m.time, "sleep", lambda _: None):
            self.assertEqual(m.get_logs(1, 4000, [m.TRANSFER]), [])
        calls.clear()
        def down(url, method, params, timeout=8):
            calls.append(url)
            raise RuntimeError("RPC unavailable")
        with mock.patch.object(m, "rpc", down), mock.patch.object(m.time, "sleep", lambda _: None):
            with self.assertRaises(RuntimeError):
                m.get_logs(1, 50000, [m.TRANSFER])
        self.assertEqual(len(calls), 4)

    def test_fallback_splits_to_provider_limit(self):
        ranges = []
        def fallback(url, method, params, timeout=8):
            if url == m.PRIMARY:
                raise RuntimeError("primary unavailable")
            f = params[0]
            ranges.append((int(f["fromBlock"], 16), int(f["toBlock"], 16)))
            return []
        with mock.patch.object(m, "rpc", fallback):
            m.get_logs(1, 25000, [m.TRANSFER])
        self.assertEqual(ranges, [(1, 10000), (10001, 20000), (20001, 25000)])

    def test_expired_time_budget_still_writes_status(self):
        def expired():
            return 0
        def real_rpc(url, method, params, timeout=8):
            return original_rpc(url, method, params, timeout)
        original_rpc = m.rpc
        with mock.patch.object(m, "remaining", expired), mock.patch.object(m, "http", self.fake_http),              mock.patch.object(sys, "argv", ["monitor.py"]), contextlib.redirect_stdout(io.StringIO()):
            m.main()
        with open(m.STATUS) as f:
            st = json.load(f)
        self.assertEqual(st["monitorSources"]["status"], "degraded")
        self.assertEqual(st["live"]["swaprail"], "0.6.5")

if __name__ == "__main__":
    unittest.main()
