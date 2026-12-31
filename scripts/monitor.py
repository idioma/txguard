#!/usr/bin/env python3
"""Deterministic mission monitor for TxGuard / SwapRail.

Outputs (stdout JSON + status.json update):
 - mission wallet USDC balance
 - every incoming USDC transfer to the mission wallet since START_BLOCK, per payer
 - payer classification: own / monitor (automated monitor: many distinct USDC recipients) / non-monitor
 - health of the 5 hosts
 - unpaid 402 challenge of every paid endpoint on every host
Never pays anything. Read-only on chain and on the services.
"""
import json, os, sys, time, base64, datetime, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
from zoneinfo import ZoneInfo

ROOT = "/workspace/missione-200k"
STATUS = os.path.join(ROOT, "status.json")
CACHE = os.path.join(ROOT, "scripts", "monitor-cache.json")
ROME = ZoneInfo("Europe/Rome")

WALLET = "0xf6c8eda067cad4784f1dfb0bf17498795d6c3d60"
OWN = {WALLET, "0x0f5a5ad5ad103bb899ff9718611197fd44e2934f"}
USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
START_BLOCK = 71200000          # before the first mission transfer (block 71270301, 2026-12-16)
CHUNK = 2000                    # publicnode: keep chunks <= 2000 blocks
PASSES = 2                      # publicnode can return inconsistent results: query twice and union
PRIMARY = "https://base-rpc.publicnode.com"
FALLBACKS = ["https://base.gateway.tenderly.co"]
BLOCKSCOUT = "https://base.blockscout.com/api/v2/addresses/{a}/token-transfers?type=ERC-20"
PROFILE_BLOCKS = 1_300_000      # ~30 days of Base blocks
MONITOR_MIN_RECIPIENTS = 10     # distinct outgoing USDC recipients => automated monitor

HOSTS = ["https://txguard.app", "https://api.txguard.app", "https://txguard.aiutino-sfida.workers.dev",
         "https://swaprail.txguard.app", "https://swaprail.aiutino-sfida.workers.dev"]
TXG = ["/v1/preflight", "/v1/token-verdict", "/v1/batch-token-verdict", "/v1/x402-report", "/v1/pump-check",
       "/v1/address-screen", "/v1/safe-swap", "/v1/wallet-audit", "/v1/credit-pass", "/v1/starter-pass",
       "/v1/batch-guard-report", "/v1/guard-report", "/v1/address-report", "/v1/typed-data-report"]
SWP = ["/v1/encode-call", "/v1/token-prices", "/v1/token-price", "/v1/pro-quote", "/v1/starter-pass",
       "/v1/credit-pass", "/v1/safe-build"]
PAID = {h: (SWP if "swaprail" in h else TXG) for h in HOSTS}


def pad(a):
    return "0x" + a[2:].lower().rjust(64, "0")


def rome(ts):
    return datetime.datetime.fromtimestamp(int(ts), ROME).isoformat(timespec="seconds")


def rpc(url, method, params, timeout=30):
    req = urllib.request.Request(url, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 headers={"content-type": "application/json", "user-agent": "curl/8"})
    d = json.load(urllib.request.urlopen(req, timeout=timeout))
    if "error" in d:
        raise RuntimeError(str(d["error"]))
    return d["result"]


def rpc_retry(method, params, urls=None, tries=5):
    urls = urls or [PRIMARY] + FALLBACKS
    err = None
    for i in range(tries):
        for u in urls:
            try:
                return rpc(u, method, params), u
            except Exception as e:
                err = e
        time.sleep(1 + i)
    raise RuntimeError(f"{method} failed: {err}")


def head_block():
    heads = []
    for _ in range(3):
        try:
            heads.append(int(rpc(PRIMARY, "eth_blockNumber", []), 16))
        except Exception:
            pass
    if not heads:
        heads.append(int(rpc_retry("eth_blockNumber", [])[0], 16))
    return min(heads)  # conservative: stay behind the slowest replica


def get_logs(a, b, topics):
    """Logs for [a,b]; returns list. Splits on range errors."""
    try:
        res, _ = rpc_retry("eth_getLogs", [{"address": USDC, "fromBlock": hex(a), "toBlock": hex(b), "topics": topics}], tries=3)
        return res
    except Exception:
        if b > a:
            m = (a + b) // 2
            return get_logs(a, m, topics) + get_logs(m + 1, b, topics)
        raise


def blockscout_incoming():
    """Fallback: Blockscout token transfers (may be behind a Cloudflare challenge)."""
    url = BLOCKSCOUT.format(a=WALLET)
    rows, pages = [], 0
    while url and pages < 50:
        req = urllib.request.Request(url, headers={"user-agent": "curl/8", "accept": "application/json"})
        d = json.load(urllib.request.urlopen(req, timeout=30))
        for it in d.get("items", []):
            if (it.get("token") or {}).get("address_hash", it.get("token", {}).get("address", "")).lower() != USDC:
                continue
            to = it["to"]["hash"].lower()
            if to != WALLET:
                continue
            rows.append({"block": int(it["block_number"]), "logIndex": int(it.get("log_index") or 0),
                         "from": it["from"]["hash"].lower(), "to": to,
                         "value": int(it["total"]["value"]) / 1e6, "tx": it["transaction_hash"].lower(),
                         "ts": int(datetime.datetime.fromisoformat(it["timestamp"].replace("Z", "+00:00")).timestamp())})
        np = d.get("next_page_params")
        url = BLOCKSCOUT.format(a=WALLET) + "&" + "&".join(f"{k}={v}" for k, v in np.items()) if np else None
        pages += 1
    return rows


def load_cache():
    try:
        return json.load(open(CACHE))
    except Exception:
        return {"logs": {}, "scannedTo": START_BLOCK - 1, "ts": {}}


def incoming_transfers(latest, cache, full=False):
    start = START_BLOCK if full else max(START_BLOCK, cache.get("scannedTo", START_BLOCK - 1) - 5000)
    ranges = [(a, min(latest, a + CHUNK - 1)) for a in range(start, latest + 1, CHUNK)]
    topics = [TRANSFER, None, pad(WALLET)]
    found = {}
    errors = []

    def job(r):
        a, b = r
        got = {}
        ok = 0
        for _ in range(PASSES):
            try:
                for x in get_logs(a, b, topics):
                    got[(x["transactionHash"].lower(), int(x["logIndex"], 16))] = x
                ok += 1
            except Exception as e:
                errors.append(f"{a}-{b}: {e}")
        return r, got, ok

    complete = True
    with ThreadPoolExecutor(6) as ex:
        for (a, b), got, ok in ex.map(job, ranges):
            if ok == 0:
                complete = False
            for k, x in got.items():
                found[f"{k[0]}:{k[1]}"] = {"block": int(x["blockNumber"], 16), "logIndex": k[1],
                                           "from": "0x" + x["topics"][1][-40:].lower(),
                                           "to": "0x" + x["topics"][2][-40:].lower(),
                                           "value": int(x["data"], 16) / 1e6, "tx": k[0]}
    source = "publicnode eth_getLogs"
    if not complete:
        try:
            for r in blockscout_incoming():
                found[f"{r['tx']}:{r['logIndex']}"] = r
            source += " + blockscout fallback"
        except Exception as e:
            source += f" (incomplete; blockscout fallback failed: {str(e)[:80]})"
    logs = {} if full else dict(cache.get("logs", {}))
    # drop cached entries inside the rescanned window that vanished? keep union (dedupe by key)
    logs.update(found)
    if complete:
        cache["scannedTo"] = latest
    cache["logs"] = logs
    rows = sorted(logs.values(), key=lambda r: (r["block"], r["logIndex"]))
    ts = cache.setdefault("ts", {})
    for r in rows:
        if "ts" not in r:
            k = str(r["block"])
            if k not in ts:
                ts[k] = int(rpc_retry("eth_getBlockByNumber", [hex(r["block"]), False])[0]["timestamp"], 16)
            r["ts"] = ts[k]
        r["time"] = rome(r["ts"])
    return rows, source, complete, len(ranges)


def payer_profile(p, latest, cache):
    """Outgoing USDC transfers of payer p over ~30 days: distinct recipients."""
    prof_cache = cache.setdefault("profiles", {})
    c = prof_cache.get(p)
    if c and latest - c["latest"] < 20000:
        return c
    ranges = [(a, min(latest, a + CHUNK - 1)) for a in range(max(0, latest - PROFILE_BLOCKS), latest + 1, CHUNK)]
    topics = [TRANSFER, pad(p)]
    got = {}
    fails = 0

    def job(r):
        a, b = r
        out = {}
        ok = False
        for _ in range(PASSES):
            try:
                for x in get_logs(a, b, topics):
                    out[(x["transactionHash"].lower(), int(x["logIndex"], 16))] = x
                ok = True
            except Exception:
                pass
        return out, ok

    with ThreadPoolExecutor(6) as ex:
        for out, ok in ex.map(job, ranges):
            if not ok:
                fails += 1
            got.update(out)
    recips = {}
    for x in got.values():
        o = "0x" + x["topics"][2][-40:].lower()
        recips[o] = recips.get(o, 0) + 1
    res = {"latest": latest, "outgoing": len(got), "distinctRecipients": len(recips), "failedChunks": fails,
           "top": sorted(recips.items(), key=lambda z: (-z[1], z[0]))[:5]}
    if fails == 0:
        prof_cache[p] = res
    return res


def http(url, method="GET", body=None, timeout=45):
    h = {"user-agent": "curl/8", "accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["content-type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    t = time.time()
    try:
        r = urllib.request.urlopen(req, timeout=timeout)
        st, hd, b = r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        st, hd, b = e.code, dict(e.headers), e.read()
    except Exception as e:
        return None, {}, str(e), round((time.time() - t) * 1000)
    return st, {k.lower(): v for k, v in hd.items()}, b.decode("utf8", "replace"), round((time.time() - t) * 1000)


def health():
    out = {}
    for h in HOSTS:
        st, _, b, ms = http(h + "/health")
        ver = None
        try:
            ver = json.loads(b).get("version")
        except Exception:
            pass
        out[h] = {"status": st, "ms": ms, "version": ver}
    return out


def check402():
    res = []
    jobs = [(h, p) for h in HOSTS for p in PAID[h]]

    def one(j):
        h, p = j
        st, hd, b, ms = http(h + p, "POST", {})
        info = {"host": h, "path": p, "status": st, "ms": ms}
        pr = hd.get("payment-required")
        try:
            d = json.loads(base64.b64decode(pr + "===")) if pr else json.loads(b)
            acc = (d.get("accepts") or [{}])[0]
            r = d.get("resource")
            info.update({"amount": acc.get("amount"), "network": acc.get("network"), "payTo": (acc.get("payTo") or "").lower(),
                         "resource": r.get("url") if isinstance(r, dict) else (r or acc.get("resource")),
                         "bazaar": "bazaar" in (d.get("extensions") or {})})
        except Exception as e:
            info["parseError"] = str(e)[:100]
        info["ok"] = (st == 402 and info.get("payTo") == WALLET and str(info.get("network")) in ("eip155:8453", "base")
                      and bool(info.get("resource")) and h.split("//")[1] in str(info.get("resource")))
        return info

    with ThreadPoolExecutor(4) as ex:
        res = list(ex.map(one, jobs))
    return res


def pct(vals, q):
    if not vals:
        return None
    v = sorted(vals)
    k = min(len(v) - 1, max(0, int(round(q * (len(v) - 1)))))
    return v[k]


def main():
    full = "--full" in sys.argv
    write = "--no-write" not in sys.argv
    t0 = time.time()
    cache = load_cache()
    latest = head_block()
    bal = int(rpc_retry("eth_call", [{"to": USDC, "data": "0x70a08231" + pad(WALLET)[2:]}, hex(latest)])[0], 16) / 1e6
    rows, source, complete, nchunks = incoming_transfers(latest, cache, full)
    inc = [r for r in rows if r["to"] == WALLET]
    payers = {}
    for r in inc:
        payers.setdefault(r["from"], []).append(r)
    classes = {}
    for p in sorted(payers):
        if p in OWN:
            classes[p] = {"class": "own"}
            continue
        pr = payer_profile(p, latest, cache)
        cls = "monitor" if pr["distinctRecipients"] >= MONITOR_MIN_RECIPIENTS else "non-monitor"
        if pr["failedChunks"]:
            cls += " (profile incomplete)"
        classes[p] = {"class": cls, **{k: pr[k] for k in ("outgoing", "distinctRecipients", "failedChunks")}}
    outside = [r for r in inc if r["from"] not in OWN]
    by = {}
    for p, rs in payers.items():
        by[p] = {"class": classes[p]["class"], "payments": len(rs), "usdc": round(sum(r["value"] for r in rs), 6),
                 "first": rs[0]["time"], "last": rs[-1]["time"],
                 **{k: classes[p][k] for k in ("outgoing", "distinctRecipients") if k in classes[p]}}
    mon = [r for r in outside if classes[r["from"]]["class"].startswith("monitor")]
    non = [r for r in outside if classes[r["from"]]["class"].startswith("non-monitor")]
    nonpayers = {}
    for r in non:
        nonpayers[r["from"]] = nonpayers.get(r["from"], 0) + 1
    split = {"totalUSDC": round(sum(r["value"] for r in outside), 6), "payments": len(outside),
             "payers": len(set(r["from"] for r in outside)),
             "monitorUSDC": round(sum(r["value"] for r in mon), 6), "monitorPayments": len(mon),
             "nonMonitorUSDC": round(sum(r["value"] for r in non), 6), "nonMonitorPayments": len(non),
             "repeatNonMonitorPayers": sum(1 for v in nonpayers.values() if v >= 2)}
    hin = sum(r["value"] for r in inc)
    h = health()
    c = check402()
    ms = [x["ms"] for x in c if x["status"] == 402] + [v["ms"] for v in h.values()]
    now = datetime.datetime.now(ROME).isoformat(timespec="seconds")
    result = {"checkedAt": now, "latestBlock": latest, "walletUSDC": round(bal, 6),
              "incomingTotalUSDC": round(hin, 6), "incomingTransfers": len(inc),
              "transferSource": source, "scanComplete": complete, "chunksScanned": nchunks,
              "outsideSplit": split, "payers": by,
              "recentIncoming": [{k: r[k] for k in ("time", "from", "value", "tx")} for r in inc[-12:]],
              "health": h, "checks402": {"passed": sum(1 for x in c if x["ok"]), "total": len(c),
                                          "failed": [x for x in c if not x["ok"]]},
              "latencyHealthAnd402Ms": {"medianMs": pct(ms, 0.5), "p95Ms": pct(ms, 0.95), "maxMs": max(ms) if ms else None},
              "elapsedSec": round(time.time() - t0, 1)}
    json.dump(cache, open(CACHE, "w"), indent=0, sort_keys=True)
    if write:
        try:
            st = json.load(open(STATUS))
        except Exception:
            st = {}
        st["updatedAt"] = now
        st["source"] = "scripts/monitor.py"
        st["walletUSDC"] = result["walletUSDC"]
        st["outsideIncomeUSDC"] = split["totalUSDC"]
        st["outsidePayments"] = split["payments"]
        st["outsidePayers"] = split["payers"]
        st["outsideSplit"] = {**split, "basis": f"scripts/monitor.py: payer with >= {MONITOR_MIN_RECIPIENTS} distinct outgoing USDC recipients in ~30 days = automated monitor"}
        st["repeatNonMonitorPayersVerified"] = split["repeatNonMonitorPayers"]
        if outside:
            st["lastOutsidePaymentAt"] = outside[-1]["time"]
        st["monitor"] = {k: result[k] for k in ("checkedAt", "latestBlock", "transferSource", "scanComplete", "payers", "recentIncoming", "health", "checks402", "latencyHealthAnd402Ms")}
        json.dump(st, open(STATUS, "w"), indent=2)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
