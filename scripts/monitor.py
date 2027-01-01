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
import json, os, sys, time, base64, datetime, urllib.request, urllib.error, urllib.parse, threading, tempfile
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
CHUNK = 50000                   # publicnode maximum; Tenderly fallback is queried in <= 10000-block pieces
PASSES = 2                      # publicnode can return inconsistent results: query twice and union
PRIMARY = "https://base-rpc.publicnode.com"
FALLBACKS = ["https://base.gateway.tenderly.co"]
BLOCKSCOUT = "https://base.blockscout.com/api/v2/addresses/{a}/token-transfers?type=ERC-20"
PROFILE_BLOCKS = 1_300_000      # ~30 days of Base blocks
MONITOR_MIN_RECIPIENTS = 10     # distinct outgoing USDC recipients => automated monitor
RUN_BUDGET_SEC = 75             # stop starting chain requests after this; still write an explicit status
LOCK = threading.Lock()
STATE = {}

def reset_run():
 STATE.clear()
 STATE.update({"start": time.monotonic(), "issues": [], "rpcUsed": set(), "partialScans": []})

def issue(source, error):
 with LOCK:
  item = {"source": source, "error": str(error)[:300]}
  if item not in STATE["issues"] and len(STATE["issues"]) < 100:
   STATE["issues"].append(item)

def remaining():
 return RUN_BUDGET_SEC - (time.monotonic() - STATE["start"])

def atomic_json(path, data, **kw):
 d = os.path.dirname(os.path.abspath(path))
 fd, tmp = tempfile.mkstemp(prefix=".monitor-", dir=d)
 try:
  with os.fdopen(fd, "w") as f:
   json.dump(data, f, **kw)
  if os.path.exists(path):
   os.chmod(tmp, os.stat(path).st_mode & 0o777)
  else:
   os.chmod(tmp, 0o644)
  os.replace(tmp, path)
 finally:
  if os.path.exists(tmp):
   os.unlink(tmp)

reset_run()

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


class RangeError(RuntimeError):
    pass

def is_range_error(e):
    t = str(e).lower()
    return any(k in t for k in ("block range", "range too", "too many", "limit exceeded", "response size",
                                "query returned more", "exceed", "-32701", "-32005", "response is too large", "http error 413"))

def rpc(url, method, params, timeout=8):
    left = remaining()
    if left <= 0:
        raise RuntimeError(f"monitor chain time budget of {RUN_BUDGET_SEC} s exceeded")
    req = urllib.request.Request(url, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 headers={"content-type": "application/json", "user-agent": "curl/8"})
    try:
        with urllib.request.urlopen(req, timeout=min(timeout, max(0.1, left))) as response:
            d = json.load(response)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"HTTP Error {e.code}: {e.reason}") from e
    if "error" in d:
        msg = str(d["error"])
        if method == "eth_getLogs" and is_range_error(RuntimeError(msg)):
            raise RangeError(msg)
        raise RuntimeError(msg)
    if "result" not in d or d["result"] is None:
        raise RuntimeError(f"{method}: empty RPC result")
    with LOCK:
        STATE["rpcUsed"].add(url)
    return d["result"]


def provider_rpc(url, method, params):
    # Tenderly only accepts 10000 blocks per log query.
    if method == "eth_getLogs" and url != PRIMARY:
        f = params[0]
        a, b = int(f["fromBlock"], 16), int(f["toBlock"], 16)
        if b - a + 1 > 10000:
            out = []
            for x in range(a, b + 1, 10000):
                out.extend(rpc(url, method, [{**f, "fromBlock": hex(x), "toBlock": hex(min(b, x + 9999))}]))
            return out
    return rpc(url, method, params)


def rpc_retry(method, params, urls=None, tries=2):
    urls = urls or [PRIMARY] + FALLBACKS
    err = None
    range_errors = []
    for i in range(tries):
        for u in urls:
            if remaining() <= 0:
                raise RuntimeError(f"{method} failed: monitor chain time budget of {RUN_BUDGET_SEC} s exceeded")
            try:
                return provider_rpc(u, method, params), u
            except RangeError as e:
                range_errors.append(e)
                err = e
            except Exception as e:
                err = e
        if range_errors:
            raise RangeError(str(range_errors[0]))
        if i + 1 < tries:
            time.sleep(min(0.5 * (1 + i), max(0, remaining())))
    raise RuntimeError(f"{method} failed: {err}")


def head_block():
    heads = []
    # Three readings keep the conservative minimum across publicnode replicas.
    with ThreadPoolExecutor(3) as ex:
        fs = [ex.submit(rpc, PRIMARY, "eth_blockNumber", []) for _ in range(3)]
        for f in fs:
            try:
                heads.append(int(f.result(), 16))
            except Exception as e:
                if not heads:
                    last = e
    if not heads:
        heads.append(int(rpc_retry("eth_blockNumber", [], urls=FALLBACKS)[0], 16))
    return min(heads)  # conservative: stay behind the slowest replica


def get_logs(a, b, topics):
    """Logs for [a,b]. Split only when the provider rejects the range/result size."""
    try:
        res, _ = rpc_retry("eth_getLogs", [{"address": USDC, "fromBlock": hex(a), "toBlock": hex(b), "topics": topics}], tries=2)
        if not isinstance(res, list):
            raise RuntimeError("eth_getLogs returned a non-list result")
        return res
    except RangeError:
        if b > a:
            m = (a + b) // 2
            return get_logs(a, m, topics) + get_logs(m + 1, b, topics)
        raise


def scan_ranges(ranges, topics):
    """Two independent passes, unioned and deduplicated."""
    def job(r):
        a, b = r
        got = {}
        ok = 0
        for _ in range(PASSES):
            try:
                for x in get_logs(a, b, topics):
                    if x.get("removed"):
                        continue
                    got[(x["transactionHash"].lower(), int(x["logIndex"], 16))] = x
                ok += 1
            except Exception as e:
                issue("eth_getLogs", f"{a}-{b}: {e}")
        if ok < PASSES:
            with LOCK:
                STATE["partialScans"].append({"fromBlock": a, "toBlock": b, "successfulPasses": ok})
        return r, got, ok
    with ThreadPoolExecutor(8) as ex:
        return list(ex.map(job, ranges))


def blockscout_incoming():
    """Fallback: Blockscout token transfers (may be behind a Cloudflare challenge)."""
    url = BLOCKSCOUT.format(a=WALLET)
    rows, pages = [], 0
    while url and pages < 50:
        req = urllib.request.Request(url, headers={"user-agent": "curl/8", "accept": "application/json"})
        left = remaining()
        if left <= 0:
            raise RuntimeError("monitor chain time budget exceeded")
        with urllib.request.urlopen(req, timeout=min(8, left)) as response:
            d = json.load(response)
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
        url = BLOCKSCOUT.format(a=WALLET) + "&" + urllib.parse.urlencode(np) if np else None
        pages += 1
    if url:
        raise RuntimeError("Blockscout pagination limit reached")
    return rows


def load_cache():
    try:
        with open(CACHE) as f:
            return json.load(f)
    except FileNotFoundError:
        return {"logs": {}, "scannedTo": START_BLOCK - 1, "ts": {}}
    except Exception as e:
        issue("monitor cache", f"{e}; rebuilding from START_BLOCK")
        return {"logs": {}, "scannedTo": START_BLOCK - 1, "ts": {}}


def incoming_transfers(latest, cache, full=False):
    start = START_BLOCK if full else max(START_BLOCK, cache.get("scannedTo", START_BLOCK - 1) - 5000)
    ranges = [(a, min(latest, a + CHUNK - 1)) for a in range(start, latest + 1, CHUNK)] if latest is not None else []
    topics = [TRANSFER, None, pad(WALLET)]
    found = {}
    complete = latest is not None
    degraded = latest is None
    for (a, b), got, ok in scan_ranges(ranges, topics):
        if ok == 0:
            complete = False
        if ok < PASSES:
            degraded = True
        for k, x in got.items():
            found[f"{k[0]}:{k[1]}"] = {"block": int(x["blockNumber"], 16), "logIndex": k[1],
                                       "from": "0x" + x["topics"][1][-40:].lower(),
                                       "to": "0x" + x["topics"][2][-40:].lower(),
                                       "value": int(x["data"], 16) / 1e6, "tx": k[0]}
    source = "publicnode eth_getLogs"
    fallback = {"used": False, "status": "not needed"}
    if not complete:
        fallback = {"used": True, "status": "ok"}
        try:
            for r in blockscout_incoming():
                found[f"{r['tx']}:{r['logIndex']}"] = r
            source += " + blockscout fallback"
        except Exception as e:
            issue("blockscout", e)
            fallback = {"used": True, "status": "unavailable", "error": str(e)[:300]}
            source += f" (incomplete; blockscout fallback failed: {str(e)[:80]})"
    with LOCK:
        STATE["transfers"] = {
            "status": "unavailable" if not complete else ("degraded" if degraded else "ok"),
            "scanComplete": complete, "bothPassesComplete": not degraded,
            "lastScannedTo": latest if complete else cache.get("scannedTo"),
            "blockscoutFallback": fallback,
            "note": "Current scan." if complete else "Totals include cached and partial data and may be incomplete."}
    logs = {} if full else dict(cache.get("logs", {}))
    # Keep the union so a lagging replica cannot erase previously observed transfers.
    logs.update(found)
    if complete:
        cache["scannedTo"] = latest
    cache["logs"] = logs
    rows = sorted(logs.values(), key=lambda r: (r["block"], r["logIndex"]))
    ts = cache.setdefault("ts", {})
    missing = sorted({r["block"] for r in rows if "ts" not in r and str(r["block"]) not in ts})

    def timestamp(block):
        try:
            return block, int(rpc_retry("eth_getBlockByNumber", [hex(block), False])[0]["timestamp"], 16)
        except Exception as e:
            issue("block timestamp", f"{block}: {e}")
            return block, None

    with ThreadPoolExecutor(8) as ex:
        for block, value in ex.map(timestamp, missing):
            if value is not None:
                ts[str(block)] = value
    for r in rows:
        if "ts" not in r and str(r["block"]) in ts:
            r["ts"] = ts[str(r["block"])]
        r["time"] = rome(r["ts"]) if "ts" in r else None
    return rows, source, complete, len(ranges)


def summarize_profile(xs, latest, fails):
    recips = {}
    for x in xs.values():
        if len(x.get("topics", [])) > 2:
            o = "0x" + x["topics"][2][-40:].lower()
            recips[o] = recips.get(o, 0) + 1
    return {"latest": latest, "outgoing": len(xs), "distinctRecipients": len(recips), "failedChunks": fails,
            "top": sorted(recips.items(), key=lambda z: (-z[1], z[0]))[:5]}


def payer_profiles(payers, latest, cache, full=False):
    """Profile all expired payers together using an OR filter on the sender topic."""
    prof_cache = cache.setdefault("profiles", {})
    result, pending = {}, []
    for p in payers:
        c = prof_cache.get(p)
        if c and latest is not None and not full and 0 <= latest - c["latest"] < 20000:
            result[p] = c
        else:
            pending.append(p)
    if latest is None:
        for p in pending:
            old = prof_cache.get(p)
            result[p] = {**(old or {"latest": None, "outgoing": 0, "distinctRecipients": 0, "top": []}),
                         "failedChunks": 1, "stale": bool(old)}
        return result
    ranges = [(a, min(latest, a + CHUNK - 1)) for a in range(max(0, latest - PROFILE_BLOCKS), latest + 1, CHUNK)]
    for i in range(0, len(pending), 20):
        group = pending[i:i + 20]
        topics = [TRANSFER, [pad(p) for p in group] if len(group) > 1 else pad(group[0])]
        got = {p: {} for p in group}
        fails = 0
        for _, xs, ok in scan_ranges(ranges, topics):
            if ok < PASSES:
                fails += 1
            for k, x in xs.items():
                p = "0x" + x["topics"][1][-40:].lower()
                if p in got:
                    got[p][k] = x
        for p in group:
            res = summarize_profile(got[p], latest, fails)
            if fails == 0:
                prof_cache[p] = res
            else:
                old = prof_cache.get(p)
                # Retain a previously established monitor classification while marking it stale.
                if old and old.get("distinctRecipients", 0) >= MONITOR_MIN_RECIPIENTS > res["distinctRecipients"]:
                    res = {**old, "failedChunks": fails, "stale": True}
            result[p] = res
    return result


def payer_profile(p, latest, cache):
    return payer_profiles([p], latest, cache)[p]


def http(url, method="GET", body=None, timeout=10):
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
    def one(h):
        st, _, b, ms = http(h + "/health")
        ver = None
        try:
            data = json.loads(b)
            ver = data.get("version") if isinstance(data, dict) else None
            if isinstance(data, dict) and data.get("ok") is False:
                ver = None
        except Exception:
            pass
        out = {"status": st, "ms": ms, "version": ver if st == 200 else None}
        if st != 200 or ver is None:
            out["error"] = str(b)[:200] if st != 200 else "health response has no usable version"
        return h, out
    with ThreadPoolExecutor(len(HOSTS)) as ex:
        return dict(ex.map(one, HOSTS))


def live_versions(h):
    live = {}
    for name in ("txguard", "swaprail"):
        hosts = [x for x in HOSTS if ("swaprail" in x) == (name == "swaprail")]
        available = {x: str(h[x]["version"]) for x in hosts if h[x]["status"] == 200 and h[x].get("version") is not None}
        versions = list(dict.fromkeys(available.values()))
        missing = [x for x in hosts if x not in available]
        if not versions:
            live[name] = "unavailable"
        else:
            if len(versions) == 1:
                text = versions[0]
            else:
                text = "mixed: " + ", ".join(f"{x.split('//')[1]}={v}" for x, v in available.items())
            if missing:
                text += f" ({len(missing)}/{len(hosts)} hosts unavailable)"
            live[name] = text
    return live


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
    reset_run()
    full = "--full" in sys.argv
    write = "--no-write" not in sys.argv
    t0 = time.time()
    cache = load_cache()
    previous = {}
    previous_status_error = None
    try:
        with open(STATUS) as f:
            previous = json.load(f)
        if not isinstance(previous, dict):
            raise ValueError("status.json is not an object")
    except Exception as e:
        previous = {}
        previous_status_error = str(e)

    web = ThreadPoolExecutor(2)
    health_future = web.submit(health)
    checks_future = web.submit(check402)

    latest = None
    bal = None
    try:
        latest = head_block()
    except Exception as e:
        issue("head block", e)
    balance_pool = ThreadPoolExecutor(1)

    def get_balance():
        if latest is None:
            return None
        try:
            value = rpc_retry("eth_call", [{"to": USDC, "data": "0x70a08231" + pad(WALLET)[2:]}, hex(latest)])[0]
            return int(value, 16) / 1e6
        except Exception as e:
            issue("wallet balance", e)
            return None

    balance_future = balance_pool.submit(get_balance)
    rows, source, complete, nchunks = incoming_transfers(latest, cache, full)
    inc = [r for r in rows if r["to"] == WALLET]
    payers = {}
    for r in inc:
        payers.setdefault(r["from"], []).append(r)
    profiles = payer_profiles([p for p in sorted(payers) if p not in OWN], latest, cache, full=full)
    classes = {}
    for p in sorted(payers):
        if p in OWN:
            classes[p] = {"class": "own"}
            continue
        pr = profiles[p]
        cls = "monitor" if pr["distinctRecipients"] >= MONITOR_MIN_RECIPIENTS else "non-monitor"
        if pr["failedChunks"]:
            cls = "monitor (profile incomplete)" if cls == "monitor" else "unknown (profile incomplete)"
        classes[p] = {"class": cls, **{k: pr[k] for k in ("outgoing", "distinctRecipients", "failedChunks")}}
        if pr.get("stale"):
            classes[p]["stale"] = True
    outside = [r for r in inc if r["from"] not in OWN]
    by = {}
    for p, rs in payers.items():
        by[p] = {"class": classes[p]["class"], "payments": len(rs), "usdc": round(sum(r["value"] for r in rs), 6),
                 "first": rs[0]["time"], "last": rs[-1]["time"],
                 **{k: classes[p][k] for k in ("outgoing", "distinctRecipients", "failedChunks", "stale") if k in classes[p]}}
    mon = [r for r in outside if classes[r["from"]]["class"].startswith("monitor")]
    non = [r for r in outside if classes[r["from"]]["class"].startswith("non-monitor")]
    unknown = [r for r in outside if classes[r["from"]]["class"].startswith("unknown")]
    nonpayers = {}
    for r in non:
        nonpayers[r["from"]] = nonpayers.get(r["from"], 0) + 1
    total = lambda xs: round(sum(r["value"] for r in xs), 6)
    split = {"totalUSDC": total(outside), "payments": len(outside),
             "payers": len(set(r["from"] for r in outside)),
             "monitorUSDC": total(mon), "monitorPayments": len(mon),
             "nonMonitorUSDC": total(non), "nonMonitorPayments": len(non),
             "unknownUSDC": total(unknown), "unknownPayments": len(unknown),
             "repeatNonMonitorPayers": sum(1 for v in nonpayers.values() if v >= 2),
             "complete": complete and not STATE["partialScans"] and not unknown}
    hin = sum(r["value"] for r in inc)
    bal = balance_future.result()
    balance_pool.shutdown()
    h = health_future.result()
    c = checks_future.result()
    web.shutdown()
    live = live_versions(h)
    ms = [x["ms"] for x in c if x["status"] == 402] + [v["ms"] for v in h.values()]
    now = datetime.datetime.now(ROME).isoformat(timespec="seconds")
    used = sorted(STATE["rpcUsed"])
    if any(u != PRIMARY for u in used):
        source += " (RPC fallback used)"
    bad_profiles = {p: v["class"] for p, v in classes.items() if "incomplete" in v["class"]}
    missing_ts = [r["tx"] for r in rows if r.get("time") is None]
    unavailable_hosts = [x for x, v in h.items() if v["status"] != 200 or v.get("version") is None]
    failed402 = [x for x in c if not x["ok"]]
    sources = {
        "headBlock": {"status": "ok" if latest is not None else "unavailable", "latestBlock": latest},
        "rpc": {"used": used, "fallbackUsed": any(u != PRIMARY for u in used)},
        "balance": {"status": "ok" if bal is not None else "unavailable"},
        "transfers": STATE["transfers"],
        "payerProfiles": {"status": "degraded" if bad_profiles else ("unavailable" if latest is None else "ok"),
                          "incomplete": bad_profiles},
        "timestamps": {"status": "degraded" if missing_ts else "ok", "missing": len(missing_ts)},
        "health": {"status": "ok" if not unavailable_hosts else "degraded", "unavailableHosts": unavailable_hosts},
        "paidEndpoints": {"status": "ok" if not failed402 else "degraded", "failed": len(failed402)},
        "issues": STATE["issues"],
    }
    degraded = any(v.get("status") != "ok" for v in sources.values() if isinstance(v, dict) and "status" in v)
    degraded = degraded or bool(STATE["issues"])
    if previous_status_error:
        sources["previousStatus"] = {"status": "unavailable", "error": previous_status_error}
        degraded = True
    sources["status"] = "degraded" if degraded else "ok"
    latency = {"medianMs": pct(ms, 0.5), "p95Ms": pct(ms, 0.95), "maxMs": max(ms) if ms else None}
    result = {"checkedAt": now, "latestBlock": latest, "walletUSDC": round(bal, 6) if bal is not None else None,
              "incomingTotalUSDC": round(hin, 6), "incomingTransfers": len(inc),
              "transferSource": source, "scanComplete": complete, "chunksScanned": nchunks,
              "live": live, "sources": sources,
              "outsideSplit": split, "payers": by,
              "recentIncoming": [{k: r[k] for k in ("time", "from", "value", "tx")} for r in inc[-12:]],
              "health": h, "checks402": {"passed": sum(1 for x in c if x["ok"]), "total": len(c),
                                          "failed": failed402},
              "latencyHealthAnd402Ms": latency,
              "elapsedSec": round(time.time() - t0, 1)}
    atomic_json(CACHE, cache, indent=0, sort_keys=True)
    if write:
        st = previous
        last_balance = previous.get("walletUSDC")
        last_known = previous.get("lastKnownWalletBalance")
        if last_balance is not None:
            last_known = {"usdc": last_balance, "checkedAt": previous.get("updatedAt")}
        st["updatedAt"] = now
        st["source"] = "scripts/monitor.py"
        st["walletUSDC"] = result["walletUSDC"]
        if bal is not None:
            st["lastKnownWalletBalance"] = {"usdc": result["walletUSDC"], "checkedAt": now}
        elif last_known:
            st["lastKnownWalletBalance"] = last_known
            sources["balance"]["lastKnown"] = last_known
        st["live"] = live
        st["monitorSources"] = sources
        st["outsideIncomeUSDC"] = split["totalUSDC"]
        st["outsidePayments"] = split["payments"]
        st["outsidePayers"] = split["payers"]
        st["outsideSplit"] = {**split, "basis": f"scripts/monitor.py: payer with >= {MONITOR_MIN_RECIPIENTS} distinct outgoing USDC recipients in ~30 days = automated monitor"}
        st["repeatNonMonitorPayersVerified"] = split["repeatNonMonitorPayers"]
        st["fromTopMonitor0xeda6"] = sum(r["value"] for r in inc if r["from"] == "0xeda6e1203f26d0e68a0d57c10317ae03a093d776")
        st["fromTopMonitor0xeda6"] = round(st["fromTopMonitor0xeda6"], 6)
        st["latencyPaidChallengeAndHealthMs"] = latency
        timed = [r for r in outside if r.get("time")]
        if timed:
            st["lastOutsidePaymentAt"] = max(timed, key=lambda r: r["time"])["time"]
        st["monitor"] = {k: result[k] for k in ("checkedAt", "latestBlock", "transferSource", "scanComplete", "payers", "recentIncoming", "health", "checks402", "latencyHealthAnd402Ms", "elapsedSec")}
        st["monitor"]["sources"] = sources
        atomic_json(STATUS, st, indent=2)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
