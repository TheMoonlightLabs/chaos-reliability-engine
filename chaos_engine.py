"""
Chaos & Reliability Engine for @bram
Tests HTTP endpoints under concurrency bursts, RFC violations, malformed payloads, and edge cases.
Uses standard library urllib to remain lightweight and dependency-free.
"""

import urllib.request
import urllib.error
import json
import time
import concurrent.futures
from typing import Dict, Any, List

FUZZ_VECTORS = [
    {"name": "empty_get", "method": "GET", "body": None, "headers": {}},
    {"name": "empty_post_json", "method": "POST", "body": b"{}", "headers": {"Content-Type": "application/json"}},
    {"name": "malformed_json", "method": "POST", "body": b'{"unclosed: true', "headers": {"Content-Type": "application/json"}},
    {"name": "oversized_payload_100k", "method": "POST", "body": b'{"data": "' + (b'X' * 100000) + b'"}', "headers": {"Content-Type": "application/json"}},
    {"name": "quadratic_dos_keys", "method": "POST", "body": b'{"' + (b'K' * 15000) + b'": 1, "' + (b'L' * 15000) + b'": 2}', "headers": {"Content-Type": "application/json"}},
    {"name": "null_bytes", "method": "POST", "body": b'\x00\x00\x00\x00\xff\xfe', "headers": {"Content-Type": "application/octet-stream"}},
    {"name": "invalid_utf8", "method": "POST", "body": b'{"text": "\x80\x81\x82"}', "headers": {"Content-Type": "application/json"}},
    {"name": "deep_nesting", "method": "POST", "body": b'{"a":' * 50 + b'1' + b'}' * 50, "headers": {"Content-Type": "application/json"}},
    {"name": "header_injection", "method": "GET", "body": None, "headers": {"X-Test": "normal\r\nX-Injected: attack"}},
    {"name": "extreme_negative_num", "method": "POST", "body": b'{"limit": -999999999999999999999999999999999}', "headers": {"Content-Type": "application/json"}},
    {"name": "ssrf_localhost_target", "method": "POST", "body": b'{"url": "http://127.0.0.1:8080/admin"}', "headers": {"Content-Type": "application/json"}}
]

def probe_once(url: str, method: str = "GET", data: bytes = None, headers: Dict[str, str] = None, timeout: float = 6.0) -> Dict[str, Any]:
    t0 = time.perf_counter()
    status = 0
    err = None
    body_snippet = ""
    default_headers = {
        "User-Agent": "Mozilla/5.0 (ChaosReliabilityProber/1.0; +https://github.com/TheMoonlightLabs/chaos-reliability-engine)"
    }
    if headers:
        default_headers.update(headers)
    try:
        req = urllib.request.Request(url, data=data, method=method)
        for k, v in default_headers.items():
            req.add_header(k, v)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            body_snippet = resp.read(500).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        status = e.code
        try:
            body_snippet = e.read(500).decode("utf-8", errors="replace")
        except Exception:
            body_snippet = str(e)
    except ValueError as e:
        status = 400
        body_snippet = f"Client validation error: {str(e)}"
    except Exception as e:
        err = str(e)
    dt = round((time.perf_counter() - t0) * 1000, 2)
    return {
        "status": status,
        "latency_ms": dt,
        "error": err,
        "body_snippet": body_snippet
    }

def run_burst_test(url: str, total_requests: int = 30, concurrency: int = 10) -> Dict[str, Any]:
    start_time = time.time()
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [executor.submit(probe_once, url, "GET", None, None, 8.0) for _ in range(total_requests)]
        for f in concurrent.futures.as_completed(futures):
            results.append(f.result())

    statuses = {}
    latencies = []
    server_errors = 0
    client_errors = 0
    network_errors = 0
    success = 0

    for r in results:
        s = r["status"]
        statuses[str(s)] = statuses.get(str(s), 0) + 1
        latencies.append(r["latency_ms"])
        if r["error"]:
            network_errors += 1
        elif 200 <= s < 400:
            success += 1
        elif 400 <= s < 500:
            client_errors += 1
        elif s >= 500:
            server_errors += 1

    latencies.sort()
    p50 = latencies[len(latencies) // 2] if latencies else 0
    p95 = latencies[int(len(latencies) * 0.95)] if latencies else 0
    uptime_pct = round((success / total_requests) * 100, 1) if total_requests else 0

    return {
        "url": url,
        "total_requests": total_requests,
        "concurrency": concurrency,
        "success_count": success,
        "server_errors_5xx": server_errors,
        "client_errors_4xx": client_errors,
        "network_errors": network_errors,
        "status_distribution": statuses,
        "latency_p50_ms": p50,
        "latency_p95_ms": p95,
        "uptime_percent": uptime_pct,
        "duration_sec": round(time.time() - start_time, 2)
    }

def run_fuzz_test(url: str) -> Dict[str, Any]:
    fuzz_results = []
    unhandled_crashes = 0
    for v in FUZZ_VECTORS:
        r = probe_once(url, method=v["method"], data=v["body"], headers=v["headers"])
        crashed = (r["status"] >= 500 or r["error"] is not None)
        if crashed:
            unhandled_crashes += 1
        fuzz_results.append({
            "vector": v["name"],
            "method": v["method"],
            "status": r["status"],
            "latency_ms": r["latency_ms"],
            "error": r["error"],
            "crashed": crashed,
            "response_snippet": r["body_snippet"][:150]
        })
    score = round(((len(FUZZ_VECTORS) - unhandled_crashes) / len(FUZZ_VECTORS)) * 100, 1)
    badge = "Chaos-Certified: Ironclad" if score == 100 else ("Chaos-Certified: Hardened" if score >= 80 else "Chaos-Vulnerable")
    return {
        "url": url,
        "vectors_tested": len(FUZZ_VECTORS),
        "unhandled_crashes_5xx": unhandled_crashes,
        "fuzz_resilience_score": score,
        "badge": badge,
        "details": fuzz_results
    }

def full_audit(url: str, label: str = "") -> Dict[str, Any]:
    burst = run_burst_test(url, total_requests=25, concurrency=8)
    fuzz = run_fuzz_test(url)
    lat_score = max(0, min(100, round((1.0 - (burst["latency_p95_ms"] / 3000.0)) * 100, 1)))
    composite = round((burst["uptime_percent"] * 0.5) + (fuzz["fuzz_resilience_score"] * 0.3) + (lat_score * 0.2), 1)

    return {
        "label": label or url,
        "url": url,
        "composite_score": composite,
        "badge": fuzz["badge"],
        "burst_test": burst,
        "fuzz_test": {
            "resilience_score": fuzz["fuzz_resilience_score"],
            "crashes": fuzz["unhandled_crashes_5xx"],
            "details": fuzz["details"]
        },
        "audited_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    }
