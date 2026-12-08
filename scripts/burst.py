#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Push one team over its dollar ceiling through the live gateway and time the cutoff.

Calls the gateway's /inference path directly with the team's own Cognito token
(real model calls), while a second team keeps calling. Stops at the first 429.

Records: calls until the cap was crossed, the last 200 and first 429 timestamps,
spend reached vs the cap (read from DynamoDB), and how the other team did.

Usage:
  burst.py --hot underwriting --cold servicing [--workers 4] [--max-calls 2000]
Reads stack outputs from outputs.json (written by cdk deploy --outputs-file outputs.json). Writes run-<time>.json.
"""
import argparse
import base64
import http.client
import json
import pathlib
import secrets
import threading
import time
from urllib.parse import urlsplit

import boto3


def https_post(url, body, headers, timeout):
    """POST over HTTPS only. Returns (status, body bytes, headers). Refuses any other scheme."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError(f"Only https URLs are allowed: {url!r}")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=timeout)
    try:
        conn.request("POST", path, body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read(), dict(resp.getheaders())
    finally:
        conn.close()

HERE = pathlib.Path(__file__).resolve()
REPO = HERE.parents[1]
OUT = json.loads((REPO / "outputs.json").read_text())["AIGatewayDollarCeiling"]
CFG = json.loads((REPO / "config" / "dollar-ceiling.json").read_text())
REGION = CFG["region"]
cognito = boto3.client("cognito-idp", region_name=REGION)
table = boto3.resource("dynamodb", region_name=REGION).Table(OUT["TableName"])


def client_id(unit):
    return OUT[f"ClientId{unit.replace('-', '')}"]


def token(unit):
    cid = client_id(unit)
    secret = cognito.describe_user_pool_client(UserPoolId=OUT["UserPoolId"], ClientId=cid)["UserPoolClient"]["ClientSecret"]
    basic = base64.b64encode(f"{cid}:{secret}".encode()).decode()
    status, raw, _ = https_post(OUT["TokenUrl"], b"grant_type=client_credentials&scope=ai-gateway/invoke",
                                {"Authorization": f"Basic {basic}",
                                 "Content-Type": "application/x-www-form-urlencoded"}, timeout=10)
    if status != 200:
        raise RuntimeError(f"Token request failed with HTTP {status}")
    return json.loads(raw)["access_token"]


def call(tok):
    body = {"model": secrets.choice(CFG["traffic"]["models"]), "max_tokens": CFG["traffic"]["max_tokens"],
            "messages": [{"role": "user", "content": "Write three sentences about budgeting for cloud costs."}]}
    status, raw, headers = https_post(f"{OUT['GatewayUrl']}/inference/v1/chat/completions",
                                      json.dumps(body).encode(),
                                      {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
                                      timeout=60)
    if status == 200:
        return status, headers
    return status, {"body": raw[:400].decode(errors="replace"), **headers}


def spend(unit):
    day = time.strftime("%Y-%m-%d", time.gmtime())
    item = table.get_item(Key={"pk": f"UNIT#{unit}", "sk": f"DAY#{day}"}).get("Item") or {}
    return float(item.get("running_total", 0)), int(item.get("calls", 0))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hot", default="underwriting")
    ap.add_argument("--cold", default="servicing")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--max-calls", type=int, default=2000)
    a = ap.parse_args()
    cap = CFG["units"][a.hot]["daily_usd"]
    hot_tok, cold_tok = token(a.hot), token(a.cold)
    start_spend, _ = spend(a.hot)

    lock = threading.Lock()
    state = {"calls": 0, "ok": 0, "last_200": None, "first_429": None, "first_429_info": None, "other": {}}
    stop = threading.Event()

    def hot_worker():
        while not stop.is_set():
            with lock:
                if state["calls"] >= a.max_calls:
                    stop.set()
                    return
                state["calls"] += 1
            code, info = call(hot_tok)
            now = time.time()
            with lock:
                if code == 200:
                    state["ok"] += 1
                    state["last_200"] = now
                elif code == 429 and state["first_429"] is None:
                    state["first_429"] = now
                    state["first_429_info"] = info
                    stop.set()
                else:
                    state["other"][str(code)] = state["other"].get(str(code), 0) + 1

    cold = {"200": 0, "other": {}}

    def cold_worker():
        while not stop.is_set():
            code, _ = call(cold_tok)
            if code == 200:
                cold["200"] += 1
            else:
                cold["other"][str(code)] = cold["other"].get(str(code), 0) + 1
            time.sleep(1)

    t0 = time.time()
    threads = [threading.Thread(target=hot_worker) for _ in range(a.workers)] + [threading.Thread(target=cold_worker)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    time.sleep(2)
    reached, counted_calls = spend(a.hot)
    # Calls after the 429 are what the cutoff protects against; probe a few to confirm it holds.
    after = [call(hot_tok)[0] for _ in range(3)]
    result = {
        "hot_unit": a.hot, "cap_usd": cap, "spend_at_start_usd": round(start_spend, 6),
        "hot_calls_sent": state["calls"], "hot_200s": state["ok"], "hot_other_codes": state["other"],
        "seconds_to_first_429": round(state["first_429"] - t0, 1) if state["first_429"] else None,
        "gap_last_200_to_first_429_s": round(state["first_429"] - state["last_200"], 2)
            if state["first_429"] and state["last_200"] else None,
        "spend_reached_usd": round(reached, 6), "overshoot_pct": round((reached / cap - 1) * 100, 1),
        "counted_calls_today": counted_calls, "probe_codes_after_block": after,
        "first_429_response": state["first_429_info"], "cold_unit": a.cold, "cold_results": cold,
    }
    print(json.dumps(result, indent=2))
    (HERE.parent.parent / f"run-{time.strftime('%Y%m%d-%H%M%S')}.json").write_text(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
