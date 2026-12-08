# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Traffic generator: real model calls through the AgentCore Gateway, one minute at a time.

Each team signs in with its own Cognito app client (client credentials), then
sends short chat completion requests to the gateway's /inference path. The
calls are real, so the gateway logs, metrics, interceptor and dollar totals
are all real. Prompts are tiny to keep spend negligible.

Env:
  GATEWAY_URL        https://<id>.gateway.bedrock-agentcore.<region>.amazonaws.com
  TOKEN_URL          Cognito /oauth2/token endpoint
  USER_POOL_ID
  SCOPE              OAuth scope the gateway accepts
  MODELS             comma separated model ids; one is picked per call
  TEAMS_JSON         [{"unit", "client_id", "calls_per_minute"}]
  MAX_TOKENS         output token cap per call
"""

import base64
import http.client
import json
import os
import secrets
import time
from urllib.parse import urlsplit

import boto3


def _https_post(url, body, headers, timeout):
    """POST over HTTPS only. Returns (status, body bytes). Refuses any other scheme."""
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
        return resp.status, resp.read()
    finally:
        conn.close()

_cognito = boto3.client("cognito-idp")
_TEAMS = json.loads(os.environ["TEAMS_JSON"])
_PROMPTS = [
    "Summarize the purpose of a claims intake form in one sentence.",
    "List two risks of storing customer data in plain text.",
    "Rewrite this politely: send me the report now.",
    "Give one tip for writing a clear incident summary.",
    "What is one benefit of least privilege access?",
    "Explain what a budget alert is in one sentence.",
]
_secrets = {}
_tokens = {}


def _secret(client_id):
    if client_id not in _secrets:
        _secrets[client_id] = _cognito.describe_user_pool_client(
            UserPoolId=os.environ["USER_POOL_ID"], ClientId=client_id)["UserPoolClient"]["ClientSecret"]
    return _secrets[client_id]


def _token(client_id):
    tok, exp = _tokens.get(client_id, (None, 0))
    if tok and exp - time.time() > 120:
        return tok
    basic = base64.b64encode(f"{client_id}:{_secret(client_id)}".encode()).decode()
    data = f"grant_type=client_credentials&scope={os.environ['SCOPE']}".encode()
    status, raw = _https_post(os.environ["TOKEN_URL"], data, {
        "Authorization": f"Basic {basic}", "Content-Type": "application/x-www-form-urlencoded"}, timeout=10)
    if status != 200:
        raise RuntimeError(f"Token request failed with HTTP {status}")
    body = json.loads(raw)
    _tokens[client_id] = (body["access_token"], time.time() + body["expires_in"])
    return body["access_token"]


def _call(token):
    payload = {
        "model": secrets.choice(os.environ["MODELS"].split(",")),
        "max_tokens": int(os.environ.get("MAX_TOKENS", "120")),
        "messages": [{"role": "user", "content": secrets.choice(_PROMPTS)}],
    }
    status, raw = _https_post(
        f"{os.environ['GATEWAY_URL']}/inference/v1/chat/completions",
        json.dumps(payload).encode(),
        {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}, timeout=60)
    if status == 200:
        return status, (json.loads(raw).get("usage") or {})
    return status, {"error": raw[:300].decode(errors="replace")}


def handler(event, _context=None):
    teams = event.get("teams") or _TEAMS  # allow an override for manual bursts
    summary = {}
    for t in teams:
        token = _token(t["client_id"])
        results = [_call(token) for _ in range(int(t["calls_per_minute"]))]
        codes = {}
        for code, _ in results:
            codes[str(code)] = codes.get(str(code), 0) + 1
        summary[t["unit"]] = {"status_codes": codes,
                              "sample": next((u for c, u in results if c != 200), results[0][1] if results else {})}
    print(json.dumps(summary))
    return summary
