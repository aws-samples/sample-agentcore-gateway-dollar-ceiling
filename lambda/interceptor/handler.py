# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
AgentCore Gateway interceptor: daily and monthly dollar ceiling per team.

One Lambda handles both interception points on an inference target:

REQUEST  (before the model is called)
  - reads the caller's team from the JWT the gateway already validated
    (client_id claim mapped to a unit in config),
  - if the team is blocked for today or this month, returns a 429 to the caller
    without calling the model (a short-circuit, so no model spend),
  - refuses (400) any model that is not in the rate table, by exact name, so a
    caller can't pick a model that would be priced below what it costs,
  - otherwise records request_id -> team and model so the RESPONSE step knows
    who called and what to charge.

RESPONSE (after the model answers)
  - looks up the team and model by request_id,
  - reads the real token usage from the response body: a JSON body, or the
    server sent event stream when the caller asked for stream: true (the
    gateway buffers the whole stream before it calls the interceptor),
  - prices it with the model rate table and adds it to the DAY and MONTH totals,
  - blocks the team as soon as a total crosses its cap,
  - publishes spend and token metrics to CloudWatch.
  A 200 response whose cost can't be read is never dropped silently: the request
  is marked UNCOUNTED, a warning is logged and the UncountedResponses metric
  (alarmed in the stack) is emitted.

The gateway may retry interceptor calls, so counting is idempotent: the
request record is flipped to COUNTED with a conditional write, and only the
writer that wins the flip adds the cost.

Env:
  TABLE_NAME, METRIC_NAMESPACE
  UNITS_JSON        {"<client_id>": "<unit>"}
  LIMITS_JSON       {"units": {unit: {"daily_usd", "monthly_usd"}}, "default": {...}}
  RATES_JSON        {"<exact model id>": {"input", "output"}} USD per 1M tokens. Also the
                    allowlist: only these model ids can be called.
"""

import base64
import json
import logging
import os
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import boto3
from botocore.exceptions import ClientError

log = logging.getLogger()
log.setLevel(logging.INFO)

_ddb = boto3.resource("dynamodb")
_cw = boto3.client("cloudwatch")
_TABLE = _ddb.Table(os.environ["TABLE_NAME"])
_NS = os.environ["METRIC_NAMESPACE"]
_UNITS = json.loads(os.environ["UNITS_JSON"])
_LIMITS = json.loads(os.environ["LIMITS_JSON"])
_RATES = json.loads(os.environ["RATES_JSON"])

PASS = {"interceptorOutputVersion": "1.0", "http": {}}


# ---------- pure helpers (unit tested) ----------

def jwt_claims(auth_header):
    """Decode JWT claims without verifying; the gateway already verified the token."""
    if not auth_header:
        return {}
    token = auth_header.split(" ", 1)[-1]
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except (IndexError, ValueError):
        return {}


def header(headers, name):
    for k, v in (headers or {}).items():
        if k.lower() == name.lower():
            return v
    return None


def priced_models():
    return {k for k in _RATES if not k.startswith("_")}


def is_priced(model):
    """Exact match only. A prefix match would let 'cheap-model-premium' borrow a cheap price."""
    return isinstance(model, str) and model in priced_models()


def rate_for(model):
    """The model's own rate. A model not in the table (which REQUEST already refuses)
    is priced at the highest rate in the table, so a gap can only overstate spend."""
    if is_priced(model):
        return _RATES[model]
    return max((_RATES[m] for m in priced_models()), key=lambda r: r["input"] + r["output"])


def cost_usd(model, input_tokens, output_tokens):
    r = rate_for(model)
    return input_tokens / 1e6 * r["input"] + output_tokens / 1e6 * r["output"]


def usage_from_body(body):
    """Token usage from an OpenAI chat completions, OpenAI responses or Anthropic messages body."""
    u = body.get("usage")
    u = u if isinstance(u, dict) else {}
    in_tok = u.get("prompt_tokens", u.get("input_tokens", 0)) or 0
    out_tok = u.get("completion_tokens", u.get("output_tokens", 0)) or 0
    model = body.get("model")
    return (model if isinstance(model, str) else ""), int(in_tok), int(out_tok)


def usage_from_sse(text):
    """Token usage from a server sent event stream (stream: true).

    OpenAI chat completions put usage in the last data chunk. OpenAI responses put it in
    response.completed. Anthropic messages split it: input in message_start, cumulative
    output in message_delta. Taking the largest value seen for each covers all three.
    """
    model, in_tok, out_tok = "", 0, 0
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("data:"):
            continue
        data = line[5:].strip()
        if not data or data == "[DONE]":
            continue
        try:
            event = json.loads(data)
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        for part in (event, event.get("response"), event.get("message")):
            if isinstance(part, dict):
                m, i, o = usage_from_body(part)
                model = model or m
                in_tok, out_tok = max(in_tok, i), max(out_tok, o)
    return model, in_tok, out_tok


def usage_from_response(resp):
    """(model, input_tokens, output_tokens) from a gateway response, JSON or streamed.
    Returns None when the body can't be read or holds no token usage."""
    try:
        raw = base64.b64decode(resp["body"]).decode("utf-8")
    except (ValueError, TypeError, KeyError):
        return None
    content_type = (header(resp.get("headers"), "Content-Type") or resp.get("contentType") or "").lower()
    if "text/event-stream" in content_type or raw.lstrip().startswith(("data:", "event:")):
        usage = usage_from_sse(raw)
    else:
        try:
            body = json.loads(raw)
        except ValueError:
            return None
        if not isinstance(body, dict):
            return None
        usage = usage_from_body(body)
    return usage if usage[1] or usage[2] else None


def request_model(req):
    """(has_body, model) from the gateway request. The body is base64 JSON on inference targets."""
    encoded = req.get("body")
    if not encoded:
        return False, None
    try:
        payload = json.loads(base64.b64decode(encoded))
    except (ValueError, TypeError):
        return True, None
    model = payload.get("model") if isinstance(payload, dict) else None
    return True, model if isinstance(model, str) else None


def limits_for(unit):
    return _LIMITS["units"].get(unit, _LIMITS["default"])


def periods(now):
    return now.strftime("%Y-%m-%d"), now.strftime("%Y-%m")


def b64json(obj):
    return base64.b64encode(json.dumps(obj).encode()).decode()


def too_many_requests(unit, window):
    return error_response(429, "dollar_ceiling_exceeded",
                          f"Team '{unit}' reached its {window.lower()} spend ceiling. Resets next period.",
                          {"X-Dollar-Ceiling": f"{unit};{window.lower()}"})


def model_not_allowed(model):
    return error_response(400, "model_not_allowed",
                          f"Model {model!r} has no price under this gateway's dollar ceiling. "
                          f"Allowed: {', '.join(sorted(priced_models()))}.")


def error_response(status, error_type, message, headers=None):
    return {
        "interceptorOutputVersion": "1.0",
        "http": {"transformedGatewayResponse": {
            "statusCode": status,
            "contentType": "application/json",
            "headers": headers or {},
            "body": b64json({"error": {"type": error_type, "message": message}}),
        }},
    }


# ---------- AWS side effects ----------

def _request_id(context):
    cc = getattr(context, "client_context", None)
    custom = getattr(cc, "custom", None) or {}
    return custom.get("REQUEST_ID")


def _blocked_window(unit, day, month):
    resp = _ddb.batch_get_item(RequestItems={_TABLE.name: {"Keys": [
        {"pk": f"UNIT#{unit}", "sk": f"BLOCK#DAY#{day}"},
        {"pk": f"UNIT#{unit}", "sk": f"BLOCK#MONTH#{month}"},
    ]}})
    items = resp["Responses"].get(_TABLE.name, [])
    return items[0]["sk"].split("#")[1] if items else None


def _metric(name, unit, value, model=None):
    dims = [{"Name": "Unit", "Value": unit}]
    data = [{"MetricName": name, "Dimensions": dims, "Value": value, "Unit": "None"}]
    if model:
        data.append({"MetricName": name, "Dimensions": dims + [{"Name": "Model", "Value": model}],
                     "Value": value, "Unit": "None"})
    return data


def on_request(http, request_id):
    req = http.get("gatewayRequest") or {}
    claims = jwt_claims(header(req.get("headers"), "Authorization"))
    client_id = claims.get("client_id") or claims.get("azp") or claims.get("sub")
    unit = _UNITS.get(client_id, "unassigned")
    now = datetime.now(timezone.utc)
    day, month = periods(now)

    window = _blocked_window(unit, day, month)
    if window:
        _cw.put_metric_data(Namespace=_NS, MetricData=_metric("BlockedRequests", unit, 1))
        log.info(json.dumps({"event": "blocked", "unit": unit, "window": window, "request_id": request_id}))
        return too_many_requests(unit, window)

    # Only models with a price can be called. Without this, a caller could name any model the
    # connector can reach and be charged a lower rate than it really costs.
    has_body, model = request_model(req)
    if has_body and not is_priced(model):
        _cw.put_metric_data(Namespace=_NS, MetricData=_metric("RefusedModelRequests", unit, 1))
        log.info(json.dumps({"event": "model_refused", "unit": unit, "model": str(model)[:100],
                             "request_id": request_id}))
        return model_not_allowed(model)

    if request_id:
        item = {
            "pk": f"REQ#{request_id}", "sk": "META", "unit": unit, "state": "PENDING",
            "expires_at": int((now + timedelta(hours=1)).timestamp()),
        }
        if model:
            item["model"] = model
        _TABLE.put_item(Item=item)
    return PASS


def _request_record(request_id):
    return _TABLE.get_item(Key={"pk": f"REQ#{request_id}", "sk": "META"}).get("Item")


def _uncounted(request_id, reason):
    """A successful call whose cost could not be read. Never drop it silently: mark the
    request, log a warning and emit a metric that the stack alarms on."""
    unit = "unknown"
    if request_id:
        try:
            unit = _TABLE.update_item(
                Key={"pk": f"REQ#{request_id}", "sk": "META"},
                UpdateExpression="SET #s = :u, reason = :r",
                ConditionExpression="#s = :p",
                ExpressionAttributeNames={"#s": "state"},
                ExpressionAttributeValues={":u": "UNCOUNTED", ":r": reason, ":p": "PENDING"},
                ReturnValues="ALL_NEW",
            )["Attributes"]["unit"]
        except ClientError as e:
            if e.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
            if _request_record(request_id):
                return PASS  # already handled by an earlier (retried) invocation
            reason = f"{reason}; no request record"
    _cw.put_metric_data(Namespace=_NS, MetricData=[
        {"MetricName": "UncountedResponses", "Value": 1, "Unit": "Count"},
        {"MetricName": "UncountedResponses", "Dimensions": [{"Name": "Unit", "Value": unit}],
         "Value": 1, "Unit": "Count"}])
    log.warning(json.dumps({"event": "uncounted", "unit": unit, "reason": reason, "request_id": request_id}))
    return PASS


def on_response(http, request_id):
    resp = http.get("gatewayResponse") or {}
    if resp.get("statusCode") != 200:
        return PASS  # nothing billable came back
    if not request_id:
        return _uncounted(None, "no request id")
    if not resp.get("body"):
        return _uncounted(request_id, "empty body")
    usage = usage_from_response(resp)
    if usage is None:
        return _uncounted(request_id, "no token usage in response")
    response_model, in_tok, out_tok = usage

    # Idempotency: only the invocation that flips PENDING -> COUNTED adds the cost.
    try:
        rec = _TABLE.update_item(
            Key={"pk": f"REQ#{request_id}", "sk": "META"},
            UpdateExpression="SET #s = :c",
            ConditionExpression="#s = :p",
            ExpressionAttributeNames={"#s": "state"},
            ExpressionAttributeValues={":c": "COUNTED", ":p": "PENDING"},
            ReturnValues="ALL_NEW",
        )["Attributes"]
    except ClientError as e:
        if e.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise
        if _request_record(request_id):
            return PASS  # already counted by an earlier (retried) invocation
        return _uncounted(request_id, "no request record")
    unit = rec["unit"]
    # Price the model REQUEST checked against the rate table, not whatever the response says.
    model = rec.get("model") or response_model

    now = datetime.now(timezone.utc)
    day, month = periods(now)
    cost = cost_usd(model, in_tok, out_tok)
    exp = int((now + timedelta(days=40)).timestamp())
    totals = {}
    for window, period in (("DAY", day), ("MONTH", month)):
        totals[window] = float(_TABLE.update_item(
            Key={"pk": f"UNIT#{unit}", "sk": f"{window}#{period}"},
            UpdateExpression="ADD running_total :c, input_tokens :i, output_tokens :o, calls :one SET expires_at = :e",
            ExpressionAttributeValues={":c": Decimal(str(round(cost, 10))), ":i": in_tok, ":o": out_tok,
                                       ":one": 1, ":e": exp},
            ReturnValues="UPDATED_NEW",
        )["Attributes"]["running_total"])

    lim = limits_for(unit)
    for window, period, limit in (("DAY", day, lim["daily_usd"]), ("MONTH", month, lim["monthly_usd"])):
        if totals[window] > limit:
            _TABLE.put_item(Item={
                "pk": f"UNIT#{unit}", "sk": f"BLOCK#{window}#{period}", "blocked_at": now.isoformat(),
                "reason": f"{window.lower()} ceiling crossed inline", "total_usd": Decimal(str(totals[window])),
                "expires_at": exp,
            })
            log.info(json.dumps({"event": "ceiling_crossed", "unit": unit, "window": window,
                                 "total_usd": totals[window], "limit_usd": limit}))

    _cw.put_metric_data(Namespace=_NS, MetricData=(
        _metric("DailySpendUSD", unit, totals["DAY"]) + _metric("MonthlySpendUSD", unit, totals["MONTH"])
        + _metric("CallCostUSD", unit, cost, model) + _metric("InputTokens", unit, in_tok, model)
        + _metric("OutputTokens", unit, out_tok, model)))
    log.info(json.dumps({"event": "counted", "unit": unit, "model": model, "input_tokens": in_tok,
                         "output_tokens": out_tok, "cost_usd": round(cost, 8),
                         "daily_total_usd": round(totals["DAY"], 6), "request_id": request_id}))
    return PASS


def handler(event, context=None):
    http = event.get("http") or {}
    request_id = _request_id(context)
    if "gatewayResponse" in http and http.get("gatewayResponse") is not None:
        return on_response(http, request_id)
    return on_request(http, request_id)
