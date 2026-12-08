# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Offline tests for the gateway interceptor logic (no AWS calls).

Run: python3 -m pytest tests -q
"""
import base64
import importlib.util
import json
import os
import pathlib

HERE = pathlib.Path(__file__).resolve()
CFG = json.loads((HERE.parents[1] / "config" / "dollar-ceiling.json").read_text())

os.environ.update({
    "AWS_DEFAULT_REGION": "us-east-1",
    "TABLE_NAME": "t", "METRIC_NAMESPACE": "Test",
    "UNITS_JSON": json.dumps({"client-abc": "underwriting"}),
    "LIMITS_JSON": json.dumps({"units": {u: {"daily_usd": v["daily_usd"], "monthly_usd": v["monthly_usd"]}
                                         for u, v in CFG["units"].items()}, "default": CFG["default_limits"]}),
    "RATES_JSON": json.dumps({k: v for k, v in CFG["model_rates_usd_per_1m_tokens"].items() if k != "_note"}),
})
spec = importlib.util.spec_from_file_location("ic", HERE.parent.parent / "lambda" / "interceptor" / "handler.py")
ic = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ic)


def _jwt(claims):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"Bearer {enc({'alg': 'none'})}.{enc(claims)}.sig"


def test_jwt_client_id_decoded():
    assert ic.jwt_claims(_jwt({"client_id": "client-abc"}))["client_id"] == "client-abc"


def test_jwt_garbage_is_empty():
    assert ic.jwt_claims("Bearer nonsense") == {} and ic.jwt_claims(None) == {}


def test_header_lookup_is_case_insensitive():
    assert ic.header({"authorization": "x"}, "Authorization") == "x"


def test_verified_prices():
    # Price List API, us-east-1 Mantle standard: 20b $0.07/$0.30, 120b $0.15/$0.60 per 1M
    assert abs(ic.cost_usd("openai.gpt-oss-20b", 1_000_000, 0) - 0.07) < 1e-9
    assert abs(ic.cost_usd("openai.gpt-oss-120b", 0, 1_000_000) - 0.60) < 1e-9


def test_live_call_matches_hand_math():
    # Logged live call: 81 in, 68 out on 120b = $0.00005295
    assert round(ic.cost_usd("openai.gpt-oss-120b", 81, 68), 8) == 0.00005295


def test_unknown_model_is_priced_at_the_highest_rate():
    rates = CFG["model_rates_usd_per_1m_tokens"]
    highest = max((v for k, v in rates.items() if not k.startswith("_")), key=lambda r: r["input"] + r["output"])
    assert ic.rate_for("openai.gpt-oss-120b") == rates["openai.gpt-oss-120b"]
    assert ic.rate_for("someone.else") == highest
    assert ic.rate_for(None) == highest


def test_only_exact_priced_models_are_allowed():
    assert ic.is_priced("openai.gpt-oss-120b") and ic.is_priced("gpt-oss-20b")
    assert not ic.is_priced("some.premium-model-not-in-table")
    assert not ic.is_priced("openai.gpt-oss-20b-premium")      # a prefix of a cheap model is not enough
    assert not ic.is_priced("bedrock/some.premium-model")       # target qualified names must be listed
    assert not ic.is_priced("_note") and not ic.is_priced(None) and not ic.is_priced(42)


def test_usage_openai_and_anthropic_shapes():
    assert ic.usage_from_body({"model": "m", "usage": {"prompt_tokens": 5, "completion_tokens": 7}}) == ("m", 5, 7)
    assert ic.usage_from_body({"model": "m", "usage": {"input_tokens": 3, "output_tokens": 4}}) == ("m", 3, 4)
    assert ic.usage_from_body({}) == ("", 0, 0)
    assert ic.usage_from_body({"usage": None, "model": 5}) == ("", 0, 0)


def test_429_short_circuit_shape():
    out = ic.too_many_requests("underwriting", "DAY")
    resp = out["http"]["transformedGatewayResponse"]
    assert out["interceptorOutputVersion"] == "1.0" and resp["statusCode"] == 429
    assert json.loads(base64.b64decode(resp["body"]))["error"]["type"] == "dollar_ceiling_exceeded"


def test_pass_through_is_empty_http():
    assert ic.PASS == {"interceptorOutputVersion": "1.0", "http": {}}


# ---------- streamed responses (stream: true) ----------

# Shape of a buffered chat completions stream as the RESPONSE interceptor receives it:
# content chunks, then a final chunk carrying usage, then [DONE].
OPENAI_SSE = "".join(
    f"data: {json.dumps(c)}\n\n" for c in [
        {"id": "c1", "object": "chat.completion.chunk", "model": "openai.gpt-oss-120b",
         "choices": [{"index": 0, "delta": {"role": "assistant", "content": "Budget"}}]},
        {"id": "c1", "object": "chat.completion.chunk", "model": "openai.gpt-oss-120b",
         "choices": [{"index": 0, "delta": {"content": " alerts help."}}]},
        {"id": "c1", "object": "chat.completion.chunk", "model": "openai.gpt-oss-120b",
         "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
         "usage": {"prompt_tokens": 76, "completion_tokens": 150, "total_tokens": 226}},
    ]) + "data: [DONE]\n\n"

ANTHROPIC_SSE = (
    "event: message_start\n"
    f"data: {json.dumps({'type': 'message_start', 'message': {'model': 'claude-x', 'usage': {'input_tokens': 25, 'output_tokens': 1}}})}\n\n"
    "event: content_block_delta\n"
    f"data: {json.dumps({'type': 'content_block_delta', 'delta': {'type': 'text_delta', 'text': 'Hi'}})}\n\n"
    "event: message_delta\n"
    f"data: {json.dumps({'type': 'message_delta', 'usage': {'output_tokens': 15}})}\n\n"
    "event: message_stop\n"
    f"data: {json.dumps({'type': 'message_stop'})}\n\n")


def _b64(text):
    return base64.b64encode(text.encode()).decode()


def test_sse_usage_openai_final_chunk():
    assert ic.usage_from_sse(OPENAI_SSE) == ("openai.gpt-oss-120b", 76, 150)


def test_sse_usage_anthropic_split_events():
    assert ic.usage_from_sse(ANTHROPIC_SSE) == ("claude-x", 25, 15)


def test_response_usage_reads_stream_and_json():
    sse = {"statusCode": 200, "headers": {"Content-Type": "text/event-stream"}, "body": _b64(OPENAI_SSE)}
    assert ic.usage_from_response(sse) == ("openai.gpt-oss-120b", 76, 150)
    no_header = {"statusCode": 200, "body": _b64(OPENAI_SSE)}  # detected from the body itself
    assert ic.usage_from_response(no_header) == ("openai.gpt-oss-120b", 76, 150)
    js = {"statusCode": 200, "body": _b64(json.dumps({"model": "m", "usage": {"prompt_tokens": 1, "completion_tokens": 2}}))}
    assert ic.usage_from_response(js) == ("m", 1, 2)


def test_response_usage_none_when_unreadable():
    assert ic.usage_from_response({"body": _b64("not json")}) is None
    assert ic.usage_from_response({"body": _b64("data: {\"choices\": []}\n\ndata: [DONE]\n\n")}) is None
    assert ic.usage_from_response({"body": "%%%not base64%%%"}) is None


# ---------- REQUEST and RESPONSE handlers with AWS faked out ----------

class FakeTable:
    """Just enough of a DynamoDB Table for the interceptor's calls."""
    name = "t"

    def __init__(self):
        self.items = {}

    def put_item(self, Item):
        self.items[(Item["pk"], Item["sk"])] = dict(Item)

    def get_item(self, Key):
        item = self.items.get((Key["pk"], Key["sk"]))
        return {"Item": item} if item else {}

    def update_item(self, Key, UpdateExpression, ExpressionAttributeValues, ConditionExpression=None,
                    ExpressionAttributeNames=None, ReturnValues=None):
        k = (Key["pk"], Key["sk"])
        v = ExpressionAttributeValues
        if ConditionExpression:  # "#s = :p": flip state only if it is still PENDING
            item = self.items.get(k)
            if not item or item.get("state") != v[":p"]:
                raise ic.ClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "UpdateItem")
            item["state"] = v.get(":c") or v.get(":u")
            return {"Attributes": dict(item)}
        item = self.items.setdefault(k, {"pk": k[0], "sk": k[1], "running_total": ic.Decimal(0)})
        item["running_total"] += v[":c"]
        return {"Attributes": {"running_total": item["running_total"]}}


class FakeCloudWatch:
    def __init__(self):
        self.data = []

    def put_metric_data(self, Namespace, MetricData):
        self.data.extend(MetricData)

    def names(self):
        return [d["MetricName"] for d in self.data]


def _fakes(monkeypatch):
    table, cw = FakeTable(), FakeCloudWatch()
    monkeypatch.setattr(ic, "_TABLE", table)
    monkeypatch.setattr(ic, "_cw", cw)
    monkeypatch.setattr(ic, "_blocked_window", lambda unit, day, month: None)
    return table, cw


def _request(model, stream=False):
    body = {"model": model, "messages": [{"role": "user", "content": "hi"}]}
    if stream:
        body["stream"] = True
    return {"gatewayRequest": {"headers": {"Authorization": _jwt({"client_id": "client-abc"})},
                               "body": _b64(json.dumps(body))}}


def test_request_refuses_unpriced_model(monkeypatch):
    table, cw = _fakes(monkeypatch)
    out = ic.on_request(_request("some.premium-model-not-in-table"), "r1")
    resp = out["http"]["transformedGatewayResponse"]
    assert resp["statusCode"] == 400
    assert json.loads(base64.b64decode(resp["body"]))["error"]["type"] == "model_not_allowed"
    assert ("REQ#r1", "META") not in table.items and "RefusedModelRequests" in cw.names()


def test_request_refuses_unreadable_body(monkeypatch):
    _fakes(monkeypatch)
    req = {"gatewayRequest": {"headers": {}, "body": _b64("not json")}}
    assert ic.on_request(req, "r1")["http"]["transformedGatewayResponse"]["statusCode"] == 400


def test_request_allows_priced_model_and_records_it(monkeypatch):
    table, _ = _fakes(monkeypatch)
    assert ic.on_request(_request("openai.gpt-oss-20b"), "r1") == ic.PASS
    rec = table.items[("REQ#r1", "META")]
    assert rec["unit"] == "underwriting" and rec["model"] == "openai.gpt-oss-20b" and rec["state"] == "PENDING"


def test_request_without_body_passes(monkeypatch):
    _fakes(monkeypatch)  # for example GET /inference/v1/models, which calls no model
    assert ic.on_request({"gatewayRequest": {"headers": {}}}, "r1") == ic.PASS


def test_streamed_call_is_counted(monkeypatch):
    table, _ = _fakes(monkeypatch)
    ic.on_request(_request("openai.gpt-oss-120b", stream=True), "r1")
    resp = {"gatewayResponse": {"statusCode": 200, "headers": {"Content-Type": "text/event-stream"},
                                "body": _b64(OPENAI_SSE)}}
    assert ic.on_response(resp, "r1") == ic.PASS
    assert table.items[("REQ#r1", "META")]["state"] == "COUNTED"
    day, month = ic.periods(ic.datetime.now(ic.timezone.utc))
    expected = ic.cost_usd("openai.gpt-oss-120b", 76, 150)
    assert abs(float(table.items[("UNIT#underwriting", f"DAY#{day}")]["running_total"]) - expected) < 1e-12
    assert expected > 0


def test_cost_uses_the_model_request_allowed(monkeypatch):
    table, _ = _fakes(monkeypatch)
    ic.on_request(_request("openai.gpt-oss-120b"), "r1")
    body = {"model": "openai.gpt-oss-20b", "usage": {"prompt_tokens": 1000, "completion_tokens": 1000}}
    ic.on_response({"gatewayResponse": {"statusCode": 200, "body": _b64(json.dumps(body))}}, "r1")
    day, _ = ic.periods(ic.datetime.now(ic.timezone.utc))
    total = float(table.items[("UNIT#underwriting", f"DAY#{day}")]["running_total"])
    assert abs(total - ic.cost_usd("openai.gpt-oss-120b", 1000, 1000)) < 1e-12


def test_retry_counts_once(monkeypatch):
    table, _ = _fakes(monkeypatch)
    ic.on_request(_request("openai.gpt-oss-120b"), "r1")
    resp = {"gatewayResponse": {"statusCode": 200, "body": _b64(OPENAI_SSE)}}
    ic.on_response(resp, "r1")
    ic.on_response(resp, "r1")
    day, _ = ic.periods(ic.datetime.now(ic.timezone.utc))
    total = float(table.items[("UNIT#underwriting", f"DAY#{day}")]["running_total"])
    assert abs(total - ic.cost_usd("openai.gpt-oss-120b", 76, 150)) < 1e-12


def test_unreadable_200_is_flagged_not_dropped(monkeypatch):
    table, cw = _fakes(monkeypatch)
    ic.on_request(_request("openai.gpt-oss-120b"), "r1")
    ic.on_response({"gatewayResponse": {"statusCode": 200, "body": _b64("garbled")}}, "r1")
    assert table.items[("REQ#r1", "META")]["state"] == "UNCOUNTED"
    assert "UncountedResponses" in cw.names()


def test_200_without_request_record_is_flagged(monkeypatch):
    _, cw = _fakes(monkeypatch)
    ic.on_response({"gatewayResponse": {"statusCode": 200, "body": _b64(OPENAI_SSE)}}, "missing")
    assert "UncountedResponses" in cw.names()


def test_error_responses_are_not_counted(monkeypatch):
    table, cw = _fakes(monkeypatch)
    ic.on_request(_request("openai.gpt-oss-120b"), "r1")
    ic.on_response({"gatewayResponse": {"statusCode": 429, "body": _b64("{}")}}, "r1")
    assert table.items[("REQ#r1", "META")]["state"] == "PENDING" and cw.names() == []
