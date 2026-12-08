# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Enforcement Lambda: cuts a unit off when its daily or monthly dollar alarm fires.

Triggered by EventBridge only for this build's cap alarms (the rule filters on
the alarm name prefix). It reads the unit and the window (daily or monthly)
from the alarm payload and writes a block item for the current period. The
interceptor rejects that unit's calls until the period rolls over; the item
also carries a TTL so DynamoDB cleans it up.

Actions:
  (a) Implemented: block item the interceptor honors. Safe, reversible, and it
      genuinely stops traffic in this reference build.
  (b) Production hook: set the unit's AgentCore Gateway token per minute limit
      to 0 (instant cutoff). Needs a live gateway, so it is left as a hook.
  (c) Production backstop: AWS Budgets budget action (IAM or SCP deny). Lags
      8 to 24 hours, so it is a safety net only.

Env:
  TABLE_NAME  DynamoDB table
"""

import json
import os
from datetime import datetime, timedelta, timezone

import boto3

_TABLE = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])


def parse_alarm(event):
    """Return (unit, window) from a CloudWatch alarm state change event,
    or from a direct test event {"unit": "...", "window": "DAY"}."""
    if "unit" in event:
        return event["unit"], event.get("window", "DAY")
    try:
        metric = event["detail"]["configuration"]["metrics"][0]["metricStat"]["metric"]
        unit = metric["dimensions"]["Unit"]
        window = "MONTH" if metric["name"].startswith("Monthly") else "DAY"
        return unit, window
    except (KeyError, IndexError, TypeError):
        return None, None


def handler(event, _context=None):
    unit, window = parse_alarm(event)
    if not unit:
        return {"ok": False, "reason": "no Unit dimension in event", "event": json.dumps(event)[:500]}

    now = datetime.now(timezone.utc)
    period = now.strftime("%Y-%m-%d") if window == "DAY" else now.strftime("%Y-%m")
    _TABLE.put_item(Item={
        "pk": f"UNIT#{unit}",
        "sk": f"BLOCK#{window}#{period}",
        "blocked_at": now.isoformat(),
        "reason": f"{window.lower()} dollar ceiling breached",
        "expires_at": int((now + timedelta(days=40)).timestamp()),
    })

    # (b) PRODUCTION HOOK: set this unit's gateway rate limit to 0.
    # agentcore = boto3.client("bedrock-agentcore-control")
    # ... look up the unit's GatewayRateLimit and update its token limit to 0.

    return {"ok": True, "unit": unit, "window": window, "period": period, "action": "blocked"}
