#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Reset one team's spend for today so it trips again during a live demo.

Deletes only that team's DAY total and DAY block for the current UTC day in the
demo table. Monthly totals stay. Use before a demo, then watch the team climb to
its cap on the dashboard (with the traffic schedule on, underwriting trips in
about 15 to 20 minutes) or run burst.py to trip it in about a minute.

Usage: reset_unit.py underwriting
"""
import json
import pathlib
import sys
import time

import boto3

REPO = pathlib.Path(__file__).resolve().parents[1]
OUT = json.loads((REPO / "outputs.json").read_text())["AIGatewayDollarCeiling"]
unit = sys.argv[1]
day = time.strftime("%Y-%m-%d", time.gmtime())
table = boto3.resource("dynamodb", region_name="us-east-1").Table(OUT["TableName"])
for sk in (f"DAY#{day}", f"BLOCK#DAY#{day}"):
    table.delete_item(Key={"pk": f"UNIT#{unit}", "sk": sk})
print(f"reset {unit} for {day}: daily total and daily block cleared")
