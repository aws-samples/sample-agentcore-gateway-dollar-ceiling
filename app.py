#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""CDK app: AgentCore Gateway with a daily and monthly dollar ceiling per team.

Deploys into whatever account and Region your AWS credentials point at.
All settings live in config/dollar-ceiling.json.
"""
import json
import os
import pathlib

import aws_cdk as cdk
from cdk_nag import AwsSolutionsChecks

from components.agentcore_dollar_ceiling import AgentCoreDollarCeilingStack

cfg = json.loads((pathlib.Path(__file__).parent / "config" / "dollar-ceiling.json").read_text())

app = cdk.App()
env = cdk.Environment(account=os.environ.get("CDK_DEFAULT_ACCOUNT"), region=cfg["region"])
stack = AgentCoreDollarCeilingStack(app, "AIGatewayDollarCeiling", cfg=cfg, env=env)
cdk.Tags.of(stack).add("project", cfg["build_id"])
cdk.Tags.of(stack).add("managed-by", "cdk")
# cdk-nag AWS Solutions checks run on every synth. Accepted findings carry a reason in the stack code.
cdk.Aspects.of(app).add(AwsSolutionsChecks(verbose=True))
app.synth()
