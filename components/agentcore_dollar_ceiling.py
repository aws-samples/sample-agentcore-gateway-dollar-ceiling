# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Live AgentCore Gateway with a daily and monthly dollar ceiling per team.

  teams (Cognito client credentials, one app client per team)
    -> AgentCore Gateway  (CUSTOM_JWT, /inference, Bedrock Mantle connector)
         native token per minute limit per team (JWT client_id)
         interceptor Lambda on REQUEST and RESPONSE:
           REQUEST  429 short-circuit if the team is over its daily or monthly cap
           RESPONSE real token usage -> dollars -> DynamoDB totals -> inline block
    -> CloudWatch: spend metrics, cap alarms, gateway vended logs, dashboard
    -> EventBridge (this build's alarms only) -> enforcement Lambda (backstop)
  traffic generator Lambda on a 1 minute schedule makes real calls for every team

AgentCore resources use raw CloudFormation types (CfnResource) so the stack
follows the live resource schema rather than the installed CDK version.
"""
import json
import pathlib

from aws_cdk import (
    CfnOutput, CfnResource, Duration, RemovalPolicy, Stack,
    aws_cloudwatch as cw,
    aws_cognito as cognito,
    aws_dynamodb as ddb,
    aws_events as events,
    aws_events_targets as targets,
    aws_iam as iam,
    aws_lambda as lambda_,
    aws_logs as logs,
)
from constructs import Construct
from cdk_nag import NagSuppressions

LAMBDA = pathlib.Path(__file__).parent.parent / "lambda"
ENFORCEMENT = LAMBDA / "enforcement"

# Checkov findings accepted for this sample, with the reason recorded in the template.
LOG_KMS_REASON = ("Log data is encrypted at rest by CloudWatch Logs by default. Logs hold team names, "
                  "token counts and request IDs, not prompts. Add a KMS key if your policy requires it.")
LAMBDA_SKIPS = [
    ("CKV_AWS_117", "Calls only AWS service APIs and the gateway's public endpoint. Running in a VPC "
                    "would add NAT cost with no benefit for this sample."),
    ("CKV_AWS_173", "Environment variables hold configuration only (table name, limits, model prices, "
                    "client IDs). No secrets."),
]


def skip_checks(construct, checks):
    """Record accepted Checkov findings, with reasons, as CloudFormation metadata."""
    construct.node.default_child.add_metadata(
        "checkov", {"skip": [{"id": cid, "comment": why} for cid, why in checks]})


def function_logs(scope, name, retention):
    """An explicit log group per function (replaces CDK's log retention helper Lambda)."""
    group = logs.LogGroup(scope, f"{name}Logs", retention=retention, removal_policy=RemovalPolicy.DESTROY)
    skip_checks(group, [("CKV_AWS_158", LOG_KMS_REASON)])
    return group


def function_role(scope, name, log_group):
    """A Lambda role that can write only to its own log group (instead of AWSLambdaBasicExecutionRole)."""
    role = iam.Role(scope, f"{name}Role", assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"))
    log_group.grant_write(role)
    return role


def python_function(scope, name, *, code_dir, retention, **kw):
    """Python Lambda with its own log group and a least privilege role."""
    group = function_logs(scope, name, retention)
    return lambda_.Function(scope, name, runtime=lambda_.Runtime.PYTHON_3_13, handler="handler.handler",
                            code=lambda_.Code.from_asset(str(code_dir)), log_group=group,
                            role=function_role(scope, name, group), **kw)


class AgentCoreDollarCeilingStack(Stack):
    def __init__(self, scope: Construct, cid: str, *, cfg: dict, **kw) -> None:
        super().__init__(scope, cid, **kw)
        b = cfg["build_id"]
        ns = cfg["metric_namespace"]
        alarm_prefix = f"{b}-"
        gw_name = cfg["gateway_name"]
        units = cfg["units"]

        # ---------- identity: one machine client per team ----------
        pool = cognito.UserPool(self, "TeamPool", user_pool_name=b,
                                self_sign_up_enabled=False,
                                password_policy=cognito.PasswordPolicy(
                                    min_length=12, require_lowercase=True, require_uppercase=True,
                                    require_digits=True, require_symbols=True),
                                removal_policy=RemovalPolicy.DESTROY)
        no_users = ("The pool has no human users. Teams sign in only with the OAuth client credentials "
                    "flow (machine to machine), so user sign in protections do not apply.")
        NagSuppressions.add_resource_suppressions(pool, [
            {"id": "AwsSolutions-COG2", "reason": no_users + " MFA applies to user sign in only."},
            {"id": "AwsSolutions-COG3", "reason": no_users + " Threat protection applies to user sign in only."}])
        scope_ = cognito.ResourceServerScope(scope_name="invoke", scope_description="Call the AI gateway")
        server = pool.add_resource_server("GatewayApi", identifier="ai-gateway", scopes=[scope_])
        domain = pool.add_domain("Domain", cognito_domain=cognito.CognitoDomainOptions(
            domain_prefix=f"{b}-{self.account}"))
        clients = {}
        for unit in units:
            clients[unit] = pool.add_client(
                f"Client-{unit}", user_pool_client_name=unit, generate_secret=True,
                o_auth=cognito.OAuthSettings(
                    flows=cognito.OAuthFlows(client_credentials=True),
                    scopes=[cognito.OAuthScope.resource_server(server, scope_)]),
                access_token_validity=Duration.hours(1))
        oauth_scope = "ai-gateway/invoke"
        discovery = f"https://cognito-idp.{self.region}.amazonaws.com/{pool.user_pool_id}/.well-known/openid-configuration"

        # ---------- spend store ----------
        table = ddb.Table(self, "Spend",
                          partition_key=ddb.Attribute(name="pk", type=ddb.AttributeType.STRING),
                          sort_key=ddb.Attribute(name="sk", type=ddb.AttributeType.STRING),
                          billing_mode=ddb.BillingMode.PAY_PER_REQUEST,
                          time_to_live_attribute="expires_at",
                          point_in_time_recovery_specification=ddb.PointInTimeRecoverySpecification(
                              point_in_time_recovery_enabled=True),
                          removal_policy=RemovalPolicy.DESTROY)
        skip_checks(table, [
            ("CKV_AWS_119", "Encrypted at rest with an AWS owned key by default. Holds only team names, "
                            "dollar totals and token counts. Add a customer managed key if your policy requires it."),
        ])

        # ---------- interceptor ----------
        limits = {"units": {u: {"daily_usd": v["daily_usd"], "monthly_usd": v["monthly_usd"]} for u, v in units.items()},
                  "default": cfg["default_limits"]}
        rates = {k: v for k, v in cfg["model_rates_usd_per_1m_tokens"].items() if k != "_note"}
        interceptor = python_function(
            self, "Interceptor", code_dir=LAMBDA / "interceptor", retention=logs.RetentionDays.ONE_MONTH,
            timeout=Duration.seconds(10), memory_size=256,
            environment={
                "TABLE_NAME": table.table_name, "METRIC_NAMESPACE": ns,
                "UNITS_JSON": json.dumps({c.user_pool_client_id: u for u, c in clients.items()}),
                "LIMITS_JSON": json.dumps(limits), "RATES_JSON": json.dumps(rates),
            })
        skip_checks(interceptor, LAMBDA_SKIPS + [
            ("CKV_AWS_115", "Called synchronously by the gateway on every request. A reserved concurrency "
                            "cap would throttle gateway traffic. Size Lambda concurrency for your request rate."),
            ("CKV_AWS_116", "Invoked synchronously by the gateway, so a dead letter queue does not apply."),
        ])
        table.grant_read_write_data(interceptor)
        # PutMetricData has no resource ARN; scope it to this sample's namespace instead.
        interceptor.add_to_role_policy(iam.PolicyStatement(
            actions=["cloudwatch:PutMetricData"], resources=["*"],
            conditions={"StringEquals": {"cloudwatch:namespace": ns}}))
        NagSuppressions.add_resource_suppressions(interceptor.role, [{
            "id": "AwsSolutions-IAM5", "applies_to": ["Resource::*"],
            "reason": "cloudwatch:PutMetricData does not support resource ARNs. It is limited to this "
                      "sample's metric namespace with the cloudwatch:namespace condition key."}],
            apply_to_children=True)

        # ---------- gateway ----------
        gw_role = iam.Role(self, "GatewayRole", assumed_by=iam.ServicePrincipal(
            "bedrock-agentcore.amazonaws.com",
            conditions={"StringEquals": {"aws:SourceAccount": self.account}}))
        gw_role.add_to_policy(iam.PolicyStatement(
            sid="InvokeInterceptor", actions=["lambda:InvokeFunction"], resources=[interceptor.function_arn]))
        # Least privilege for the Mantle connector, on project resources: ListModels when the target is
        # created (model discovery), CreateInference for each model call.
        gw_role.add_to_policy(iam.PolicyStatement(
            sid="ModelInvoke",
            actions=["bedrock-mantle:ListModels", "bedrock-mantle:CreateInference"],
            resources=[f"arn:{self.partition}:bedrock-mantle:{self.region}:{self.account}:project/*"]))
        NagSuppressions.add_resource_suppressions(gw_role, [{
            "id": "AwsSolutions-IAM5",
            "applies_to": [{"regex": "/^Resource::arn:.*:bedrock-mantle:.*:project\\/\\*$/g"}],
            "reason": "Scoped to Bedrock Mantle project resources in this account and Region, for the two "
                      "actions the connector needs. The project the connector uses is not known at deploy time."}],
            apply_to_children=True)

        gateway = CfnResource(self, "Gateway", type="AWS::BedrockAgentCore::Gateway", properties={
            "Name": gw_name,
            "Description": "AI gateway with a daily and monthly dollar ceiling per team",
            "RoleArn": gw_role.role_arn,
            "ProtocolType": "MCP",
            "AuthorizerType": "CUSTOM_JWT",
            "AuthorizerConfiguration": {"CustomJWTAuthorizer": {
                "DiscoveryUrl": discovery,
                "AllowedClients": [c.user_pool_client_id for c in clients.values()],
            }},
            "InterceptorConfigurations": [{
                "Interceptor": {"Lambda": {"Arn": interceptor.function_arn}},
                "InterceptionPoints": ["REQUEST", "RESPONSE"],
                "InputConfiguration": {"PassRequestHeaders": True},
            }],
        })
        gateway.node.add_dependency(gw_role)
        gw_id = gateway.get_att("GatewayIdentifier").to_string()
        gw_arn = gateway.get_att("GatewayArn").to_string()
        gw_base = f"https://{gw_id}.gateway.bedrock-agentcore.{self.region}.amazonaws.com"

        target = CfnResource(self, "ModelTarget", type="AWS::BedrockAgentCore::GatewayTarget", properties={
            "GatewayIdentifier": gw_id,
            "Name": "bedrock",
            "Description": "Amazon Bedrock models through the Mantle connector",
            "TargetConfiguration": {"Inference": {"Connector": {"Source": {"ConnectorId": "bedrock-mantle"}}}},
            "CredentialProviderConfigurations": [{"CredentialProviderType": "GATEWAY_IAM_ROLE"}],
        })

        # Native per minute token limit per team (the fast layer). Dollar windows are ours.
        jwt_dim = "$.context.jwt.client_id"
        CfnResource(self, "TeamTokenLimit", type="AWS::BedrockAgentCore::GatewayRateLimit", properties={
            "GatewayIdentifier": gw_id,
            "Description": "Tokens per minute per team",
            "DimensionKeys": [jwt_dim],
            "Entries": [{"Dimensions": {jwt_dim: clients[u].user_pool_client_id},
                         "Tokens": [{"Rate": v["tokens_per_minute"], "Period": "minute"}]}
                        for u, v in units.items()],
        }).add_dependency(target)

        # ---------- gateway vended logs -> CloudWatch Logs ----------
        gw_logs = logs.LogGroup(self, "GatewayLogs",
                                log_group_name=f"/aws/vendedlogs/bedrock-agentcore/gateway/APPLICATION_LOGS/{gw_name}",
                                retention=logs.RetentionDays.ONE_MONTH, removal_policy=RemovalPolicy.DESTROY)
        skip_checks(gw_logs, [("CKV_AWS_158", LOG_KMS_REASON)])
        src = logs.CfnDeliverySource(self, "GatewayLogSource", name=f"{gw_name}-app-logs",
                                     resource_arn=gw_arn, log_type="APPLICATION_LOGS")
        dst = logs.CfnDeliveryDestination(self, "GatewayLogDest", name=f"{gw_name}-cwl",
                                          destination_resource_arn=gw_logs.log_group_arn)
        delivery = logs.CfnDelivery(self, "GatewayLogDelivery", delivery_source_name=src.name,
                                    delivery_destination_arn=dst.attr_arn)
        delivery.add_dependency(src)
        delivery.add_dependency(dst)

        # ---------- cap alarms -> enforcement backstop ----------
        enforcement = python_function(
            self, "Enforcement", code_dir=ENFORCEMENT, retention=logs.RetentionDays.ONE_MONTH,
            timeout=Duration.seconds(30), reserved_concurrent_executions=2,
            environment={"TABLE_NAME": table.table_name})
        skip_checks(enforcement, LAMBDA_SKIPS + [
            ("CKV_AWS_116", "Backstop only. The interceptor already blocks inline, and a failed run is "
                            "retried by EventBridge on the next alarm state change."),
        ])
        table.grant_write_data(enforcement)
        period = Duration.seconds(cfg["alarm_period_seconds"])
        for u, v in units.items():
            for window, limit in (("Daily", v["daily_usd"]), ("Monthly", v["monthly_usd"])):
                cw.Alarm(self, f"{window}Cap-{u}", alarm_name=f"{alarm_prefix}{window}Cap-{u}",
                         alarm_description=f"{u} crossed its {window.lower()} spend ceiling of ${limit}",
                         metric=cw.Metric(namespace=ns, metric_name=f"{window}SpendUSD",
                                          dimensions_map={"Unit": u}, statistic="Maximum", period=period),
                         threshold=limit, evaluation_periods=1,
                         comparison_operator=cw.ComparisonOperator.GREATER_THAN_THRESHOLD,
                         treat_missing_data=cw.TreatMissingData.NOT_BREACHING)
        events.Rule(self, "CapAlarmToEnforcement", event_pattern=events.EventPattern(
            source=["aws.cloudwatch"], detail_type=["CloudWatch Alarm State Change"],
            detail={"alarmName": [{"prefix": alarm_prefix}], "state": {"value": ["ALARM"]}}),
            targets=[targets.LambdaFunction(enforcement)])
        # A successful call the interceptor could not price. Named outside alarm_prefix so it
        # alerts without triggering the per team enforcement rule above.
        cw.Alarm(self, "UncountedResponses", alarm_name=f"{b}.uncounted-responses",
                 alarm_description="A successful model call could not be counted against any dollar ceiling. "
                                   "See the interceptor log (event = uncounted).",
                 metric=cw.Metric(namespace=ns, metric_name="UncountedResponses", statistic="Sum", period=period),
                 threshold=0, evaluation_periods=1,
                 comparison_operator=cw.ComparisonOperator.GREATER_THAN_THRESHOLD,
                 treat_missing_data=cw.TreatMissingData.NOT_BREACHING)

        # ---------- traffic generator ----------
        traffic = python_function(
            self, "Traffic", code_dir=LAMBDA / "traffic", retention=logs.RetentionDays.ONE_WEEK,
            timeout=Duration.seconds(55), reserved_concurrent_executions=1,
            environment={
                "GATEWAY_URL": gw_base,
                "TOKEN_URL": f"{domain.base_url()}/oauth2/token",
                "USER_POOL_ID": pool.user_pool_id, "SCOPE": oauth_scope,
                "MODELS": ",".join(cfg["traffic"]["models"]), "MAX_TOKENS": str(cfg["traffic"]["max_tokens"]),
                "TEAMS_JSON": json.dumps([{"unit": u, "client_id": clients[u].user_pool_client_id,
                                           "calls_per_minute": v["calls_per_minute"]} for u, v in units.items()]),
            })
        skip_checks(traffic, LAMBDA_SKIPS + [
            ("CKV_AWS_116", "Demo traffic generator on a one minute schedule. A missed run is harmless."),
        ])
        traffic.add_to_role_policy(iam.PolicyStatement(actions=["cognito-idp:DescribeUserPoolClient"],
                                                       resources=[pool.user_pool_arn]))
        events.Rule(self, "TrafficSchedule", schedule=events.Schedule.rate(Duration.minutes(1)),
                    enabled=cfg["traffic"]["enabled"], targets=[targets.LambdaFunction(traffic)])

        # ---------- dashboard ----------
        self._dashboard(cfg, ns, gw_name, gw_logs.log_group_name, interceptor.log_group.log_group_name)

        CfnOutput(self, "GatewayUrl", value=gw_base)
        CfnOutput(self, "GatewayId", value=gw_id)
        CfnOutput(self, "TokenUrl", value=f"{domain.base_url()}/oauth2/token")
        CfnOutput(self, "UserPoolId", value=pool.user_pool_id)
        CfnOutput(self, "TableName", value=table.table_name)
        CfnOutput(self, "TrafficFunction", value=traffic.function_name)
        CfnOutput(self, "InterceptorFunction", value=interceptor.function_name)
        for u, c in clients.items():
            CfnOutput(self, f"ClientId{u.replace('-', '')}", value=c.user_pool_client_id)

    def _dashboard(self, cfg, ns, gw_name, gw_log_group, interceptor_log_group):
        units = cfg["units"]
        region = self.region

        def metric_widget(title, metrics, x, y, w=12, h=6, annotations=None, stat="Maximum", view="timeSeries"):
            props = {"title": title, "region": region, "metrics": metrics, "stat": stat, "period": 60,
                     "view": view, "stacked": False}
            if annotations:
                props["annotations"] = {"horizontal": annotations}
            return {"type": "metric", "x": x, "y": y, "width": w, "height": h, "properties": props}

        widgets = [{"type": "text", "x": 0, "y": 0, "width": 24, "height": 2, "properties": {"markdown":
                    "## AI gateway dollar ceiling\nReal calls through AgentCore Gateway. Spend is priced from real token "
                    "usage by the interceptor. A team over its cap gets HTTP 429 at the gateway before the model is called."}}]
        y = 2
        for i, (u, v) in enumerate(units.items()):
            widgets.append(metric_widget(
                f"{u}: daily spend vs ${v['daily_usd']} cap",
                [[ns, "DailySpendUSD", "Unit", u]], (i % 3) * 8, y, w=8,
                annotations=[{"label": "daily cap", "value": v["daily_usd"], "color": "#d62728"}]))
        y += 6
        widgets.append(metric_widget("Requests blocked by the dollar ceiling (429s)",
                                     [[ns, "BlockedRequests", "Unit", u] for u in units], 0, y, stat="Sum"))
        widgets.append(metric_widget("Spend per call (USD), by team",
                                     [[ns, "CallCostUSD", "Unit", u] for u in units], 12, y, stat="Sum"))
        y += 6
        widgets.append(metric_widget("Tokens per minute, by team (input + output)",
                                     [[ns, "InputTokens", "Unit", u] for u in units]
                                     + [[ns, "OutputTokens", "Unit", u] for u in units], 0, y, stat="Sum"))
        widgets.append({"type": "metric", "x": 12, "y": y, "width": 12, "height": 6, "properties": {
            "title": "Gateway: invocations, throttles, errors (AWS/Bedrock-AgentCore)", "region": region,
            "view": "timeSeries", "period": 60, "metrics": [
                [{"expression": "SEARCH('{AWS/Bedrock-AgentCore} MetricName=\"Invocations\"', 'Sum', 60)", "id": "inv", "label": "Invocations"}],
                [{"expression": "SEARCH('{AWS/Bedrock-AgentCore} MetricName=\"Throttles\"', 'Sum', 60)", "id": "thr", "label": "Throttles"}],
                [{"expression": "SEARCH('{AWS/Bedrock-AgentCore} MetricName=\"UserErrors\"', 'Sum', 60)", "id": "ue", "label": "UserErrors"}],
                [{"expression": "SEARCH('{AWS/Bedrock-AgentCore} MetricName=\"SystemErrors\"', 'Sum', 60)", "id": "se", "label": "SystemErrors"}],
            ]}})
        y += 6
        widgets.append({"type": "metric", "x": 0, "y": y, "width": 12, "height": 6, "properties": {
            "title": "Gateway latency p50 / p99 (ms)", "region": region, "view": "timeSeries", "period": 60,
            "metrics": [
                [{"expression": "SEARCH('{AWS/Bedrock-AgentCore} MetricName=\"Latency\"', 'p50', 60)", "id": "p50", "label": "p50"}],
                [{"expression": "SEARCH('{AWS/Bedrock-AgentCore} MetricName=\"Latency\"', 'p99', 60)", "id": "p99", "label": "p99"}],
            ]}})
        widgets.append({"type": "log", "x": 12, "y": y, "width": 12, "height": 6, "properties": {
            "title": "Spend by team today (interceptor log)", "region": region, "view": "table",
            "query": f"SOURCE '{interceptor_log_group}' | filter event = 'counted' "
                     "| stats count(*) as calls, sum(input_tokens) as in_tok, sum(output_tokens) as out_tok, "
                     "sum(cost_usd) as usd by unit, model"}})
        y += 6
        widgets.append({"type": "log", "x": 0, "y": y, "width": 24, "height": 6, "properties": {
            "title": "Ceiling events and blocks", "region": region, "view": "table",
            "query": f"SOURCE '{interceptor_log_group}' | filter event in ['ceiling_crossed','blocked'] "
                     "| fields @timestamp, event, unit, window, total_usd, limit_usd | sort @timestamp desc | limit 50"}})
        y += 6
        widgets.append({"type": "log", "x": 0, "y": y, "width": 24, "height": 6, "properties": {
            "title": "Gateway vended logs (latest)", "region": region, "view": "table",
            "query": f"SOURCE '{gw_log_group}' | fields @timestamp, body.log, request_id | sort @timestamp desc | limit 30"}})

        cw.CfnDashboard(self, "Dashboard", dashboard_name=cfg["build_id"],
                        dashboard_body=json.dumps({"widgets": widgets}))
