# AgentCore Gateway dollar ceiling (reference)

A daily and monthly dollar budget per team, enforced by Amazon Bedrock AgentCore Gateway.

AgentCore Gateway rate limits work per second and per minute. This adds the missing layer: once a team has spent its budget for the day or the month, the gateway answers HTTP 429 and the model is never called. Other teams keep working.

**This is a tested reference, not production code.** Read "Known gaps" before using any of it.

> This is sample code, for non-production usage. You should work with your security and legal teams to meet your organizational security, regulatory and compliance requirements before deployment.

## How it works

```
App or agent --> AgentCore Gateway --> Bedrock model (gateway calls the model itself)
                       |
           Lambda interceptor at REQUEST and RESPONSE
                       |
                   DynamoDB (running totals and block notes per team)
```

1. **Before the call (REQUEST):** the Lambda reads the team from the JWT claim `client_id` and looks for a block note for today or this month. If one exists, it returns a 429, and the gateway sends it back without calling the model. It also refuses (400) any model that isn't in the rate table. Otherwise it records which team made the request, and which model, and lets the call through.
2. **After the call (RESPONSE):** the Lambda reads the real token usage from the model's answer (a JSON body, or the event stream for `stream: true`), prices it with the rate for the model the request was allowed to use, and adds it to the team's daily and monthly totals in one atomic write. If a total is now over its cap, it writes the block note. The next call is refused.
3. **Counted once:** the gateway can retry interceptor calls, so a per request record moves from PENDING to COUNTED with a conditional write, and only the first one adds cost.
4. **Resets itself:** totals and block notes are keyed by UTC date and month, so a new day starts at zero with no job running. Old items expire through DynamoDB TTL.
5. **Backstop:** CloudWatch alarms per team and window, sent through EventBridge to an enforcement Lambda, write the block note if the inline check ever missed. The alarms are also your alert.

## What it deploys

- An AgentCore Gateway with JWT sign in and one inference target (the Bedrock Mantle connector)
- A native gateway token per minute limit per team, keyed on `$.context.jwt.client_id`
- The interceptor Lambda, wired to both REQUEST and RESPONSE
- A DynamoDB table (on demand, TTL on)
- Cognito user pool with one machine client per team (client credentials). This stands in for your IdP.
- CloudWatch: spend and token metrics, cap alarms, gateway vended logs and a dashboard
- A traffic generator Lambda that makes real model calls for every team each minute. It's off by default; turn it on with `traffic.enabled: true` in a test account only.

## Settings

Everything is in `config/dollar-ceiling.json`:
- `units`: each team's `daily_usd`, `monthly_usd`, `tokens_per_minute`, and demo `calls_per_minute`
- `model_rates_usd_per_1m_tokens`: input and output price per model, by exact model ID. This is also the allowlist: the interceptor refuses (HTTP 400) any model that isn't listed, so a caller can't pick a model that would be priced below what it costs. List every name callers may send, with and without the provider prefix.
- `traffic`: models used by the generator, `max_tokens`, and on or off

**Check the prices** against the [Amazon Bedrock pricing page](https://aws.amazon.com/bedrock/pricing/) for your Region and service tier before trusting any dollar figure.

## Deploy

Requires Python 3.12 or later, Node.js and the AWS CDK CLI, plus credentials for a non production account with Bedrock model access turned on for the models in the config.

```
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cdk bootstrap            # once per account and Region
cdk deploy --require-approval never --outputs-file outputs.json
```

## Test

```
python3 -m pytest tests -q                                  # offline logic tests, no AWS calls
python3 scripts/reset_unit.py underwriting                  # clear one team's daily total and block
python3 scripts/burst.py --hot underwriting --cold servicing   # push one team over its cap, time the cutoff
```

`burst.py` makes real model calls. With the default demo settings, a run costs a few cents.

## What we measured (one sandbox, us-east-1, Oct and Nov 2026)

- **Cutoff:** with four parallel callers, spend stopped at $0.0102 on a $0.01 daily cap (1.7% over). The overshoot came only from calls already at the model when the block landed. The other team made all its calls during the test.
- **Six days unattended:** the low cap team tripped each day shortly after midnight UTC and reset itself the next day.
- **Latency added by the Lambda (about 40,000 runs):** the check before the call was under 40 ms for 99% of calls. The step after the call was up to about 140 ms at the 90th percentile, mostly from the CloudWatch PutMetricData call.
- **An alarm by itself is too slow:** an earlier alarm only design took about 85 seconds to cut a team off and let spend reach twice the cap. That's why the check is inline.

## Known gaps

- **Gateway role scope:** the gateway role is allowed `bedrock-mantle:ListModels` (used when the model target is created) and `bedrock-mantle:CreateInference` on Mantle project resources in the deploying account and Region. If you add other inference connectors, add only the actions they need.
- **Streamed responses are counted from the final stream.** The gateway buffers a `stream: true` response before it calls the interceptor, so the interceptor reads token usage from the event stream (the last chunk for OpenAI style APIs, `message_start` and `message_delta` for Anthropic messages). The caller still gets the streamed answer, but only after the gateway has buffered it. A Lambda payload is limited to 6 MB, so set a token limit (`max_tokens`, plus the native token per minute limit) to keep responses well under that.
- **Nothing is dropped silently.** If a successful call's cost can't be read (no usage in the body, or no request record), the interceptor marks the request UNCOUNTED, logs a warning and emits `UncountedResponses`, and the `uncounted-responses` alarm fires. Treat it as a gap to investigate.
- **Cached tokens are billed at the full input price,** which slightly overstates spend.
- **One counter per team.** DynamoDB allows about 1,000 writes a second per key, and each call writes two of them, so one team tops out near 500 calls a second. Split the counter if you need more.
- **Not load tested** past demo traffic.
- **Interceptor errors fail closed.** In testing, when the interceptor couldn't run (throttled), the gateway refused the call instead of calling the model, so no unmetered spend gets through. A failure at RESPONSE, after the model has answered, leaves that one call uncounted and raises the `uncounted-responses` alarm. When the interceptor can't be invoked, the gateway's error message names the interceptor's Lambda ARN (including the account ID) to the signed in caller.
- **No per request size cap.** The native limit caps tokens per minute per team. Set `max_tokens` in your clients, or add a check at REQUEST.
- **No hourly window, per request cost cap, or 80% warning yet.** Each is a small addition to the same counter.
- **Single Region, single gateway.**
- **Faster metrics:** writing metrics with CloudWatch Embedded Metric Format instead of PutMetricData should remove most of the time after the call. Not yet measured.

## Cleanup

```
cdk destroy --force
```

## Security considerations

- **Who can call the gateway:** JWT sign in, allowed only for the Cognito app clients this stack creates. Cognito here stands in for your identity provider.
- **The interceptor reads JWT claims without verifying the signature.** The gateway has already validated the token before it calls the interceptor. Don't reuse this code outside a gateway interceptor.
- **What gets stored:** team name, dollar totals, token counts and request IDs. No prompts or model responses are written to DynamoDB or the interceptor's logs.
- **Encryption:** DynamoDB and CloudWatch Logs use AWS owned or AWS managed keys by default. Add customer managed KMS keys if your policies require them.
- **Traffic generator:** reads each team's Cognito client secret to make demo calls. Turn it off (`traffic.enabled: false`) or remove it outside a test account.
- **Request headers:** the interceptor is configured to receive request headers so it can read the token. It doesn't log them.

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information on reporting security issues.

## License

This library is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file.
