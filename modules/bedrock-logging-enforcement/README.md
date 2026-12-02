# bedrock-logging-enforcement (Terraform)

Checks the account's Bedrock **model invocation logging** configuration on
a schedule and re-enables it if it's missing or was disabled, notifying
via SNS.

## How it works

1. A scheduled EventBridge rule (default: daily, via `schedule_expression`)
   invokes the Lambda.
2. The Lambda calls `bedrock:GetModelInvocationLoggingConfiguration` and
   compares it against the desired configuration (S3 bucket + CloudWatch
   Logs group, both created by this module).
   Drift covers the delivery flags and every destination field: S3
   bucket and key prefix, CloudWatch log group and role, the large-data
   bucket, and any destination that was added.
3. If logging is disabled or drifted, the Lambda calls
   `bedrock:PutModelInvocationLoggingConfiguration` to restore it and
   publishes a summary to SNS.

## Usage

```hcl
module "bedrock_logging_enforcement" {
  source = "github.com/DustyStudy/aws-org-guardrails//modules/bedrock-logging-enforcement"

  notification_email = "you@example.com"
}
```

Requires `hashicorp/aws` 6.x (`>= 6.0, < 7.0`) and the `hashicorp/archive` provider.
Works the same in GovCloud — check Bedrock's availability in your target
GovCloud region first.

## Inputs

| Name | Description | Default |
|---|---|---|
| `name_prefix` | Prefix for all resource names | `bedrock-logging-enforcement` |
| `notification_email` | Email to subscribe to the SNS topic (optional) | `""` |
| `schedule_expression` | EventBridge schedule | `rate(1 day)` |
| `log_text_data` | Log text prompts/completions | `true` |
| `log_image_data` | Log image inputs/outputs (can be large) | `false` |
| `log_embedding_data` | Log embedding inputs | `false` |
| `code_signing_config_arn` | ARN of an existing code-signing config (optional) | `null` |

## Failure alerts

Two CloudWatch alarms notify this module's SNS topic:

- `lambda_errors` fires on any failed attempt (the Lambda's `Errors`
  metric), including an alert that failed to send after a successful fix.
  In that case the async retry finds everything compliant and succeeds,
  so nothing reaches the dead-letter queue.
- `dlq_not_empty` fires when the KMS-encrypted dead-letter queue holds a
  message: a run that failed all of Lambda's async retries. It also covers
  invocations that never ran (for example throttled ones), which `Errors`
  does not count.

Because the topic is encrypted with the module's KMS key, the key policy
lets `cloudwatch.amazonaws.com` use it (this account only), and the topic
policy lets only these two alarms publish as CloudWatch, as
[AWS describes for encrypted topics](https://repost.aws/knowledge-center/cloudwatch-configure-alarm-sns).
After fixing the cause, inspect and purge the DLQ so its alarm resets.

Both alarms publish to the same topic, so if the topic itself is broken
(deleted, its key disabled, or its policy changed) neither can deliver.
Check the alarm state in the CloudWatch console if alerts go quiet.

## Outputs

| Name | Description |
|---|---|
| `lambda_function_arn` | ARN of the enforcement Lambda |
| `sns_topic_arn` | ARN of the SNS notification topic |
| `dead_letter_queue_arn` | ARN of the Lambda's dead-letter queue (alarmed: see Failure alerts) |
| `bedrock_log_bucket_name` | S3 bucket Bedrock delivers logs to |
| `bedrock_log_group_name` | CloudWatch Logs group Bedrock delivers logs to |

## Notes

- The S3 destination bucket uses SSE-KMS with the module's rotating CMK
  and denies any request that is not over TLS.
  The key policy lets `bedrock.amazonaws.com` call `kms:GenerateDataKey`
  for this account's Bedrock resources only, as the
  [Bedrock docs](https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html#setup-s3-destination)
  describe.
- Only account-level logging is covered — extend the Lambda if you use
  application inference profiles with their own logging needs.
- Pair this with [`ai-ml-guardrails`](../ai-ml-guardrails/)'s
  `deny-disable-bedrock-logging-and-guardrails` SCP: the SCP prevents the
  config from being deleted outright, this catches drift and restores it
  if it happens anyway. Set that module's `bedrock_logging_admin_role_arns`
  to include this Lambda's role
  (`<name_prefix>-bedrock-logging-role`) and the SCP also blocks everyone
  else from reconfiguring logging, without blocking the restore.
