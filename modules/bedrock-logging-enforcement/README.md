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
Partition-aware (ARNs use `aws_partition`) and
[live-tested in GovCloud](../../docs/PROOF.md#run-5-2026-12-23-bedrock-api-keys-and-the-lambda-modules-in-govcloud),
not in commercial. In
`aws-us-gov` the Lambda sets `AWS_USE_FIPS_ENDPOINT=true`, so boto3 calls
the FIPS Bedrock endpoint (`bedrock-fips.<region>.amazonaws.com`). Model
invocation logging is per Region, so deploy one instance per Region where
Bedrock is used.

## Inputs

| Name | Description | Default |
|---|---|---|
| `name_prefix` | Prefix for all resource names (34 characters or fewer, so the bucket name fits in 63) | `bedrock-logging-enforcement` |
| `notification_email` | Email to subscribe to the SNS topic (optional) | `""` |
| `schedule_expression` | EventBridge schedule | `rate(1 day)` |
| `log_text_data` | Log text prompts/completions | `true` |
| `log_image_data` | Log image inputs/outputs (can be large) | `false` |
| `log_embedding_data` | Log embedding inputs | `false` |
| `code_signing_config_arn` | ARN of an existing code-signing config (optional) | `null` |
| `reserved_concurrent_executions` | Reserved concurrency for the Lambda; `null` for none, for accounts with a low concurrency quota | `2` |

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

## Teardown

The Lambda, not Terraform, writes the account's logging configuration, so
a destroy alone would leave it pointing at deleted resources, and the
versioned log bucket has no `force_destroy`. In order:

1. If `ai-ml-guardrails`' `deny-disable-bedrock-logging-and-guardrails` SCP
   covers the account, detach it first. Its deny on
   `DeleteModelInvocationLoggingConfiguration` has no principal exemption
   (`bedrock_logging_admin_role_arns` covers only the Put).
2. `aws bedrock delete-model-invocation-logging-configuration --region <region>`
3. Delete every object version and delete marker in the log bucket and
   the access-log bucket (`aws s3api list-object-versions`, then
   `aws s3api delete-objects`).
4. Destroy the module with Terraform (plan the destroy first).
5. Reattach the SCP.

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
  and denies any request that is not over TLS. Its server access logs go
  to `<name_prefix>-access-logs-<account-id>`, which uses SSE-S3 (S3 log
  delivery does not support SSE-KMS), accepts writes only from S3 log
  delivery for the invocation-log bucket, and expires logs after 365 days.
  Empty it as well as the log bucket before a destroy.
  The key policy lets `bedrock.amazonaws.com` call `kms:GenerateDataKey`
  for this account's Bedrock resources only, as the
  [Bedrock docs](https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html#setup-s3-destination)
  describe.
- Only account-level logging is covered — extend the Lambda if you use
  application inference profiles with their own logging needs.
- Pair this with [`ai-ml-guardrails`](../ai-ml-guardrails/)'s
  `deny-disable-bedrock-logging-and-guardrails` SCP: the SCP prevents the
  config from being deleted outright, this catches drift and restores it
  if it happens anyway. This Lambda's role is
  `security-<name_prefix>-logging-role`, under the `security-` prefix that
  module's `bedrock_logging_admin_role_arns` exempts by default and the
  `scp-baseline` core bundle protects, so the SCP blocks everyone else
  from reconfiguring logging without blocking the restore.
- Because the role is under a protected prefix, only an exempt principal
  (the security pipeline or break-glass role) can create it or pass it to
  Lambda in accounts where `scp-baseline`'s core bundle is attached.
  Deploy this module from that pipeline. Upgrading from a release where
  the role was `<name_prefix>-bedrock-logging-role` replaces the role and
  updates the function in place.
