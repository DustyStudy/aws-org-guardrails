output "lambda_function_arn" {
  description = "ARN of the remediation Lambda function."
  value       = aws_lambda_function.remediate.arn
}

output "sns_topic_arn" {
  description = "ARN of the SNS topic used for remediation notifications."
  value       = aws_sns_topic.remediation.arn
}

output "config_rule_name" {
  description = "Name of the AWS Config rule."
  value       = aws_config_config_rule.notebook_no_direct_internet_access.name
}

output "dead_letter_queue_arn" {
  description = "ARN of the Lambda's dead-letter queue. The dlq_not_empty alarm notifies the SNS topic when it holds messages."
  value       = aws_sqs_queue.dlq.arn
}
