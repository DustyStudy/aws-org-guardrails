output "lambda_function_arn" {
  description = "ARN of the auditor Lambda function."
  value       = aws_lambda_function.audit.arn
}

output "sns_topic_arn" {
  description = "ARN of the SNS topic used for audit notifications."
  value       = aws_sns_topic.audit.arn
}

output "dead_letter_queue_arn" {
  description = "ARN of the Lambda's dead-letter queue. The dlq_not_empty alarm notifies the SNS topic when it holds messages."
  value       = aws_sqs_queue.dlq.arn
}
