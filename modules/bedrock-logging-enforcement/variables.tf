variable "name_prefix" {
  type        = string
  description = "Prefix used for naming all resources created by this module."
  default     = "bedrock-logging-enforcement"

  validation {
    condition     = length(var.name_prefix) <= 34
    error_message = "name_prefix must be 34 characters or fewer so the S3 bucket name stays within 63."
  }
}

variable "notification_email" {
  type        = string
  description = "Optional email address to subscribe to the SNS topic. Leave empty to skip."
  default     = ""
}

variable "schedule_expression" {
  type        = string
  description = "EventBridge schedule expression controlling how often the check runs."
  default     = "rate(1 day)"
}

variable "log_text_data" {
  type        = bool
  description = "Log text prompts/completions."
  default     = true
}

variable "log_image_data" {
  type        = bool
  description = "Log image inputs/outputs (can be large - consider cost/storage before enabling)."
  default     = false
}

variable "log_embedding_data" {
  type        = bool
  description = "Log embedding inputs."
  default     = false
}

variable "code_signing_config_arn" {
  type        = string
  description = "Optional ARN of an existing aws_lambda_code_signing_config to enforce on this function. Leave null to skip."
  default     = null
}

variable "reserved_concurrent_executions" {
  type        = number
  description = "Reserved concurrency for the enforcement Lambda. Set null for no reservation: an account still on the new-account limit of 10 concurrent executions rejects any reservation."
  default     = 2
  nullable    = true

  validation {
    # 0 would throttle every invocation, so the Lambda would never run.
    condition     = var.reserved_concurrent_executions == null ? true : (var.reserved_concurrent_executions >= 1 && floor(var.reserved_concurrent_executions) == var.reserved_concurrent_executions)
    error_message = "reserved_concurrent_executions must be null (no reservation) or a whole number of at least 1."
  }
}
