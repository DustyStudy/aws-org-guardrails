variable "name_prefix" {
  type        = string
  description = "Prefix used for naming all resources created by this module."
  default     = "ai-agent-iam-auditor"
}

variable "notification_email" {
  type        = string
  description = "Optional email address to subscribe to the SNS topic. Leave empty to skip."
  default     = ""
}

variable "schedule_expression" {
  type        = string
  description = "EventBridge schedule expression controlling how often the audit runs."
  default     = "rate(1 day)"
}

variable "ai_service_principals" {
  type        = list(string)
  description = "Trust-policy service principals to treat as \"AI/agent\" roles."
  default = [
    "bedrock.amazonaws.com",
    "bedrock-agentcore.amazonaws.com",
    "sagemaker.amazonaws.com",
    "q.amazonaws.com",
    "qbusiness.amazonaws.com",
  ]
}

variable "sensitive_wildcard_services" {
  type        = list(string)
  description = "IAM service prefixes (case-insensitive) where \"<service>:*\" on every resource of the service (Resource \"*\", a type-wide ARN such as arn:aws:s3:::*, or NotResource) is flagged as over-broad."
  default     = ["iam", "ec2", "s3", "kms", "organizations", "sts"]
}

variable "sensitive_unscoped_actions" {
  type        = list(string)
  description = <<-EOT
    Actions flagged when a role may use them on every resource of their
    type ("*", "runtime/*", "secret:*"). The defaults are the actions that
    let one Bedrock AgentCore agent's execution role invoke other agents,
    read and write their memory, and read tool credentials and secrets.
  EOT
  default = [
    "bedrock-agentcore:InvokeAgentRuntime",
    "bedrock-agentcore:ListEvents",
    "bedrock-agentcore:CreateEvent",
    "bedrock-agentcore:GetResourceApiKey",
    "secretsmanager:GetSecretValue",
  ]
}

variable "check_bedrock_agent_action_groups" {
  type        = bool
  description = <<-EOT
    Also discover and audit the Lambda execution roles behind every
    Bedrock Agent's action groups, not just roles whose trust policy
    directly names an AI service. This is usually the higher-risk role
    of the two, since it's what actually executes when the agent decides
    to act. Only the DRAFT version of each agent is checked.
  EOT
  default     = true
}

variable "code_signing_config_arn" {
  type        = string
  description = "Optional ARN of an existing aws_lambda_code_signing_config to enforce on this function. Leave null to skip."
  default     = null
}

variable "reserved_concurrent_executions" {
  type        = number
  description = "Reserved concurrency for the Lambda. Set null for no reservation: an account still on the new-account limit of 10 concurrent executions rejects any reservation."
  default     = 2
  nullable    = true
  validation {
    # 0 would throttle every invocation, so the Lambda would never run.
    condition     = var.reserved_concurrent_executions == null ? true : (var.reserved_concurrent_executions >= 1 && floor(var.reserved_concurrent_executions) == var.reserved_concurrent_executions)
    error_message = "reserved_concurrent_executions must be null (no reservation) or a whole number of at least 1."
  }
}
