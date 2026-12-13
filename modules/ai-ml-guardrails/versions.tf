terraform {
  # 1.9 is the first release where a variable validation can reference
  # another variable (the protected-prefix checks).
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0, < 7.0"
    }
  }
}
