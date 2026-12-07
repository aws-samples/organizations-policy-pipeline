# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

variable "project_name" {
  description = "Project name"
  default     = "org-policy-mgmt"
}

variable "provider_type" {
  description = "The name of the external provider where your third-party code repository is configured. Valid values are Bitbucket, GitHub, GitHubEnterpriseServer, GitLab, GitLabSelfManaged or CodeCommit"
  validation {
    condition     = contains(["Bitbucket", "GitHub", "GitHubEnterpriseServer", "GitLab", "GitLabSelfManaged", "CodeCommit"], var.provider_type)
    error_message = "Valid values are Bitbucket, GitHub, GitHubEnterpriseServer, GitLab, GitLabSelfManaged or CodeCommit."
  }
  default     = "GitHub"
}

variable "full_repository_name" {
  description = "The name of the code repository where Organization Policies will be managed. Pattern would be 'org/repo_name'. If you want to use CodeCommit, cc/repo-name"  
  validation {
    condition     = can(regex("^[a-zA-Z0-9-_]+/[a-zA-Z0-9-_]+$", var.full_repository_name))
    error_message = "Repository name must be in format 'org/repo-name'."
  }
  default     = "org/org-policy-mgmt-pipeline"
}

variable "branch_name" {
  description = "The name of the Git branch that will be used for Policies deployment"
  default     = "main"
}

variable "terraform_version" {
  description = "Terraform version to be used in the pipeline"
  type        = string
  default     = "1.9.8"
}

variable "enable_bedrock" {
  description = "Enable Amazon Bedrock to summarize pipeline logs for manual approval stage"
  type        = bool
  default     = true
}

variable "bedrock_model_id" {
  description = "If enable_bedrock is true, define the Bedrock model you want to use"
  type = string
  default = "global.anthropic.claude-sonnet-4-20250514-v1:0"
  validation {
    condition     = can(regex("^((global|us|eu|apac|au|jp|in|ca)\\.)?[a-z0-9-]+\\.[^./]+$", var.bedrock_model_id))
    error_message = "bedrock_model_id must be a model ID (provider.model) or a system-defined inference profile ID with a global, us, eu, apac, au, jp, in or ca prefix. ARNs are not supported, because the IAM permissions are scoped from this value."
  }
}

variable "bedrock_summary_language" {
  description = "If enable_bedrock is true, define the language of the Bedrock summary. Valid values are en (English), es (Spanish) and pt-BR (Brazilian Portuguese)"
  type        = string
  default     = "en"
  validation {
    condition     = contains(keys(local.bedrock_summary_languages), var.bedrock_summary_language)
    error_message = "Valid values are ${join(", ", keys(local.bedrock_summary_languages))}."
  }
}

variable "declarative_policy_types" {
  description = "Declarative policy types managed by the pipeline, as service keys: bedrock (BEDROCK_POLICY), ec2 (DECLARATIVE_POLICY_EC2), guardduty (GUARDDUTY_POLICY), inspector (INSPECTOR_POLICY), s3 (S3_POLICY), securityhub (SECURITYHUB_POLICY) and securityhub-cspm (SECURITYHUB_CSPM_POLICY). Each type must be enabled on the organization root beforehand (aws organizations enable-policy-type); the Validation-Plan stage fails otherwise. securityhub-cspm needs a Terraform AWS provider release vendoring aws-sdk-go-v2/service/organizations >= v1.63.0 (v6.75.0 pins v1.62.2)."
  type        = list(string)
  default     = []
  validation {
    condition     = alltrue([for t in var.declarative_policy_types : contains(keys(local.declarative_policy_types), t)])
    error_message = "Valid values are ${join(", ", keys(local.declarative_policy_types))}."
  }
}

variable "security_gate" {
  description = "SCPs and RCP policies are analyzed by IAM Access Analyzer. Define which type of findings break the pipeline. Recommended at least ERROR and SECURITY_WARNING"
  validation {
    condition     = alltrue([for finding in var.security_gate : contains(["ERROR", "SECURITY_WARNING", "SUGGESTION", "WARNING"], finding)])
    error_message = "Valid values are ERROR, SECURITY_WARNING, SUGGESTION and WARNING"  
  }
  type = list(string)
  default = ["ERROR", "SECURITY_WARNING"]
}

variable "tags" {
  description = "Tags for resources"
  default = {
    environment = "prd"
    terraform   = "true"
  }
}