# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

# Offline checks of var.declarative_policy_types: the plan role permissions, the policy ARNs and the
# validation project wiring (environment variable and buildspec line) change with the variable.
# The AWS provider is mocked, so no AWS call is made.
# Policy ARN format: https://docs.aws.amazon.com/organizations/latest/APIReference/API_PolicySummary.html
# DescribeEffectivePolicy: https://docs.aws.amazon.com/organizations/latest/APIReference/API_DescribeEffectivePolicy.html
# IAM resource types: https://docs.aws.amazon.com/service-authorization/latest/reference/list_organizations.html

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "111111111111"
    }
  }
  mock_data "aws_organizations_organization" {
    defaults = {
      id                = "o-abcdefghij"
      master_account_id = "111111111111"
    }
  }
  mock_data "aws_region" {
    defaults = {
      region = "us-east-1"
    }
  }

  # Computed ARNs get random strings by default, which the provider rejects at plan time
  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::111111111111:role/mock-role"
    }
  }
  mock_resource "aws_sns_topic" {
    defaults = {
      arn = "arn:aws:sns:us-east-1:111111111111:mock-topic"
    }
  }
  mock_resource "aws_kms_key" {
    defaults = {
      arn    = "arn:aws:kms:us-east-1:111111111111:key/00000000-0000-0000-0000-000000000000"
      key_id = "00000000-0000-0000-0000-000000000000"
    }
  }
  mock_resource "aws_s3_bucket" {
    defaults = {
      arn = "arn:aws:s3:::mock-bucket"
    }
  }
  mock_resource "aws_codestarconnections_connection" {
    defaults = {
      arn = "arn:aws:codeconnections:us-east-1:111111111111:connection/00000000-0000-0000-0000-000000000000"
    }
  }
  mock_resource "aws_codebuild_project" {
    defaults = {
      arn = "arn:aws:codebuild:us-east-1:111111111111:project/mock-project"
    }
  }
}

run "all_seven_types_enabled" {
  variables {
    declarative_policy_types = ["bedrock", "ec2", "guardduty", "inspector", "s3", "securityhub", "securityhub-cspm"]
  }

  assert {
    condition = anytrue([
      for statement in jsondecode(aws_iam_role_policy.codebuild_policy_plan.policy).Statement :
      contains(statement.Action, "Organizations:DescribeEffectivePolicy") && contains(try(tolist(statement.Resource), []), "arn:aws:organizations::111111111111:account/o-abcdefghij/*")
    ])
    error_message = "The plan role must allow Organizations:DescribeEffectivePolicy on the organization account ARNs"
  }

  assert {
    condition = anytrue([
      for statement in jsondecode(aws_iam_role_policy.codebuild_policy_plan.policy).Statement :
      contains(statement.Action, "Organizations:ListAccountsForParent") && contains(statement.Action, "Organizations:ListOrganizationalUnitsForParent") && contains(try(tolist(statement.Resource), []), "arn:aws:organizations::111111111111:root/o-abcdefghij/*") && contains(try(tolist(statement.Resource), []), "arn:aws:organizations::111111111111:ou/o-abcdefghij/*")
    ])
    error_message = "The plan role must allow the *ForParent list calls on the root and OU ARNs"
  }

  assert {
    condition = anytrue([
      for statement in jsondecode(aws_iam_role_policy.codebuild_policy_plan.policy).Statement :
      contains(statement.Action, "Organizations:DescribePolicy") && contains(try(tolist(statement.Resource), []), "arn:aws:organizations::111111111111:policy/o-abcdefghij/guardduty_policy/*") && contains(try(tolist(statement.Resource), []), "arn:aws:organizations::111111111111:policy/o-abcdefghij/securityhub_cspm_policy/*")
    ])
    error_message = "The policy ARN list must contain one entry per enabled declarative type (lower-cased type segment)"
  }

  assert {
    condition = alltrue([
      for statement in jsondecode(aws_iam_role_policy.codebuild_policy_apply.policy).Statement :
      contains(statement.Action, "Organizations:CreatePolicy") ? length([for arn in try(tolist(statement.Resource), []) : arn if can(regex(":policy/o-abcdefghij/", arn))]) == 9 : true
    ])
    error_message = "The apply role must be scoped to the SCP, RCP and seven declarative policy ARN patterns"
  }

  assert {
    condition = anytrue([
      for variable in aws_codebuild_project.validation.environment[0].environment_variable :
      variable.name == "DECLARATIVE_POLICY_TYPES" && variable.value == jsonencode(var.declarative_policy_types)
    ])
    error_message = "The validation project must pass DECLARATIVE_POLICY_TYPES as the JSON-encoded variable"
  }

  assert {
    condition     = contains(jsondecode(aws_codebuild_project.validation.source[0].buildspec).phases.build.commands, "python3 ../policy-processor/declarative.py")
    error_message = "The validation build phase must run the declarative processor"
  }

  assert {
    condition     = index(jsondecode(aws_codebuild_project.validation.source[0].buildspec).phases.build.commands, "python3 ../policy-processor/declarative.py") == index(jsondecode(aws_codebuild_project.validation.source[0].buildspec).phases.build.commands, "python3 ../policy-processor/main.py --type rcp") + 1
    error_message = "The declarative processor must run right after the RCP processor"
  }
}

run "all_seven_types_enabled_without_bedrock" {
  variables {
    declarative_policy_types = ["bedrock", "ec2", "guardduty", "inspector", "s3", "securityhub", "securityhub-cspm"]
    enable_bedrock           = false
  }

  assert {
    condition     = contains(jsondecode(aws_codebuild_project.validation.source[0].buildspec).phases.build.commands, "python3 ../policy-processor/declarative.py")
    error_message = "The non-Bedrock validation build phase must run the declarative processor"
  }
}

run "no_declarative_types" {
  variables {
    declarative_policy_types = []
  }

  assert {
    condition = !anytrue([
      for statement in jsondecode(aws_iam_role_policy.codebuild_policy_plan.policy).Statement :
      contains(statement.Action, "Organizations:DescribeEffectivePolicy") || contains(statement.Action, "Organizations:ListAccountsForParent")
    ])
    error_message = "Without declarative types the plan role must not get the preview permissions"
  }

  assert {
    condition = anytrue([
      for statement in jsondecode(aws_iam_role_policy.codebuild_policy_plan.policy).Statement :
      contains(statement.Action, "Organizations:DescribePolicy") && length(try(tolist(statement.Resource), [])) == 2 && contains(try(tolist(statement.Resource), []), "arn:aws:organizations::111111111111:policy/o-abcdefghij/service_control_policy/*") && contains(try(tolist(statement.Resource), []), "arn:aws:organizations::111111111111:policy/o-abcdefghij/resource_control_policy/*")
    ])
    error_message = "Without declarative types the policy ARN list must contain exactly the SCP and RCP entries"
  }

  assert {
    condition = anytrue([
      for variable in aws_codebuild_project.validation.environment[0].environment_variable :
      variable.name == "DECLARATIVE_POLICY_TYPES" && variable.value == "[]"
    ])
    error_message = "DECLARATIVE_POLICY_TYPES must be the empty JSON list by default"
  }
}

run "invalid_type_is_rejected" {
  command = plan

  variables {
    declarative_policy_types = ["guardduty", "backup"]
  }

  expect_failures = [var.declarative_policy_types]
}
