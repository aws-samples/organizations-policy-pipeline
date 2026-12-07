# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

# Offline checks of the detailed report notification wiring: the validation project receives the
# topic ARN, the plan role may publish to the topic and the topic policy allows it. The Approval
# action keeps its own notification on the same topic. The AWS provider is mocked, so no AWS call
# is made.
# Approval message format: https://docs.aws.amazon.com/codepipeline/latest/userguide/approvals-json-format.html
# SNS Publish constraints: https://docs.aws.amazon.com/sns/latest/api/API_Publish.html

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

run "detailed_report_notification" {
  assert {
    condition = anytrue([
      for variable in aws_codebuild_project.validation.environment[0].environment_variable :
      variable.name == "REPORT_TOPIC_ARN" && variable.value == aws_sns_topic.approval_notification.arn
    ])
    error_message = "The validation project must pass the approval topic ARN as REPORT_TOPIC_ARN"
  }

  assert {
    condition = anytrue([
      for statement in jsondecode(aws_iam_role_policy.codebuild_policy_plan.policy).Statement :
      contains(statement.Action, "sns:Publish") && contains(try(tolist(statement.Resource), [tostring(statement.Resource)]), aws_sns_topic.approval_notification.arn)
    ])
    error_message = "The plan role must allow sns:Publish on the approval topic"
  }

  assert {
    condition = anytrue([
      for statement in jsondecode(aws_sns_topic_policy.pipeline.policy).Statement :
      try(statement.Sid, "") == "codebuild-plan" && contains(statement.Action, "SNS:Publish") && statement.Principal.AWS == aws_iam_role.codebuild_role_plan.arn
    ])
    error_message = "The topic policy must allow the plan role to publish (Sid codebuild-plan)"
  }

  assert {
    condition = anytrue([
      for statement in jsondecode(aws_sns_topic_policy.pipeline.policy).Statement :
      try(statement.Sid, "") == "codepipeline" && statement.Principal.AWS == aws_iam_role.codepipeline_role.arn
    ])
    error_message = "The topic policy must keep the CodePipeline publish statement for the approval request"
  }
}
