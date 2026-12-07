# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

# Offline checks of the CodeBuild buildspecs and of the plan role permissions added for the
# Target.Type validation (fix d). The AWS provider is mocked, so no AWS call is made.
# Buildspec reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html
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
  # (for example service_role of aws_codebuild_project), so they get well-formed values.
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

run "buildspecs_with_bedrock" {
  assert {
    condition     = jsondecode(aws_codebuild_project.validation.source[0].buildspec).env.shell == "bash"
    error_message = "The validation buildspec must run in bash (env.shell) so that set -o pipefail is available"
  }

  assert {
    condition     = jsondecode(aws_codebuild_project.validation.source[0].buildspec).phases.install.commands[0] == "set -o pipefail"
    error_message = "The validation install phase must start with set -o pipefail"
  }

  assert {
    condition     = jsondecode(aws_codebuild_project.validation.source[0].buildspec).phases.build.commands[0] == "set -o pipefail"
    error_message = "The validation build phase must start with set -o pipefail"
  }

  assert {
    condition     = contains(jsondecode(aws_codebuild_project.validation.source[0].buildspec).phases.build.commands, "python3 ../policy-processor/main.py --type scp")
    error_message = "The validation build phase must run the unified processor for SCPs"
  }

  assert {
    condition     = contains(jsondecode(aws_codebuild_project.validation.source[0].buildspec).phases.build.commands, "python3 ../policy-processor/main.py --type rcp")
    error_message = "The validation build phase must run the unified processor for RCPs"
  }

  assert {
    condition     = contains(jsondecode(aws_codebuild_project.validation.source[0].buildspec).phases.build.commands, "python3 ../bedrock-prompt/prompt.py")
    error_message = "With enable_bedrock the validation build phase must run the Bedrock prompt"
  }

  assert {
    condition     = contains(jsondecode(aws_codebuild_project.validation.source[0].buildspec).env["exported-variables"], "SUMMARY")
    error_message = "The validation buildspec must export SUMMARY for the approval stage"
  }

  assert {
    condition     = jsondecode(aws_codebuild_project.apply.source[0].buildspec).env.shell == "bash"
    error_message = "The apply buildspec must run in bash (env.shell)"
  }

  assert {
    condition     = jsondecode(aws_codebuild_project.apply.source[0].buildspec).phases.install.commands[0] == "set -o pipefail"
    error_message = "The apply install phase must start with set -o pipefail"
  }

  assert {
    condition     = jsondecode(aws_codebuild_project.apply.source[0].buildspec).phases.build.commands[0] == "set -o pipefail"
    error_message = "The apply build phase must start with set -o pipefail"
  }
}

run "buildspecs_without_bedrock" {
  variables {
    enable_bedrock = false
  }

  assert {
    condition     = jsondecode(aws_codebuild_project.validation.source[0].buildspec).phases.build.commands[0] == "set -o pipefail"
    error_message = "The non-Bedrock validation build phase must start with set -o pipefail"
  }

  assert {
    condition     = contains(jsondecode(aws_codebuild_project.validation.source[0].buildspec).phases.build.commands, "python3 ../policy-processor/main.py --type scp")
    error_message = "The non-Bedrock validation build phase must run the unified processor for SCPs"
  }

  assert {
    condition     = contains(jsondecode(aws_codebuild_project.validation.source[0].buildspec).phases.build.commands, "python3 ../policy-processor/main.py --type rcp")
    error_message = "The non-Bedrock validation build phase must run the unified processor for RCPs"
  }

  assert {
    condition     = !contains(jsondecode(aws_codebuild_project.validation.source[0].buildspec).phases.build.commands, "python3 ../bedrock-prompt/prompt.py")
    error_message = "Without enable_bedrock the validation build phase must not run the Bedrock prompt"
  }

  assert {
    condition     = anytrue([for command in jsondecode(aws_codebuild_project.validation.source[0].buildspec).phases.build.commands : can(regex("AWS Organizations policy changes to approve", command))])
    error_message = "Without enable_bedrock the SUMMARY must mention the policy changes to approve"
  }
}

run "plan_role_permissions_for_target_validation" {
  assert {
    condition = anytrue([
      for statement in jsondecode(aws_iam_role_policy.codebuild_policy_plan.policy).Statement :
      contains(statement.Action, "Organizations:DescribeAccount") && contains(try(tolist(statement.Resource), []), "arn:aws:organizations::111111111111:account/o-abcdefghij/*")
    ])
    error_message = "The plan role must allow Organizations:DescribeAccount on the organization account ARNs"
  }

  assert {
    condition = anytrue([
      for statement in jsondecode(aws_iam_role_policy.codebuild_policy_plan.policy).Statement :
      contains(statement.Action, "Organizations:DescribeOrganizationalUnit") && contains(try(tolist(statement.Resource), []), "arn:aws:organizations::111111111111:ou/o-abcdefghij/*")
    ])
    error_message = "The plan role must allow Organizations:DescribeOrganizationalUnit on the organization OU ARNs"
  }

  assert {
    condition = anytrue([
      for statement in jsondecode(aws_iam_role_policy.codebuild_policy_plan.policy).Statement :
      contains(statement.Action, "Organizations:ListTagsForResource") && contains(try(tolist(statement.Resource), []), "arn:aws:organizations::111111111111:account/o-abcdefghij/*")
    ])
    error_message = "The plan role must keep Organizations:ListTagsForResource on the organization account ARNs"
  }

  assert {
    condition = anytrue([
      for statement in jsondecode(aws_iam_role_policy.codebuild_policy_plan_unscoped.policy).Statement :
      contains(statement.Action, "Organizations:ListRoots") && contains(statement.Action, "Organizations:ListAccounts")
    ])
    error_message = "The unscoped plan policy must allow Organizations:ListRoots and Organizations:ListAccounts"
  }

  assert {
    condition = alltrue([
      for statement in jsondecode(aws_iam_role_policy.codebuild_policy_plan.policy).Statement :
      try(tostring(statement.Resource), "") != "*"
    ])
    error_message = "The resource-scoped plan policy must not contain a statement with Resource *"
  }
}
