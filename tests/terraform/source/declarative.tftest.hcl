# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

# source/terraform with the declarative.json produced from sample-repository by
# tests/python/generate_sample_terraform_inputs.sh (run by tests/terraform/run.sh): one policy per
# (service, SID) and one attachment per entry. The generator enables the six services whose policy
# type the pinned AWS provider accepts; securityhub-cspm is validated by the processor tests only,
# because provider v6.75.0 rejects SECURITYHUB_CSPM_POLICY (its vendored aws-sdk-go-v2
# service/organizations v1.62.2 predates the enum value added in v1.63.0) and the mock provider
# still runs the provider's validation. The AWS provider is mocked, so no AWS call is made.
# https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/internal/service/organizations/policy.go
# https://github.com/aws/aws-sdk-go-v2/blob/service/organizations/v1.63.0/service/organizations/CHANGELOG.md

mock_provider "aws" {
  mock_resource "aws_organizations_policy" {
    defaults = {
      id  = "p-mock0001"
      arn = "arn:aws:organizations::111111111111:policy/o-abcdefghij/guardduty_policy/p-mock0001"
    }
  }
}

run "declarative_counts_and_types" {
  assert {
    condition     = length(aws_organizations_policy.declarative) == 10
    error_message = "expected 10 declarative policies: guardduty 3, s3 1, ec2 3, inspector 1, securityhub 1, bedrock 1 (one per SID of the six sample manifests)"
  }

  assert {
    condition     = length(aws_organizations_policy_attachment.declarative) == 14
    error_message = "expected 14 declarative attachments: guardduty 4 (Root, two dev OUs, Workload OU), s3 1, ec2 6 (Root, four core OUs, one account), inspector 1, securityhub 1, bedrock 1"
  }

  assert {
    condition = alltrue([
      for key, policy in aws_organizations_policy.declarative :
      policy.type == lookup({
        bedrock     = "BEDROCK_POLICY"
        ec2         = "DECLARATIVE_POLICY_EC2"
        guardduty   = "GUARDDUTY_POLICY"
        inspector   = "INSPECTOR_POLICY"
        s3          = "S3_POLICY"
        securityhub = "SECURITYHUB_POLICY"
      }, split("-mgmt-", policy.name)[0], "unknown")
    ])
    error_message = "every declarative policy must carry the Organizations policy type of its service"
  }

  assert {
    condition = alltrue([
      for key, policy in aws_organizations_policy.declarative :
      startswith(policy.name, "${split("-mgmt-", policy.name)[0]}-mgmt-") && key == "${split("-mgmt-", policy.name)[0]}-${split("-mgmt-", policy.name)[1]}"
    ])
    error_message = "declarative policies must be named <service>-mgmt-<SID> and keyed <service>-<SID>"
  }

  assert {
    condition = alltrue([
      for key, policy in aws_organizations_policy.declarative :
      can(jsondecode(policy.content)) && length(keys(jsondecode(policy.content))) == 1
    ])
    error_message = "every declarative policy content must be a JSON document with one top-level key"
  }

  assert {
    condition = alltrue([
      for key, attachment in aws_organizations_policy_attachment.declarative :
      can(regex("^(r-[0-9a-z]{4,32}|ou-[0-9a-z]{4,32}-[a-z0-9]{8,32}|[0-9]{12})$", attachment.target_id))
    ])
    error_message = "every declarative attachment target must be a root, OU or account ID"
  }

  assert {
    condition     = length(aws_organizations_policy.scp_policy) == 4 && length(aws_organizations_policy.rcp_policy) == 1
    error_message = "the SCP and RCP resources must be unchanged by the declarative block"
  }
}
