# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

# source/terraform with the processor outputs of the sample repository (tests/terraform/run.sh
# writes scps.json and rcps.json before running this file): one policy per SID and one
# attachment per (SID, target). The AWS provider is mocked, so no AWS call is made.

mock_provider "aws" {
  mock_resource "aws_organizations_policy" {
    defaults = {
      id  = "p-mock0001"
      arn = "arn:aws:organizations::111111111111:policy/o-abcdefghij/service_control_policy/p-mock0001"
    }
  }
}

run "scp_and_rcp_counts" {
  assert {
    condition     = length(aws_organizations_policy.scp_policy) == 4
    error_message = "expected 4 SCP policies, one per SID of sample-repository/scp-management/scp-management.json"
  }

  assert {
    condition     = length(aws_organizations_policy_attachment.scp_attachment) == 6
    error_message = "expected 6 SCP attachments: Account, OU, two dev OUs and two accounts tagged type:core"
  }

  assert {
    condition     = length(aws_organizations_policy.rcp_policy) == 1 && length(aws_organizations_policy_attachment.rcp_attachment) == 1
    error_message = "expected 1 RCP policy and 1 attachment from sample-repository/rcp-management/rcp-management.json"
  }

  assert {
    condition     = alltrue([for policy in aws_organizations_policy.scp_policy : policy.type == "SERVICE_CONTROL_POLICY" && startswith(policy.name, "scp-mgmt-")])
    error_message = "SCP policies must have type SERVICE_CONTROL_POLICY and the scp-mgmt- name prefix"
  }

  assert {
    condition     = alltrue([for policy in aws_organizations_policy.rcp_policy : policy.type == "RESOURCE_CONTROL_POLICY" && startswith(policy.name, "rcp-mgmt-")])
    error_message = "RCP policies must have type RESOURCE_CONTROL_POLICY and the rcp-mgmt- name prefix"
  }
}
