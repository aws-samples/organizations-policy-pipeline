# Manage AWS Organizations policies as code by using AWS CodePipeline and Amazon Bedrock
## Overview
You can use authorization policies in AWS Organizations to centrally configure and manage access for principals and resources in your member accounts. [Service control policies (SCPs)](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html) define the maximum available permissions for the AWS Identity and Access Management (IAM) roles and users in your organization. [Resource control policies (RCPs)](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html) define the maximum available permissions available for resources in your organization. [Declarative policies](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_declarative_policies.html) centrally declare and enforce the configuration of a service (for example, Amazon S3 Block Public Access or Amazon GuardDuty enablement) for the accounts in scope.

This pattern helps you to manage SCPs, RCPs and declarative policies as infrastructure as code (IaC) that you deploy through a continuous integration and continuous deployment (CI/CD) pipeline. By using AWS CloudFormation or Hashicorp Terraform to manage these policies, you can reduce the burden associated with building and maintaining multiple authorization policies.

This pattern includes the following features:
- You create, delete, and update the policies by using manifest files (scp-management.json, rcp-management.json and one `<service>-management.json` per declarative policy type).
- You work with guardrails instead of policies. You define your guardrails and their targets in the manifest files.
- The pipeline, which uses AWS CodeBuild and AWS CodePipeline, merges and optimizes the guardrails in the manifest files. For each statement in the manifest file, the pipeline combines the guardrails into a single SCP or RCP and then applies it to the defined targets.
- Declarative policies for Amazon Bedrock, Amazon EC2, Amazon GuardDuty, Amazon Inspector, Amazon S3, AWS Security Hub and AWS Security Hub CSPM follow the same manifest model. The pipeline validates each policy document against the documented syntax, shows the effective policy that the affected accounts have today and simulates the effective policy that the manifests produce.
- AWS Organizations applies the policies to your targets. A target can be the organization root, an AWS account, an organizational unit (OU), an environment (which is a group of accounts or OUs that you define in the environments.json file), or a group of accounts that share an [AWS tag](https://docs.aws.amazon.com/whitepapers/latest/tagging-best-practices/what-are-tags.html). The pipeline checks that every target ID matches its type and exists in the organization before planning.
- Amazon Bedrock reads the pipeline logs (SCP, RCP, declarative policies and the Terraform plan) and writes two outputs: a short approval summary shown in the CodePipeline approval screen and a detailed plain-text report emailed through Amazon SNS before the approval request. You choose the language of both (English, Spanish or Brazilian Portuguese) with the `bedrock_summary_language` variable. See [Notifications](#notifications).
- The pipeline requires a manual approval. The approver can review the executive summary that Amazon Bedrock prepared, which helps them understand the changes.

![Architecture](https://docs.aws.amazon.com/images/prescriptive-guidance/latest/patterns/images/pattern-img/372a1ace-5b2e-4f93-9f88-b5b0519ded48/images/a2cceb99-2b93-48e0-b072-bc61a572201f.png)

For prerequisites and instructions for using this AWS Prescriptive Guidance pattern, see [Manage AWS Organizations policies as code by using AWS CodePipeline and Amazon Bedrock](https://docs.aws.amazon.com/prescriptive-guidance/latest/patterns/manage-organizations-policies-as-code.html).

## Supported policy types

| Service key | AWS Organizations policy type | Policy document key | Syntax reference |
|---|---|---|---|
| `scp` | `SERVICE_CONTROL_POLICY` | IAM policy document | [SCP syntax](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_syntax.html) |
| `rcp` | `RESOURCE_CONTROL_POLICY` | IAM policy document | [RCP syntax](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps_syntax.html) |
| `bedrock` | `BEDROCK_POLICY` | `bedrock` | [Amazon Bedrock policy syntax](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_bedrock_syntax.html) |
| `ec2` | `DECLARATIVE_POLICY_EC2` | `ec2_attributes` | [EC2 policy syntax](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_ec2_syntax.html) |
| `guardduty` | `GUARDDUTY_POLICY` | `guardduty` | [Amazon GuardDuty policy syntax](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_guardduty_syntax.html) |
| `inspector` | `INSPECTOR_POLICY` | `inspector` | [Amazon Inspector policy syntax](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_inspector_syntax.html) |
| `s3` | `S3_POLICY` | `s3_attributes` | [Amazon S3 policy syntax](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_s3_syntax.html) |
| `securityhub` | `SECURITYHUB_POLICY` | `securityhub` | [Security Hub policy syntax](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_security_hub_syntax.html) |
| `securityhub-cspm` | `SECURITYHUB_CSPM_POLICY` | `securityhub_cspm` | [Security Hub CSPM policy syntax](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_security_hub_cspm_syntax.html) |

The policy type values are the `Type` values of [CreatePolicy](https://docs.aws.amazon.com/organizations/latest/APIReference/API_CreatePolicy.html). Policy sizes are limited by the [AWS Organizations quotas](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html#min-max-values): 10,240 characters for an SCP, 5,120 for an RCP and 10,000 for declarative policies and Security Hub policies. SCPs and RCPs are merged and optimized by the pipeline to stay under their limits; declarative policies are deployed as written and the processor logs the size of each document against the 10,000-character figure.

## Declarative policies layout

Declarative policies live under `declarative-management/` in the policy repository, one folder per service. Each folder holds a manifest and the policy documents it refers to:

```
declarative-management/
  guardduty-policies/
    guardduty-management.json
    policies/
      guardduty-basic-plan.json
      guardduty-eks.json
  s3-policies/
    s3-management.json
    policies/
      s3-bpa.json
  bedrock-policies/ ... ec2-policies/ ... inspector-policies/ ... securityhub-policies/ ... securityhub-cspm-policies/
```

A manifest is a list of statements. Unlike SCP and RCP statements, declarative statements have no `Guardrails` list: there is nothing to merge, each statement deploys one policy document from `policies/<Policy>.json` as written.

```json
[
    {
        "SID": "guardduty-baseline",
        "Target": {
            "Type": "Root",
            "ID": "Root:r-1xxx"
        },
        "Policy": "guardduty-basic-plan",
        "Comments": "Foundational threat detection and S3 protection in every Region for all accounts"
    }
]
```

- `SID` must be unique within the manifest. The policy is created in AWS Organizations as `<service>-mgmt-<SID>` (for example `guardduty-mgmt-guardduty-baseline`).
- `Target.Type` is `Root`, `OU`, `Account`, `Environment` or `Tag`. `Root`, `OU` and `Account` use the `Name:ID` convention (`Root:r-1xxx`, `Workload:ou-1xxx-xxrryyzz`, `app-dev:012345678901`); the name is informational, the ID is validated. `Environment` refers to an `ID` of `environments/environments.json`, whose entries use the same `Name:ID` convention. `Tag` is `key:value` and selects every account that carries the tag.
- `Policy` is the file name under `policies/` without the `.json` extension.
- Policy documents are written in the authored form, where every setting is an object of inheritance operators (`@@assign`, `@@append`, `@@remove`, `@@operators_allowed_for_child_policies`). The processor validates the attribute names and values against the syntax pages listed above and fails the pipeline with the JSON path of every problem.

The `sample-repository/declarative-management/` folder contains a complete example for each of the seven services.

## Prerequisites

Each policy type must be enabled on the organization root before the pipeline can create policies of that type:

```
aws organizations enable-policy-type --root-id r-1xxx --policy-type GUARDDUTY_POLICY
```

The Validation-Plan stage calls [ListRoots](https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListRoots.html) and fails with this command in the log when an enabled service has a policy type whose status is not `ENABLED`. Some services also need their own setup before a declarative policy takes effect, such as trusted access for the service or a delegated administrator account; see the user guide page of each service linked in the table above and the [declarative policies overview](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_declarative_policies.html).

## Enabling declarative policy types

The `declarative_policy_types` variable lists the service keys that the pipeline manages. It is empty by default, so existing deployments keep managing only SCPs and RCPs.

```hcl
declarative_policy_types = ["guardduty", "s3", "ec2"]
```

The variable drives three things: the manifests the processor reads (one `declarative-management/<service>-policies/` folder per key), the policy ARN patterns and effective policy preview permissions granted to the CodeBuild roles, and the policies that `source/terraform` creates. The processor writes `declarative.json` with one entry per enabled service. To stop managing a service, first empty its manifest (`[]`) and run the pipeline, so that Terraform destroys its policies and attachments while the CodeBuild roles still hold the permissions on that policy type; then remove the key from the variable. Removing the key first leaves the policies in the Terraform state without `DescribePolicy`, `DetachPolicy` and `DeletePolicy` permissions on their ARNs, and the next plan fails.

`securityhub-cspm` is fully supported by the processor, the schema validation and the samples, but the Terraform AWS provider creates `SECURITYHUB_CSPM_POLICY` resources only when the provider vendors `aws-sdk-go-v2/service/organizations` v1.63.0 or newer. The newest 6.x release at the time of writing, [v6.75.0](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/go.mod), pins v1.62.2, and its [policy type validation](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/internal/service/organizations/policy.go) rejects the value at plan time; the SDK added `SECURITYHUB_CSPM_POLICY` in [service/organizations v1.63.0](https://github.com/aws/aws-sdk-go-v2/blob/service/organizations/v1.63.0/service/organizations/CHANGELOG.md). Both Terraform modules use the `~> 6.0` constraint, which picks the newest 6.x release at `terraform init`, so once such a release exists you only need to add `securityhub-cspm` to the variable. Until then the processor logs a notice when the key is enabled. Accepted values are listed in the [aws_organizations_policy documentation](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/organizations_policy).

## Effective policy preview and simulation

For every enabled declarative service, the Validation-Plan log shows two things per affected account (the accounts below each root or OU target, plus the accounts targeted directly or through tags):

1. The effective policy the account has today, read with [DescribeEffectivePolicy](https://docs.aws.amazon.com/organizations/latest/APIReference/API_DescribeEffectivePolicy.html), or `no effective <TYPE> policy today` when the account has none. Accounts with identical content are grouped. The preview covers at most 50 accounts per service; the log says when it was truncated.
2. The simulated effective policy, computed from the policies in the manifests along the chain root -> OUs -> account with the documented [inheritance operators](https://docs.aws.amazon.com/organizations/latest/userguide/policy-operators.html) (`@@assign`, `@@append`, `@@remove` and `@@operators_allowed_for_child_policies`, see the [inheritance examples](https://docs.aws.amazon.com/organizations/latest/userguide/inheritance-examples.html)). Operations that a parent policy does not allow are logged as ignored.

The simulation is logged under the heading `Simulated effective policy (pipeline-managed policies only; policies attached outside this pipeline are not included)`. It does not include:

- policies attached outside this pipeline (they appear only in the current-state preview, never in the simulated result);
- a before/after diff between the current and the simulated effective policy;
- the attachment order used by AWS for policies attached to the same root, OU or account: the simulation uses the manifest order;
- service-specific effective-policy semantics, such as `disable_in_regions` taking precedence over `enable_in_regions`, GuardDuty Region blocks replacing the `default` block, Security Hub CSPM Region blocks replacing `default`, or the GuardDuty rule that `foundational` must be enabled at the effective level;
- the EC2 declarative policy account status report;
- deep validation of the values inside `allowed_images_settings.image_criteria`, `networking_flex_cost_allocation` (EC2) and `custom_control_parameters` (Security Hub CSPM), which are accepted as written;
- an effective-policy preview for SCPs and RCPs, which DescribeEffectivePolicy does not support.

## Notifications

With Amazon Bedrock enabled, every execution publishes two messages to the SNS topic `<project_name>-approval-notification`, so one subscription receives both:

1. The detailed report. When `enable_bedrock` is true, the Validation-Plan build runs `source/bedrock-prompt/prompt.py`, which sends the four logs (`scp.log`, `rcp.log`, `declarative.log`, `tf.log`) to Amazon Bedrock and publishes the `<detailed_report>` section of the answer to the topic with the subject `AWS Organizations policy changes awaiting approval`. The [SNS Publish](https://docs.aws.amazon.com/sns/latest/api/API_Publish.html) subject must be shorter than 100 characters and contain no line breaks, and SNS email delivery is plain text, so the report uses fixed-width sections (OVERVIEW, CHANGES BY POLICY TYPE, AFFECTED TARGETS, EFFECTIVE POLICY PREVIEW, ACCESS ANALYZER FINDINGS, RISKS AND RECOMMENDATIONS, HOW TO REVIEW) with lines of at most 78 characters. A header names the pipeline, the CodeBuild build ID and the commit ([CodeBuild environment variables](https://docs.aws.amazon.com/codebuild/latest/userguide/build-env-ref-env-vars.html)). The report is also written to `report.txt` in the build. Terraform passes the topic ARN to the build as `REPORT_TOPIC_ARN` and grants `sns:Publish` to the plan role; when the variable is unset the script prints a notice and skips publication.
2. The approval request. The manual approval action publishes its own [JSON message](https://docs.aws.amazon.com/codepipeline/latest/userguide/approvals-json-format.html) with `approvalReviewLink` and `customData`. `customData` is the `<approval_summary>` section of the Bedrock answer, capped at 1000 characters because CodePipeline [limits action configuration values to 1000 characters](https://docs.aws.amazon.com/codepipeline/latest/userguide/limits.html); when the model writes more, the script cuts at the last whitespace and appends `...`, and the full content remains in the detailed report. Without Bedrock, `customData` is a fixed sentence pointing to the Validation-Plan logs.

## Target validation

Before any policy is planned, the processors check every `Target` of every manifest:

- the ID must match the format of its `Type`: 12 digits for `Account`, `ou-[0-9a-z]{4,32}-[a-z0-9]{8,32}` for `OU` and `r-[0-9a-z]{4,32}` for `Root` ([AttachPolicy](https://docs.aws.amazon.com/organizations/latest/APIReference/API_AttachPolicy.html)); a statement with `Type` `OU` and an account ID fails;
- the target must exist in the organization (`DescribeAccount`, `DescribeOrganizationalUnit` or `ListRoots`); entries of `environments.json` are checked the same way;
- a `Tag` target must select at least one account, and an error while reading account tags fails the pipeline instead of silently detaching the policy from the accounts it covered.

`Root` is accepted as a target type for every policy type, SCPs and RCPs included.

## Tests

The repository ships offline tests that need no AWS credentials: Python unit tests with a boto3 stub (`tests/python`), a buildspec check (`tests/shell`) and Terraform validate/test runs with a mock provider for both modules (`tests/terraform`). Run everything with `bash tests/run_all.sh`; see the headers of the scripts for the individual commands.
