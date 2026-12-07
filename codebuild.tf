# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

## +-------
## | CODEBUILD - Plan & Validation
## +---------------------------------

resource "aws_codebuild_project" "validation" {
  name         = "${var.project_name}-validation"
  description  = "Validates repository files"
  service_role = aws_iam_role.codebuild_role_plan.arn
  tags         = var.tags

  artifacts {
    type = "CODEPIPELINE"
  }

  environment {
    compute_type                = "BUILD_GENERAL1_SMALL"
    image                       = "aws/codebuild/standard:7.0"
    type                        = "LINUX_CONTAINER"
    image_pull_credentials_type = "CODEBUILD"
    environment_variable {
      name  = "SECURITY_GATE"
      value = jsonencode(var.security_gate)
    }
    environment_variable {
      name  = "INFERENCE_PROFILE"
      value = jsonencode(var.bedrock_model_id)
    }
    environment_variable {
      name  = "SUMMARY_LANGUAGE"
      value = local.bedrock_summary_languages[var.bedrock_summary_language]
    }
    environment_variable {
      name  = "DECLARATIVE_POLICY_TYPES"
      value = jsonencode(var.declarative_policy_types)
    }
    environment_variable {
      name  = "REPORT_TOPIC_ARN"
      value = aws_sns_topic.approval_notification.arn
    }
  }



  logs_config {
    cloudwatch_logs {
      group_name = "${var.project_name}-validation"
    }
  }

  source {
    type = "CODEPIPELINE"
    # The buildspec runs in bash with pipefail, so a failing command on the left side of a pipe
    # (for example "terraform plan | tee tf.log") fails the build instead of returning tee's exit code.
    # Buildspec version 0.2 runs every command of the build in the same shell instance:
    # https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html
    buildspec = jsonencode({
      version = "0.2"
      phases = {
        install = {
          commands = [
            "set -o pipefail",
            "echo  '[INFO] [INSTALL] Installing dependencies'",
            # Terraform is downloaded from the official HashiCorp release site, because it is not available in the
            # CodeBuild image. The download is verified before use: the SHA256SUMS signature must match the HashiCorp
            # release key (local.hashicorp_pgp_fingerprint) and the zip must match its SHA256 checksum.
            "wget https://releases.hashicorp.com/terraform/${local.terraform_version}/terraform_${local.terraform_version}_linux_amd64.zip",
            "wget https://releases.hashicorp.com/terraform/${local.terraform_version}/terraform_${local.terraform_version}_SHA256SUMS",
            "wget https://releases.hashicorp.com/terraform/${local.terraform_version}/terraform_${local.terraform_version}_SHA256SUMS.sig",
            "wget -O hashicorp.asc https://www.hashicorp.com/.well-known/pgp-key.txt",
            "echo '[INFO] [INSTALL] Verifying Terraform signature and checksum'",
            "gpg --import hashicorp.asc",
            "gpg --status-fd 1 --verify terraform_${local.terraform_version}_SHA256SUMS.sig terraform_${local.terraform_version}_SHA256SUMS | grep -Eq '^\\[GNUPG:\\] VALIDSIG .* ${local.hashicorp_pgp_fingerprint}$'",
            "grep ' terraform_${local.terraform_version}_linux_amd64.zip$' terraform_${local.terraform_version}_SHA256SUMS | sha256sum -c -",
            "unzip terraform_*_linux_amd64.zip -d /usr/bin/",
            "chmod +x /usr/bin/terraform",
            "mkdir source",
            "cd source",
            "aws s3api get-object --bucket ${aws_s3_bucket.artifacts.id} --key scripts/source.zip source.zip",
            "unzip source.zip -d .",
            "rm source.zip",
            "echo '[INFO] [INSTALL] Installing finished'"
          ]
        }
        build = {
          commands = var.enable_bedrock ? [
            "set -o pipefail",
            "echo '[INFO] Starting build phase'",
            "cd terraform/",
            "python3 ../policy-processor/main.py --type scp",
            "python3 ../policy-processor/main.py --type rcp",
            "python3 ../policy-processor/declarative.py",
            "terraform init -backend-config='bucket=${aws_s3_bucket.tfstate.id}' -backend-config='key=${var.project_name}.tfstate' -backend-config='region=${data.aws_region.current.region}'",
            "terraform plan | tee tf.log",
            "python3 ../bedrock-prompt/prompt.py",
            "SUMMARY=$(cat summary.txt)",
            "export SUMMARY"
            ] : [
            "set -o pipefail",
            "echo '[INFO] Starting build phase'",
            "cd terraform/",
            "python3 ../policy-processor/main.py --type scp",
            "python3 ../policy-processor/main.py --type rcp",
            "python3 ../policy-processor/declarative.py",
            "terraform init -backend-config='bucket=${aws_s3_bucket.tfstate.id}' -backend-config='key=${var.project_name}.tfstate' -backend-config='region=${data.aws_region.current.region}'",
            "terraform plan | tee tf.log",
            "SUMMARY=$(echo 'You have new AWS Organizations policy changes to approve. See Validation-Plan logs for more details.')",
            "export SUMMARY"
          ]
        }
      }
      artifacts = {
        name = "org-policies-artifacts"
        files = [
          "**/*"
        ]
      }
      env = {
        shell = "bash"
        "exported-variables" = [
          "SUMMARY"
        ]
      }
    })
  }

  encryption_key = aws_kms_key.pipeline_key.arn
}

## +-------
## | CODEBUILD - Apply
## +---------------------------------

resource "aws_codebuild_project" "apply" {
  name         = "${var.project_name}-apply"
  description  = "Applies policy changes"
  service_role = aws_iam_role.codebuild_role_apply.arn
  tags         = var.tags

  artifacts {
    type = "CODEPIPELINE"
  }

  logs_config {
    cloudwatch_logs {
      group_name = "${var.project_name}-apply"
    }
  }

  environment {
    compute_type                = "BUILD_GENERAL1_SMALL"
    image                       = "aws/codebuild/standard:7.0"
    type                        = "LINUX_CONTAINER"
    image_pull_credentials_type = "CODEBUILD"
  }

  source {
    type = "CODEPIPELINE"
    # Same shell settings as the validation project: bash with pipefail, so the piped checksum
    # verification in the install phase fails the build when a command on the left of a pipe fails.
    buildspec = jsonencode({
      version = "0.2"
      phases = {
        install = {
          commands = [
            "set -o pipefail",
            "echo  '[INFO] [INSTALL] Installing dependencies'",
            # Terraform is downloaded from the official HashiCorp release site, because it is not available in the
            # CodeBuild image. The download is verified before use: the SHA256SUMS signature must match the HashiCorp
            # release key (local.hashicorp_pgp_fingerprint) and the zip must match its SHA256 checksum.
            "wget https://releases.hashicorp.com/terraform/${local.terraform_version}/terraform_${local.terraform_version}_linux_amd64.zip",
            "wget https://releases.hashicorp.com/terraform/${local.terraform_version}/terraform_${local.terraform_version}_SHA256SUMS",
            "wget https://releases.hashicorp.com/terraform/${local.terraform_version}/terraform_${local.terraform_version}_SHA256SUMS.sig",
            "wget -O hashicorp.asc https://www.hashicorp.com/.well-known/pgp-key.txt",
            "echo '[INFO] [INSTALL] Verifying Terraform signature and checksum'",
            "gpg --import hashicorp.asc",
            "gpg --status-fd 1 --verify terraform_${local.terraform_version}_SHA256SUMS.sig terraform_${local.terraform_version}_SHA256SUMS | grep -Eq '^\\[GNUPG:\\] VALIDSIG .* ${local.hashicorp_pgp_fingerprint}$'",
            "grep ' terraform_${local.terraform_version}_linux_amd64.zip$' terraform_${local.terraform_version}_SHA256SUMS | sha256sum -c -",
            "unzip terraform_*_linux_amd64.zip -d /usr/bin/",
            "chmod +x /usr/bin/terraform",
            "echo '[INFO] [INSTALL] Installing finished'"
          ]
        }
        build = {
          commands = [
            "set -o pipefail",
            "echo '[INFO] Starting build phase'",
            "cd source/terraform",
            "terraform init -backend-config='bucket=${aws_s3_bucket.tfstate.id}' -backend-config='key=${var.project_name}.tfstate' -backend-config='region=${data.aws_region.current.region}'",
            "terraform apply -auto-approve"
          ]
        }
      }
      artifacts = {
        files = [
          "**/*"
        ]
      }
      env = {
        shell = "bash"
      }
    })
  }

  encryption_key = aws_kms_key.pipeline_key.arn
}