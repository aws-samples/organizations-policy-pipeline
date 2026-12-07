#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
#
# Produce the processor outputs that source/terraform reads (scps.json, rcps.json and
# declarative.json) from sample-repository, using the boto3 stub and the golden scenario, and copy
# them to <dest-dir>. No AWS call is made.
#
# Usage: tests/python/generate_sample_terraform_inputs.sh <dest-dir>
#
# DECLARATIVE_POLICY_TYPES (JSON list of service keys) selects the declarative services. The default
# is the six services whose policy type the pinned Terraform AWS provider accepts. securityhub-cspm is
# left out because provider v6.75.0 vendors aws-sdk-go-v2/service/organizations v1.62.2, whose enum has
# no SECURITYHUB_CSPM_POLICY, and the mock provider of terraform test still runs the provider's
# validation (decision 4 of the implementation plan). Pass all seven to exercise the processor:
#   DECLARATIVE_POLICY_TYPES='["bedrock","ec2","guardduty","inspector","s3","securityhub","securityhub-cspm"]'
# Sources:
#   https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/internal/service/organizations/policy.go
#   https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/go.mod
#   https://github.com/aws/aws-sdk-go-v2/blob/service/organizations/v1.63.0/service/organizations/CHANGELOG.md

set -euo pipefail

DEST="${1:-}"
if [ -z "$DEST" ]; then
  echo "usage: $0 <dest-dir>" >&2
  exit 2
fi

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
DEFAULT_TYPES='["bedrock","ec2","guardduty","inspector","s3","securityhub"]'

WORK_DIR="$(mktemp -d /tmp/sample-inputs.XXXXXX)"
trap 'rm -rf "$WORK_DIR"' EXIT

# Same layout as the CodeBuild validation build: the policy folders next to source/
for folder in scp-management rcp-management environments declarative-management; do
  cp -R "$REPO_ROOT/sample-repository/$folder" "$WORK_DIR/$folder"
done
mkdir -p "$WORK_DIR/source"
cp -R "$REPO_ROOT/source/policy-processor" "$WORK_DIR/source/policy-processor"
mkdir -p "$WORK_DIR/source/terraform"

export PYTHONPATH="$REPO_ROOT/tests/python/stubs${PYTHONPATH:+:$PYTHONPATH}"
export AWS_STUB_SCENARIO="$REPO_ROOT/tests/python/golden/scenario.json"
export SECURITY_GATE='["ERROR", "SECURITY_WARNING"]'
export DECLARATIVE_POLICY_TYPES="${DECLARATIVE_POLICY_TYPES:-$DEFAULT_TYPES}"

(
  cd "$WORK_DIR/source/terraform"
  python3 ../policy-processor/main.py --type scp > scp-run.log 2>&1 || { cat scp-run.log; exit 1; }
  python3 ../policy-processor/main.py --type rcp > rcp-run.log 2>&1 || { cat rcp-run.log; exit 1; }
  python3 ../policy-processor/declarative.py > declarative-run.log 2>&1 || { cat declarative-run.log; exit 1; }
)

mkdir -p "$DEST"
for name in scps rcps declarative; do
  cp "$WORK_DIR/source/terraform/$name.json" "$DEST/$name.json"
done
echo "== Sample processor outputs written to $DEST (declarative services: $DECLARATIVE_POLICY_TYPES)"
