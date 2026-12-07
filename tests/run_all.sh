#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
#
# Runs every offline check of the repository: Python unit tests (boto3 stub), the buildspec
# pipefail test and the Terraform validate/test runs for both modules. No AWS call is made.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/.." && pwd)"
cd "$REPO_ROOT"

echo "### Python unit tests"
PYTHONPATH="$REPO_ROOT/tests/python/stubs" python3 -m unittest discover -s tests/python -v

echo "### Shell: buildspec pipefail"
bash tests/shell/buildspec_pipefail_test.sh

echo "### Terraform: validate and test (root module and source/terraform)"
bash tests/terraform/run.sh all
