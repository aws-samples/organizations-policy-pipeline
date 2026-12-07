#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
#
# Shows why the CodeBuild buildspecs need "set -o pipefail" and checks that codebuild.tf
# carries it in every phase of both projects.
#
# Without pipefail, "terraform plan | tee tf.log" returns the exit code of tee (0) even when
# terraform fails, so the Validation-Plan build would succeed with a broken plan. With pipefail
# the pipeline returns the exit code of the failing command.
# Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html (env/shell)

set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
CODEBUILD_TF="$REPO_ROOT/codebuild.tf"
EXPECTED_COUNT=5 # validation: install + build (Bedrock) + build (no Bedrock); apply: install + build

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# The bug: without pipefail the pipeline exit code is tee's
bash -c 'terraform() { echo "Error: plan failed" >&2; return 1; }; terraform plan | tee /dev/null' 2>/dev/null
status=$?
[ "$status" -eq 0 ] || fail "expected exit code 0 without pipefail (tee's exit code), got $status"
echo "ok: without pipefail the pipeline returns 0 although terraform failed (the bug)"

# The fix: with pipefail the pipeline returns the exit code of the failing command
bash -c 'set -o pipefail; terraform() { echo "Error: plan failed" >&2; return 1; }; terraform plan | tee /dev/null' 2>/dev/null
status=$?
[ "$status" -eq 1 ] || fail "expected exit code 1 with pipefail, got $status"
echo "ok: with pipefail the pipeline returns 1"

# codebuild.tf must start every phase of both buildspecs with "set -o pipefail" and run them in bash
[ -f "$CODEBUILD_TF" ] || fail "$CODEBUILD_TF not found"
count=$(grep -c '"set -o pipefail"' "$CODEBUILD_TF")
[ "$count" -eq "$EXPECTED_COUNT" ] || fail "expected \"set -o pipefail\" $EXPECTED_COUNT times in codebuild.tf, found $count"
echo "ok: codebuild.tf contains \"set -o pipefail\" $count times"

shell_count=$(grep -c 'shell = "bash"' "$CODEBUILD_TF")
[ "$shell_count" -eq 2 ] || fail "expected env.shell = \"bash\" in both buildspecs, found $shell_count"
echo "ok: both buildspecs set env.shell = \"bash\""

echo "PASS"
