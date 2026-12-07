#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
#
# Offline Terraform checks: terraform init -backend=false, terraform validate and terraform test
# (mock AWS provider) for the pipeline root module and for source/terraform.
#
# Usage: tests/terraform/run.sh {root|source|all}
#
# The tracked files are copied to a temporary directory first, because data.archive_file in s3.tf
# writes source.zip into the module directory. Terraform 1.9.8 is downloaded once to
# /tmp/terraform-1.9.8 and verified against the published SHA256SUMS. Providers are cached in
# /tmp/tf-plugin-cache so the AWS provider is downloaded once. The first run is slow (provider
# download); run it in the background and poll the log:
#   nohup bash tests/terraform/run.sh all > /tmp/tf-tests.log 2>&1 &

set -euo pipefail

TF_VERSION="1.9.8"
TF_DIR="/tmp/terraform-${TF_VERSION}"
TF_BIN="$TF_DIR/terraform"
export TF_PLUGIN_CACHE_DIR="/tmp/tf-plugin-cache"
# The temporary copy never has a dependency lock file, and without this setting Terraform ignores
# the plugin cache for providers that are not in the lock file and downloads them again.
export TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE=1
export TF_IN_AUTOMATION=1
export TF_INPUT=0

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
MODE="${1:-}"
COPY_DIR=""

# The temporary copy is removed on success and kept for inspection when a check fails
cleanup() {
  if [ -n "$COPY_DIR" ] && [ -d "$COPY_DIR" ]; then
    if [ "${KEEP_COPY:-0}" = "1" ]; then
      echo "== Temporary copy kept at $COPY_DIR"
    else
      rm -rf "$COPY_DIR"
    fi
  fi
}
trap cleanup EXIT

usage() {
  echo "usage: $0 {root|source|all}" >&2
  exit 2
}

platform() {
  case "$(uname -s)/$(uname -m)" in
    Darwin/arm64) echo "darwin_arm64" ;;
    Darwin/x86_64) echo "darwin_amd64" ;;
    Linux/x86_64) echo "linux_amd64" ;;
    Linux/aarch64 | Linux/arm64) echo "linux_arm64" ;;
    *) echo "unsupported platform: $(uname -s)/$(uname -m)" >&2; exit 1 ;;
  esac
}

install_terraform() {
  if [ -x "$TF_BIN" ]; then
    return
  fi
  local plat zip sums base_url
  plat="$(platform)"
  zip="terraform_${TF_VERSION}_${plat}.zip"
  sums="terraform_${TF_VERSION}_SHA256SUMS"
  base_url="https://releases.hashicorp.com/terraform/${TF_VERSION}"
  echo "== Downloading Terraform ${TF_VERSION} (${plat}) to ${TF_DIR}"
  mkdir -p "$TF_DIR"
  (
    cd "$TF_DIR"
    curl -fsSL -o "$zip" "${base_url}/${zip}"
    curl -fsSL -o "$sums" "${base_url}/${sums}"
    grep " ${zip}\$" "$sums" > "${zip}.sha256"
    shasum -a 256 -c "${zip}.sha256"
    unzip -o -q "$zip" terraform
    rm -f "$zip" "${zip}.sha256" "$sums"
  )
  "$TF_BIN" version
}

# Copy the tracked (and untracked, not ignored) files of the repository to a temporary directory
make_copy() {
  local dest=$1
  mkdir -p "$dest"
  (cd "$REPO_ROOT" && git ls-files -co --exclude-standard | rsync -a --files-from=- ./ "$dest/")
}

# Write the processor outputs that source/terraform reads. FEAT-002 provides a generator that runs
# the processors with the stub; until then the golden files stand in for scps.json and rcps.json.
prepare_source_inputs() {
  local module_dir=$1
  local generator="$REPO_ROOT/tests/python/generate_sample_terraform_inputs.sh"
  if [ -x "$generator" ] || [ -f "$generator" ]; then
    echo "== Generating processor outputs with $generator"
    bash "$generator" "$module_dir"
  fi
  for name in scps rcps; do
    if [ ! -f "$module_dir/$name.json" ]; then
      cp "$REPO_ROOT/tests/python/golden/expected/$name.json" "$module_dir/$name.json"
    fi
  done
  if [ ! -f "$module_dir/declarative.json" ]; then
    echo '{}' > "$module_dir/declarative.json"
  fi
}

count_tests() {
  find "$1" -maxdepth 1 -name '*.tftest.hcl' 2>/dev/null | wc -l | tr -d ' '
}

run_module() {
  local label=$1 module_dir=$2 test_dir=$3
  echo "== [$label] terraform init"
  (cd "$module_dir" && "$TF_BIN" init -backend=false -input=false -no-color > init.log 2>&1) || {
    cat "$module_dir/init.log"
    echo "== [$label] terraform init FAILED"
    return 1
  }
  tail -n 3 "$module_dir/init.log"

  echo "== [$label] terraform validate"
  (cd "$module_dir" && "$TF_BIN" validate -no-color)

  echo "== [$label] terraform fmt -check -diff (informational)"
  (cd "$module_dir" && "$TF_BIN" fmt -check -diff -no-color -recursive . || true)

  if [ "$(count_tests "$module_dir/$test_dir")" = "0" ]; then
    echo "== [$label] no *.tftest.hcl files in $test_dir, skipping terraform test"
    return 0
  fi
  echo "== [$label] terraform test -test-directory=$test_dir"
  (cd "$module_dir" && "$TF_BIN" test -test-directory="$test_dir" -no-color)
}

main() {
  case "$MODE" in
    root | source | all) ;;
    *) usage ;;
  esac

  mkdir -p "$TF_PLUGIN_CACHE_DIR"
  install_terraform

  COPY_DIR="$(mktemp -d /tmp/tf-tests.XXXXXX)"
  echo "== Copying the repository to $COPY_DIR"
  make_copy "$COPY_DIR"

  local status=0
  if [ "$MODE" = "root" ] || [ "$MODE" = "all" ]; then
    run_module "root" "$COPY_DIR" "tests/terraform/root" || status=1
  fi
  if [ "$MODE" = "source" ] || [ "$MODE" = "all" ]; then
    prepare_source_inputs "$COPY_DIR/source/terraform"
    # terraform test only accepts a test directory inside the module directory, so the test files
    # of tests/terraform/source are copied next to the module in the temporary copy.
    mkdir -p "$COPY_DIR/source/terraform/tests"
    if [ "$(count_tests "$COPY_DIR/tests/terraform/source")" != "0" ]; then
      cp "$COPY_DIR"/tests/terraform/source/*.tftest.hcl "$COPY_DIR/source/terraform/tests/"
    fi
    run_module "source/terraform" "$COPY_DIR/source/terraform" "tests" || status=1
  fi

  if [ "$status" -eq 0 ]; then
    echo "== RESULT: all Terraform checks passed ($MODE)"
  else
    KEEP_COPY=1
    echo "== RESULT: Terraform checks FAILED ($MODE)"
  fi
  return $status
}

main
