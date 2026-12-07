#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
#
# Golden equivalence between the processors of commit 183d57f and source/policy-processor.
#
# Usage:
#   regenerate_from_history.sh                 extract the old SCP and RCP processors from git,
#                                              run them against sample-repository with the stub
#                                              scenario, store the output in expected/, run the
#                                              new processor and compare as parsed JSON
#                                              (exit 1 on any difference)
#   regenerate_from_history.sh old-behaviour   run the OLD processors against the negative cases
#                                              of tests/python/test_policy_processor.py and print
#                                              their exit codes and output, to document the bugs
#
# Both modes are offline: boto3 is replaced by tests/python/stubs.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../.." && pwd)"
STUBS="$REPO_ROOT/tests/python/stubs"
EXPECTED_DIR="$HERE/expected"
SCENARIO="$HERE/scenario.json"
BASE_COMMIT="183d57f"
DEFAULT_GATE='["ERROR","SECURITY_WARNING"]'

WORK="$(mktemp -d /tmp/golden.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

# Build a temporary layout: sample folders at the top level, old and new processors under source/
build_layout() {
  local dest=$1
  mkdir -p "$dest/source/terraform"
  for folder in scp-management rcp-management environments; do
    cp -R "$REPO_ROOT/sample-repository/$folder" "$dest/$folder"
  done
  for type in scp rcp; do
    mkdir -p "$dest/source/${type}-policy-processor/utils"
    git -C "$REPO_ROOT" show "$BASE_COMMIT:source/${type}-policy-processor/main.py" \
      > "$dest/source/${type}-policy-processor/main.py"
    git -C "$REPO_ROOT" show "$BASE_COMMIT:source/${type}-policy-processor/utils/mergeandoptimize.py" \
      > "$dest/source/${type}-policy-processor/utils/mergeandoptimize.py"
    git -C "$REPO_ROOT" show "$BASE_COMMIT:source/${type}-policy-processor/utils/__init__.py" \
      > "$dest/source/${type}-policy-processor/utils/__init__.py"
  done
  cp -R "$REPO_ROOT/source/policy-processor" "$dest/source/policy-processor"
  rm -rf "$dest/source/policy-processor/__pycache__"
}

# run_old LAYOUT TYPE SCENARIO GATE  -> runs the processor of commit 183d57f; prints its output
run_old() {
  (cd "$1/source/terraform" && \
    PYTHONPATH="$STUBS" AWS_STUB_SCENARIO="$3" SECURITY_GATE="$4" \
    python3 "../$2-policy-processor/main.py" 2>&1)
}

# run_new LAYOUT TYPE SCENARIO GATE  -> runs source/policy-processor/main.py; prints its output
run_new() {
  (cd "$1/source/terraform" && \
    PYTHONPATH="$STUBS" AWS_STUB_SCENARIO="$3" SECURITY_GATE="$4" \
    python3 ../policy-processor/main.py --type "$2" 2>&1)
}

# compare_json EXPECTED ACTUAL -> exit 1 with a diff when the parsed documents differ
compare_json() {
  python3 - "$1" "$2" <<'EOF'
import difflib
import json
import sys

expected_path, actual_path = sys.argv[1], sys.argv[2]
with open(expected_path) as handle:
    expected = json.load(handle)
with open(actual_path) as handle:
    actual = json.load(handle)
if expected == actual:
    print(f"JSON-equal: {actual_path} matches {expected_path} ({len(actual)} entries)")
    sys.exit(0)
print(f"DIFFERENT: {actual_path} does not match {expected_path}")
left = json.dumps(expected, indent=2, sort_keys=True).splitlines()
right = json.dumps(actual, indent=2, sort_keys=True).splitlines()
sys.stdout.write("\n".join(difflib.unified_diff(left, right, "expected", "actual", lineterm="")) + "\n")
sys.exit(1)
EOF
}

# variant OUT PYTHON_STATEMENTS -> writes a copy of scenario.json modified by the statements (dict s)
variant() {
  python3 -c '
import json, sys
with open(sys.argv[1]) as handle:
    s = json.load(handle)
exec(sys.argv[2])
with open(sys.argv[3], "w") as handle:
    json.dump(s, handle)
' "$SCENARIO" "$2" "$1"
}

regenerate() {
  local layout="$WORK/layout"
  build_layout "$layout"
  mkdir -p "$EXPECTED_DIR"

  echo "== Running the processors of commit $BASE_COMMIT"
  run_old "$layout" scp "$SCENARIO" "$DEFAULT_GATE" > "$WORK/old-scp.log"
  run_old "$layout" rcp "$SCENARIO" "$DEFAULT_GATE" > "$WORK/old-rcp.log"
  cp "$layout/source/terraform/scps.json" "$EXPECTED_DIR/scps.json"
  cp "$layout/source/terraform/rcps.json" "$EXPECTED_DIR/rcps.json"
  rm -f "$layout/source/terraform/scps.json" "$layout/source/terraform/rcps.json"
  echo "   expected files written to $EXPECTED_DIR"

  echo "== Running source/policy-processor/main.py"
  run_new "$layout" scp "$SCENARIO" "$DEFAULT_GATE" > "$WORK/new-scp.log"
  run_new "$layout" rcp "$SCENARIO" "$DEFAULT_GATE" > "$WORK/new-rcp.log"

  echo "== Comparing as parsed JSON"
  local status=0
  compare_json "$EXPECTED_DIR/scps.json" "$layout/source/terraform/scps.json" || status=1
  compare_json "$EXPECTED_DIR/rcps.json" "$layout/source/terraform/rcps.json" || status=1
  return $status
}

# old_case NAME LAYOUT SCENARIO GATE -> runs the old SCP processor and prints exit code and summary
old_case() {
  local name=$1 layout=$2 scenario=$3 gate=$4 rc=0
  local log="$WORK/$name.log"
  run_old "$layout" scp "$scenario" "$gate" > "$log" || rc=$?
  echo "--- $name: old processor exit code $rc"
  if [ -f "$layout/source/terraform/scps.json" ]; then
    python3 -c '
import json, sys
with open(sys.argv[1]) as handle:
    entries = json.load(handle)
by_sid = {}
for entry in entries:
    by_sid.setdefault(entry["sid"], []).append(entry["target_id"])
print("    scps.json written with targets per SID:", json.dumps(by_sid))
' "$layout/source/terraform/scps.json"
  else
    echo "    scps.json not written"
  fi
  grep -E 'Error|Traceback|CRITICAL|Non-critical|Findings|Invalid|FileNotFound' "$log" | tail -n 4 | sed 's/^/    | /' || true
}

old_behaviour() {
  echo "== Old processors of commit $BASE_COMMIT against the negative cases (stub scenario variants)"

  # (a) SECURITY_GATE handled as a string: a WARNING finding matches '["SECURITY_WARNING"]' by substring
  build_layout "$WORK/a"
  variant "$WORK/a.json" 's["findings"] = [{"findingType": "WARNING", "issueCode": "X", "findingDetails": "d"}]'
  old_case "a_security_gate_substring (gate [SECURITY_WARNING], finding WARNING)" "$WORK/a" "$WORK/a.json" '["SECURITY_WARNING"]'

  # (b) tag resolution: exceptions swallowed, zero accounts accepted
  build_layout "$WORK/b1"
  variant "$WORK/b1.json" 's["tags_error"] = True'
  old_case "b1_tag_error_swallowed (ListTagsForResource throttled)" "$WORK/b1" "$WORK/b1.json" "$DEFAULT_GATE"
  build_layout "$WORK/b2"
  variant "$WORK/b2.json" 's["tags"] = {"222222222222": {"type": "workload"}}'
  old_case "b2_tag_zero_accounts (no account tagged type:core)" "$WORK/b2" "$WORK/b2.json" "$DEFAULT_GATE"

  # (c) guardrail files: invalid JSON omitted, missing file crashes with a traceback
  build_layout "$WORK/c1"
  echo '{ invalid' > "$WORK/c1/scp-management/guardrails/ec2-no-keypairs.json"
  old_case "c1_invalid_guardrail_json (ec2-no-keypairs.json)" "$WORK/c1" "$SCENARIO" "$DEFAULT_GATE"
  python3 -c '
import json, sys
with open(sys.argv[1]) as handle:
    entries = json.load(handle)
policy = [entry for entry in entries if entry["sid"] == "example-account"][0]["policy"]
actions = sorted({action for statement in policy["Statement"] for action in (statement["Action"] if isinstance(statement["Action"], list) else [statement["Action"]])})
print("    actions in the merged example-account policy:", actions)
print("    ec2:CreateKeyPair present:", "ec2:CreateKeyPair" in actions)
' "$WORK/c1/source/terraform/scps.json" || true
  build_layout "$WORK/c2"
  sed -i.bak 's/"ec2-no-keypairs"/"does-not-exist"/' "$WORK/c2/scp-management/scp-management.json"
  old_case "c2_missing_guardrail (does-not-exist)" "$WORK/c2" "$SCENARIO" "$DEFAULT_GATE"

  # (d) Target.Type never checked against Target.ID, no existence check, Root rejected
  build_layout "$WORK/d1"
  sed -i.bak 's/"Type": "Account"/"Type": "OU"/; s/"app-dev:012345678901"/"app:012345678901"/' "$WORK/d1/scp-management/scp-management.json"
  old_case "d1_type_mismatch (Type OU, ID app:012345678901)" "$WORK/d1" "$SCENARIO" "$DEFAULT_GATE"
  build_layout "$WORK/d2"
  variant "$WORK/d2.json" 's["extra_accounts"] = []'
  old_case "d2_account_not_found (012345678901 unknown)" "$WORK/d2" "$WORK/d2.json" "$DEFAULT_GATE"
  build_layout "$WORK/d3"
  sed -i.bak 's/"Type": "Account"/"Type": "Root"/; s/"app-dev:012345678901"/"Root:r-1xxx"/' "$WORK/d3/scp-management/scp-management.json"
  old_case "d3_root_target (Type Root, ID Root:r-1xxx)" "$WORK/d3" "$SCENARIO" "$DEFAULT_GATE"
  build_layout "$WORK/d4"
  sed -i.bak 's/"App-Dev:ou-1xxx-jxxx2rxx"/"App-Dev:ou-1xxx"/' "$WORK/d4/environments/environments.json"
  old_case "d4_environment_entry_malformed (App-Dev:ou-1xxx)" "$WORK/d4" "$SCENARIO" "$DEFAULT_GATE"
}

case "${1:-regenerate}" in
  regenerate) regenerate ;;
  old-behaviour) old_behaviour ;;
  *) echo "usage: $0 [regenerate|old-behaviour]" >&2; exit 2 ;;
esac
