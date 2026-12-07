# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""
End-to-end tests of source/policy-processor/main.py run as a subprocess against a copy
of sample-repository with the boto3 stub. Each fix test documents how the processors
behaved before this change (commit 183d57f); tests/python/golden/regenerate_from_history.sh
old-behaviour reproduces those results with the old code.
"""

import os
import tempfile
import unittest

import helpers

SCP_MANIFEST = os.path.join("scp-management", "scp-management.json")
ENVIRONMENTS = os.path.join("environments", "environments.json")
WARNING_FINDING = [{"findingType": "WARNING", "issueCode": "X", "findingDetails": "d"}]
SECURITY_WARNING_FINDING = [
    {"findingType": "SECURITY_WARNING", "issueCode": "X", "findingDetails": "d"}
]


def targets_of(output, sid):
    return [entry["target_id"] for entry in output if entry["sid"] == sid]


class PolicyProcessorTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.layout = helpers.make_layout(self._tmp.name)
        self.scenario = helpers.load_scenario()

    def tearDown(self):
        self._tmp.cleanup()

    def path(self, *parts):
        return os.path.join(self.layout, *parts)

    def edit_manifest(self, edit):
        manifest = helpers.read_json(self.path(SCP_MANIFEST))
        edit(manifest)
        helpers.write_json(self.path(SCP_MANIFEST), manifest)

    def run_scp(self, env=None, scenario=None):
        return helpers.run_processor(
            self.layout, ["--type", "scp"], env=env, scenario=scenario or self.scenario
        )

    def test_happy_path_scp_and_rcp(self):
        """Both types succeed against the sample repository and resolve every target type."""
        code, output, scps = self.run_scp()
        self.assertEqual(code, 0, output)
        self.assertEqual(targets_of(scps, "example-account"), ["012345678901"])
        self.assertEqual(targets_of(scps, "example-ou"), ["ou-0xxx-1x2xxx3x"])
        self.assertEqual(
            targets_of(scps, "example-environment"),
            ["ou-1xxx-jxxx2rxx", "ou-1xxx-nxr2xxx0"],
        )
        self.assertEqual(
            targets_of(scps, "example-tag"), ["111111111111", "333333333333"]
        )
        self.assertTrue(os.path.exists(self.path("source", "terraform", "scp.log")))
        for entry in scps:
            self.assertEqual(
                list(entry), ["target_id", "sid", "comments", "policy"]
            )

        code, output, rcps = helpers.run_processor(
            self.layout, ["--type", "rcp"], scenario=self.scenario
        )
        self.assertEqual(code, 0, output)
        self.assertEqual(targets_of(rcps, "s3-protection"), ["012345678901"])
        self.assertTrue(os.path.exists(self.path("source", "terraform", "rcp.log")))

    def test_type_argument_is_required(self):
        code, output, _ = helpers.run_processor(self.layout, [], scenario=self.scenario)
        self.assertEqual(code, 2)
        self.assertIn("--type", output)

    def test_fix_a_security_gate_substring(self):
        """
        Old behaviour: SECURITY_GATE was the raw JSON string '["SECURITY_WARNING"]', so
        'WARNING' in SECURITY_GATE matched by substring and a WARNING finding failed the run.
        """
        scenario = dict(self.scenario, findings=WARNING_FINDING)
        code, output, scps = self.run_scp(
            env={"SECURITY_GATE": '["SECURITY_WARNING"]'}, scenario=scenario
        )
        self.assertEqual(code, 0, output)
        self.assertIn("Non-critical", output)
        self.assertIsNotNone(scps)

        scenario = dict(self.scenario, findings=SECURITY_WARNING_FINDING)
        code, output, _ = self.run_scp(
            env={"SECURITY_GATE": '["SECURITY_WARNING"]'}, scenario=scenario
        )
        self.assertEqual(code, 1, output)
        self.assertIn("Findings were found", output)

    def test_fix_a_security_gate_must_be_a_json_list(self):
        code, output, _ = self.run_scp(env={"SECURITY_GATE": "ERROR"})
        self.assertEqual(code, 1, output)
        self.assertIn("SECURITY_GATE must be a JSON list of strings", output)

    def test_fix_b_tag_error_propagates(self):
        """
        Old behaviour: get_aws_accounts_by_tag caught every exception, printed it and returned [],
        so a throttled ListTagsForResource produced a scps.json without the tag targets (exit 0).
        """
        scenario = dict(self.scenario, tags_error=True)
        code, output, scps = self.run_scp(scenario=scenario)
        self.assertNotEqual(code, 0)
        self.assertIn("TooManyRequestsException", output)
        self.assertIsNone(scps, "scps.json must not be written when tag resolution fails")

    def test_fix_b_zero_accounts(self):
        """
        Old behaviour: a tag that matched no account produced no attachment for the statement
        and exit 0, so Terraform would detach the policy from every account previously covered.
        """
        scenario = dict(self.scenario, tags={"222222222222": {"type": "workload"}})
        code, output, scps = self.run_scp(scenario=scenario)
        self.assertEqual(code, 1, output)
        self.assertIn("Tag target type:core resolved to zero accounts", output)
        self.assertIsNone(scps)

    def test_fix_c_invalid_guardrail_json(self):
        """
        Old behaviour: concatenate_policy_files logged the JSONDecodeError and continued, so the
        guardrail was silently left out of the merged policy and the run ended with exit 0.
        """
        guardrail = self.path("scp-management", "guardrails", "ec2-no-keypairs.json")
        with open(guardrail, "w", encoding="utf-8") as handle:
            handle.write("{ invalid")
        code, output, scps = self.run_scp()
        self.assertEqual(code, 1, output)
        self.assertIn("ec2-no-keypairs.json", output)
        self.assertIn("not valid JSON", output)
        self.assertIsNone(scps)

    def test_fix_c_missing_guardrail(self):
        """
        Old behaviour: the FileNotFoundError was not caught, so the run died with a traceback
        (exit 1) instead of a message naming the missing guardrail.
        """

        def edit(manifest):
            manifest[0]["Guardrails"].append("does-not-exist")

        self.edit_manifest(edit)
        code, output, scps = self.run_scp()
        self.assertEqual(code, 1, output)
        self.assertIn("Guardrail file not found", output)
        self.assertIn("does-not-exist.json", output)
        self.assertNotIn("Traceback", output)
        self.assertIsNone(scps)

    def test_fix_d_type_mismatch(self):
        """
        Old behaviour: Target.ID was never compared with Target.Type, so Type 'OU' with an
        account ID produced an attachment to target_id 012345678901 and exit 0.
        """

        def edit(manifest):
            manifest[0]["Target"] = {"Type": "OU", "ID": "app:012345678901"}

        self.edit_manifest(edit)
        call_log = self.path("calls.jsonl")
        code, output, scps = self.run_scp(env={"AWS_STUB_CALL_LOG": call_log})
        self.assertEqual(code, 1, output)
        self.assertIn("is not a valid OU ID", output)
        self.assertIsNone(scps)
        with open(call_log, "r", encoding="utf-8") as handle:
            calls = handle.read()
        self.assertNotIn(
            '"service": "organizations"', calls, "format check must not call Organizations"
        )

    def test_fix_d_account_not_found(self):
        """Old behaviour: no existence check, an unknown account ID was written to scps.json (exit 0)."""
        scenario = dict(self.scenario, extra_accounts=[])
        code, output, scps = self.run_scp(scenario=scenario)
        self.assertEqual(code, 1, output)
        self.assertIn("012345678901", output)
        self.assertIn("AccountNotFoundException", output)
        self.assertIsNone(scps)

    def test_fix_d_ou_not_found(self):
        """Old behaviour: no existence check, an unknown OU ID was written to scps.json (exit 0)."""
        scenario = dict(self.scenario)
        scenario["ous"] = [ou for ou in scenario["ous"] if ou != "ou-0xxx-1x2xxx3x"]
        code, output, scps = self.run_scp(scenario=scenario)
        self.assertEqual(code, 1, output)
        self.assertIn("OrganizationalUnitNotFoundException", output)
        self.assertIsNone(scps)

    def test_fix_d_root_target(self):
        """Old behaviour: 'Root' was rejected as an invalid Target Type (exit 1)."""

        def edit(manifest):
            manifest[0]["Target"] = {"Type": "Root", "ID": "Root:r-1xxx"}

        self.edit_manifest(edit)
        code, output, scps = self.run_scp()
        self.assertEqual(code, 0, output)
        self.assertEqual(targets_of(scps, "example-account"), ["r-1xxx"])

        scenario = dict(self.scenario, roots=[])
        code, output, scps = self.run_scp(scenario=scenario)
        self.assertEqual(code, 1, output)
        self.assertIn("Root r-1xxx does not exist", output)

    def test_fix_d_environment_entry_validated(self):
        """
        Old behaviour: environment entries were split on ':' and written as-is, so a malformed
        or unknown OU ID in environments.json reached Terraform (exit 0).
        """
        environments = helpers.read_json(self.path(ENVIRONMENTS))
        environments[0]["Target"][0] = "App-Dev:ou-1xxx"
        helpers.write_json(self.path(ENVIRONMENTS), environments)
        code, output, scps = self.run_scp()
        self.assertEqual(code, 1, output)
        self.assertIn("ou-1xxx", output)
        self.assertIn("not an account ID, an OU ID or a root ID", output)
        self.assertIsNone(scps)

        environments[0]["Target"][0] = "App-Dev:ou-1xxx-zzzzzzzz"
        helpers.write_json(self.path(ENVIRONMENTS), environments)
        code, output, scps = self.run_scp()
        self.assertEqual(code, 1, output)
        self.assertIn("ou-1xxx-zzzzzzzz", output)
        self.assertIn("OrganizationalUnitNotFoundException", output)

    def test_invalid_target_type_still_fails(self):
        def edit(manifest):
            manifest[0]["Target"] = {"Type": "Region", "ID": "us-east-1"}

        self.edit_manifest(edit)
        code, output, _ = self.run_scp()
        self.assertEqual(code, 1, output)
        self.assertIn("Invalid Target Type: Region", output)


if __name__ == "__main__":
    unittest.main()
