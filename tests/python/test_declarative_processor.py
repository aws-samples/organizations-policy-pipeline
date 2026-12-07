# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""
End-to-end tests of source/policy-processor/declarative.py run as a subprocess against a copy
of sample-repository with the boto3 stub and the golden scenario (all seven policy types enabled
on the root, an organization tree and a few effective policies).
"""

import json
import os
import tempfile
import unittest

import helpers

SCRIPT = "../policy-processor/declarative.py"
OUTPUT = "declarative.json"
ALL_SERVICES = ["bedrock", "ec2", "guardduty", "inspector", "s3", "securityhub", "securityhub-cspm"]

# Attachments per service produced from the sample manifests with the golden scenario:
# every statement resolves to one target, except Environment targets (dev: 2 OUs, core: 4 OUs)
EXPECTED_ENTRIES = {
    "bedrock": 1,
    "ec2": 6,
    "guardduty": 4,
    "inspector": 1,
    "s3": 1,
    "securityhub": 1,
    "securityhub-cspm": 2,
}
EXPECTED_POLICIES = {
    "bedrock": 1,
    "ec2": 3,
    "guardduty": 3,
    "inspector": 1,
    "s3": 1,
    "securityhub": 1,
    "securityhub-cspm": 2,
}

SIMULATION_HEADING = (
    "Simulated effective policy (pipeline-managed policies only; "
    "policies attached outside this pipeline are not included)"
)


class DeclarativeProcessorTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.layout = helpers.make_layout(self._tmp.name)
        self.scenario = helpers.load_scenario()

    def tearDown(self):
        self._tmp.cleanup()

    def path(self, *parts):
        return os.path.join(self.layout, *parts)

    def run_declarative(self, services=ALL_SERVICES, scenario=None, env=None):
        run_env = {"DECLARATIVE_POLICY_TYPES": json.dumps(services)}
        if env:
            run_env.update(env)
        return helpers.run_processor(
            self.layout,
            [],
            env=run_env,
            scenario=scenario or self.scenario,
            script=SCRIPT,
            output_file=OUTPUT,
        )

    def test_no_types_enabled_writes_empty_output(self):
        code, output, declarative = self.run_declarative(services=[])
        self.assertEqual(code, 0, output)
        self.assertIn("No declarative policy types enabled", output)
        self.assertEqual(declarative, {})
        self.assertTrue(os.path.exists(self.path("source", "terraform", "declarative.log")))

    def test_all_seven_services_with_the_golden_scenario(self):
        call_log = self.path("calls.jsonl")
        code, output, declarative = self.run_declarative(env={"AWS_STUB_CALL_LOG": call_log})
        self.assertEqual(code, 0, output)
        self.assertEqual({service: len(entries) for service, entries in declarative.items()}, EXPECTED_ENTRIES)
        for service, entries in declarative.items():
            self.assertEqual(len({entry["sid"] for entry in entries}), EXPECTED_POLICIES[service], service)
            for entry in entries:
                self.assertEqual(list(entry), ["sid", "target_id", "comments", "policy", "policy_type"])
                self.assertIsInstance(entry["policy"], dict)
        self.assertEqual({entry["policy_type"] for entry in declarative["securityhub-cspm"]}, {"SECURITYHUB_CSPM_POLICY"})
        self.assertEqual({entry["policy_type"] for entry in declarative["ec2"]}, {"DECLARATIVE_POLICY_EC2"})
        self.assertEqual(
            sorted(entry["target_id"] for entry in declarative["guardduty"]),
            ["ou-1xxx-jxxx2rxx", "ou-1xxx-nxr2xxx0", "ou-1xxx-xxrryyzz", "r-1xxx"],
        )

        # Pre-check, preview and simulation are logged
        self.assertIn("Policy type GUARDDUTY_POLICY is enabled on root r-1xxx", output)
        self.assertIn("Current effective GUARDDUTY_POLICY policy per account (DescribeEffectivePolicy)", output)
        self.assertIn("current effective policy {\"guardduty\"", output)
        self.assertIn("no effective BEDROCK_POLICY policy today", output)
        self.assertIn(SIMULATION_HEADING, output)
        self.assertIn("pipeline-managed policies only", output)
        self.assertIn("Terraform AWS provider support for SECURITYHUB_CSPM_POLICY", output)
        # Account 444444444444 sits in the Financial-Hom OU: the PCI standard is appended to the root baseline
        self.assertIn(
            '"enabled_standards": ["aws-foundational-security-best-practices/v/1.0.0", "pci-dss/v/4.0.1"]',
            output,
        )
        self.assertNotIn("ignored operation", output)

        with open(call_log, "r", encoding="utf-8") as handle:
            calls = [json.loads(line) for line in handle if line.strip()]
        operations = {call["operation"] for call in calls}
        self.assertIn("DescribeEffectivePolicy", operations)
        self.assertIn("ListOrganizationalUnitsForParent", operations)
        self.assertIn("ListAccountsForParent", operations)
        self.assertEqual(sum(1 for call in calls if call["operation"] == "ListRoots"), 1)
        preview_calls = [call for call in calls if call["operation"] == "DescribeEffectivePolicy"]
        self.assertEqual({call["kwargs"]["PolicyType"] for call in preview_calls}, {
            "BEDROCK_POLICY", "DECLARATIVE_POLICY_EC2", "GUARDDUTY_POLICY", "INSPECTOR_POLICY",
            "S3_POLICY", "SECURITYHUB_POLICY", "SECURITYHUB_CSPM_POLICY",
        })
        self.assertTrue(all(call["kwargs"]["TargetId"].isdigit() for call in preview_calls))

    def test_ignored_child_operation_is_logged(self):
        policy = self.path(
            "declarative-management", "securityhub-cspm-policies", "policies", "securityhub-cspm-pci-append.json"
        )
        document = helpers.read_json(policy)
        document["securityhub_cspm"]["cspm_standards_controls"]["default"]["enabled_standards"] = {
            "@@assign": ["pci-dss/v/4.0.1"]
        }
        helpers.write_json(policy, document)
        code, output, _ = self.run_declarative(services=["securityhub-cspm"])
        self.assertEqual(code, 0, output)
        self.assertIn("ignored operation", output)
        self.assertIn("@@assign at securityhub_cspm.cspm_standards_controls.default.enabled_standards ignored", output)

    def test_policy_type_not_enabled_fails_with_the_enable_command(self):
        scenario = json.loads(json.dumps(self.scenario))
        for policy_type in scenario["roots"][0]["PolicyTypes"]:
            if policy_type["Type"] == "GUARDDUTY_POLICY":
                policy_type["Status"] = "PENDING_ENABLE"
        scenario["roots"][0]["PolicyTypes"] = [
            policy_type for policy_type in scenario["roots"][0]["PolicyTypes"] if policy_type["Type"] != "S3_POLICY"
        ]
        code, output, declarative = self.run_declarative(scenario=scenario)
        self.assertEqual(code, 1, output)
        self.assertIn(
            "Policy type GUARDDUTY_POLICY is not enabled on root r-1xxx (status: PENDING_ENABLE)", output
        )
        self.assertIn(
            "aws organizations enable-policy-type --root-id r-1xxx --policy-type GUARDDUTY_POLICY", output
        )
        self.assertIn("Policy type S3_POLICY is not enabled on root r-1xxx (status: not enabled)", output)
        self.assertIsNone(declarative)

    def test_guardrails_in_a_declarative_manifest_fail(self):
        manifest = self.path("declarative-management", "s3-policies", "s3-management.json")
        statements = helpers.read_json(manifest)
        statements[0]["Guardrails"] = ["s3-bpa"]
        helpers.write_json(manifest, statements)
        code, output, declarative = self.run_declarative(services=["s3"])
        self.assertEqual(code, 1, output)
        self.assertIn("declarative policies have no guardrails merge; use Policy", output)
        self.assertIsNone(declarative)

    def test_schema_error_fails_listing_the_path(self):
        policy = self.path("declarative-management", "ec2-policies", "policies", "ec2-imdsv2-required.json")
        document = helpers.read_json(policy)
        document["ec2_attributes"]["instance_metadata_defaults"]["http_tokens"]["@@assign"] = "mandatory"
        document["ec2_attributes"]["serial_console"] = {"status": {"@@assign": "disabled"}}
        helpers.write_json(policy, document)
        code, output, declarative = self.run_declarative(services=["ec2"])
        self.assertEqual(code, 1, output)
        self.assertIn("is not a valid DECLARATIVE_POLICY_EC2 document", output)
        self.assertIn("ec2_attributes.instance_metadata_defaults.http_tokens.@@assign: invalid value 'mandatory'", output)
        self.assertIn("ec2_attributes: unknown attribute 'serial_console'", output)
        self.assertIsNone(declarative)

    def test_unknown_service_key_fails(self):
        code, output, declarative = self.run_declarative(services=["s3", "backup"])
        self.assertEqual(code, 1, output)
        self.assertIn("Unknown declarative policy service keys ['backup']", output)
        self.assertIsNone(declarative)

    def test_missing_manifest_fails(self):
        os.remove(self.path("declarative-management", "inspector-policies", "inspector-management.json"))
        code, output, declarative = self.run_declarative(services=["inspector"])
        self.assertEqual(code, 1, output)
        self.assertIn("Manifest not found for inspector", output)
        self.assertIsNone(declarative)

    def test_missing_or_invalid_policy_file_fails(self):
        manifest = self.path("declarative-management", "s3-policies", "s3-management.json")
        statements = helpers.read_json(manifest)
        statements[0]["Policy"] = "does-not-exist"
        helpers.write_json(manifest, statements)
        code, output, _ = self.run_declarative(services=["s3"])
        self.assertEqual(code, 1, output)
        self.assertIn("Policy file not found", output)
        self.assertIn("does-not-exist.json", output)

        policy = self.path("declarative-management", "s3-policies", "policies", "s3-bpa.json")
        with open(policy, "w", encoding="utf-8") as handle:
            handle.write("{ invalid")
        statements[0]["Policy"] = "s3-bpa"
        helpers.write_json(manifest, statements)
        code, output, _ = self.run_declarative(services=["s3"])
        self.assertEqual(code, 1, output)
        self.assertIn("is not valid JSON", output)

    def test_empty_manifest_produces_an_empty_list(self):
        manifest = self.path("declarative-management", "s3-policies", "s3-management.json")
        helpers.write_json(manifest, [])
        code, output, declarative = self.run_declarative(services=["s3"])
        self.assertEqual(code, 0, output)
        self.assertEqual(declarative, {"s3": []})
        self.assertIn("the manifest has no statements, nothing to preview", output)

    def test_preview_is_capped_at_fifty_accounts(self):
        scenario = json.loads(json.dumps(self.scenario))
        many_accounts = [f"{index:012d}" for index in range(500000000000, 500000000060)]
        scenario["tree"]["ou-1xxx-2x34nxxx"] = {"ous": [], "accounts": many_accounts}
        call_log = self.path("calls.jsonl")
        code, output, _ = self.run_declarative(
            services=["s3"], scenario=scenario, env={"AWS_STUB_CALL_LOG": call_log}
        )
        self.assertEqual(code, 0, output)
        self.assertIn("preview limited to the first 50 of 65 affected accounts", output)
        with open(call_log, "r", encoding="utf-8") as handle:
            preview_calls = [line for line in handle if '"DescribeEffectivePolicy"' in line]
        self.assertEqual(len(preview_calls), 50)

    def test_describe_effective_policy_errors_propagate(self):
        """An AccessDenied on DescribeEffectivePolicy must fail the run instead of being skipped."""
        scenario = json.loads(json.dumps(self.scenario))
        scenario["effective"] = {"S3_POLICY": {"111111111111": "__raise__AccessDeniedException"}}
        code, output, declarative = self.run_declarative(services=["s3"], scenario=scenario)
        self.assertNotEqual(code, 0)
        self.assertIn("AccessDeniedException", output)
        self.assertIsNone(declarative)


if __name__ == "__main__":
    unittest.main()
