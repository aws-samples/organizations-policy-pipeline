# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""
Schema validation of declarative policy documents: every sample document under
sample-repository/declarative-management must validate, and the documented syntax rules must
reject malformed documents with an error naming the JSON path.
"""

import copy
import json
import os
import sys
import unittest

import helpers

sys.path.insert(0, os.path.join(helpers.SOURCE_ROOT, "policy-processor"))

import declarative_schemas  # noqa: E402

DECLARATIVE_ROOT = os.path.join(helpers.SAMPLE_ROOT, "declarative-management")


def sample_policy(service, name):
    settings = declarative_schemas.SERVICES[service]
    path = os.path.join(DECLARATIVE_ROOT, settings.folder, "policies", name + ".json")
    return helpers.read_json(path)


class SampleDocumentsTest(unittest.TestCase):
    def test_every_sample_document_validates(self):
        checked = 0
        for service, settings in declarative_schemas.SERVICES.items():
            folder = os.path.join(DECLARATIVE_ROOT, settings.folder)
            manifest = helpers.read_json(os.path.join(folder, settings.manifest))
            self.assertTrue(manifest, f"{settings.manifest} must have at least one statement")
            for statement in manifest:
                self.assertNotIn("Guardrails", statement, "declarative manifests have no Guardrails")
                self.assertEqual(
                    set(statement), {"SID", "Target", "Policy", "Comments"}, statement
                )
                document = sample_policy(service, statement["Policy"])
                errors = declarative_schemas.validate_document(service, document)
                self.assertEqual(errors, [], f"{service}/{statement['Policy']}: {errors}")
                checked += 1
        self.assertEqual(checked, 12, "expected 12 statements across the seven sample manifests")

    def test_service_registry(self):
        self.assertEqual(
            sorted(declarative_schemas.SERVICES),
            ["bedrock", "ec2", "guardduty", "inspector", "s3", "securityhub", "securityhub-cspm"],
        )
        self.assertEqual(
            {service: settings.policy_type for service, settings in declarative_schemas.SERVICES.items()},
            {
                "bedrock": "BEDROCK_POLICY",
                "ec2": "DECLARATIVE_POLICY_EC2",
                "guardduty": "GUARDDUTY_POLICY",
                "inspector": "INSPECTOR_POLICY",
                "s3": "S3_POLICY",
                "securityhub": "SECURITYHUB_POLICY",
                "securityhub-cspm": "SECURITYHUB_CSPM_POLICY",
            },
        )
        for service, settings in declarative_schemas.SERVICES.items():
            self.assertEqual(settings.folder, f"{service}-policies")
            self.assertEqual(settings.manifest, f"{service}-management.json")
            self.assertTrue(settings.doc_url.startswith("https://docs.aws.amazon.com/organizations/"))
        self.assertEqual(declarative_schemas.SIZE_LIMIT_CHARACTERS, 10000)
        self.assertIn("v1.63.0", declarative_schemas.TERRAFORM_PROVIDER_NOTICE)


class InvalidDocumentsTest(unittest.TestCase):
    def assert_error(self, service, document, *fragments):
        errors = declarative_schemas.validate_document(service, document)
        self.assertTrue(errors, f"{service}: expected validation errors for {json.dumps(document)}")
        joined = "\n".join(errors)
        for fragment in fragments:
            self.assertIn(fragment, joined)
        self.assertIn(declarative_schemas.SERVICES[service].doc_url, joined)
        return errors

    def test_wrong_root_key(self):
        document = sample_policy("s3", "s3-bpa")
        self.assert_error("guardduty", document, "top-level key 'guardduty'", "s3_attributes")

    def test_two_top_level_keys(self):
        document = sample_policy("s3", "s3-bpa")
        document["extra"] = {}
        self.assert_error("s3", document, "exactly one top-level key 's3_attributes'")

    def test_unknown_attribute(self):
        document = sample_policy("ec2", "ec2-imdsv2-required")
        document["ec2_attributes"]["instance_metadata_defaults"]["http_token"] = {"@@assign": "required"}
        self.assert_error(
            "ec2", document, "ec2_attributes.instance_metadata_defaults: unknown attribute 'http_token'"
        )

    def test_append_on_scalar_leaf(self):
        document = {"s3_attributes": {"public_access_block_configuration": {"@@append": ["all"]}}}
        self.assert_error(
            "s3", document, "s3_attributes.public_access_block_configuration: @@append is only valid for list"
        )

    def test_s3_invalid_value(self):
        document = {"s3_attributes": {"public_access_block_configuration": {"@@assign": "some"}}}
        self.assert_error("s3", document, "invalid value 'some'", "valid values are all, none")

    def test_leaf_without_operator_object(self):
        document = {"s3_attributes": {"public_access_block_configuration": "all"}}
        self.assert_error("s3", document, "must be an object of inheritance operators")

    def test_guardduty_foundational_rule(self):
        document = {
            "guardduty": {
                "enablement": {
                    "default": {
                        "foundational": {"status": {"@@assign": "disabled"}},
                        "s3_data_events": {"status": {"@@assign": "enabled"}},
                    }
                }
            }
        }
        self.assert_error(
            "guardduty",
            document,
            "guardduty.enablement.default: foundational.status must be enabled when s3_data_events is enabled",
        )
        del document["guardduty"]["enablement"]["default"]["foundational"]
        self.assert_error("guardduty", document, "foundational.status must be enabled")

    def test_guardduty_needs_one_block_and_valid_region_keys(self):
        self.assert_error(
            "guardduty", {"guardduty": {"enablement": {}}}, "must contain at least one block"
        )
        self.assert_error(
            "guardduty",
            {"guardduty": {"enablement": {"us-east": {"foundational": {"status": {"@@assign": "enabled"}}}}}},
            "key 'us-east' is not 'default' or a Region name",
        )

    def test_inspector_scan_type_missing_disable_in_regions(self):
        document = sample_policy("inspector", "inspector-ec2-ecr-lambda")
        del document["inspector"]["enablement"]["ec2_scanning"]["disable_in_regions"]
        self.assert_error(
            "inspector", document, "inspector.enablement.ec2_scanning: missing required attribute 'disable_in_regions'"
        )

    def test_securityhub_requires_both_region_lists(self):
        document = {"securityhub": {"enable_in_regions": {"@@assign": ["ALL_SUPPORTED"]}}}
        self.assert_error("securityhub", document, "missing required attribute 'disable_in_regions'")
        document = {
            "securityhub": {
                "enable_in_regions": {"@@assign": ["ALL_SUPPORTED"]},
                "disable_in_regions": {"@@assign": []},
                "features": {"network_scanning": {"enable_in_regions": {"@@assign": ["us-east-1"]}}},
            }
        }
        self.assert_error(
            "securityhub",
            document,
            "securityhub.features.network_scanning: missing required attribute 'disable_in_regions'",
        )

    def test_region_list_items_are_checked(self):
        document = {
            "securityhub": {
                "enable_in_regions": {"@@assign": ["ALL_REGIONS"]},
                "disable_in_regions": {"@@assign": []},
            }
        }
        self.assert_error("securityhub", document, "item 'ALL_REGIONS' does not match")

    def test_cspm_enabled_controls_with_enabled_status(self):
        document = sample_policy("securityhub-cspm", "securityhub-cspm-fsbp")
        configuration = document["securityhub_cspm"]["cspm_standards_controls"]["default"][
            "controls_configuration"
        ]
        configuration["enabled_controls"] = {"@@assign": ["ACM.1"]}
        self.assert_error(
            "securityhub-cspm",
            document,
            "controls_configuration.enabled_controls: only allowed when default_control_association_status is DISABLED",
        )
        configuration["default_control_association_status"]["@@assign"] = "DISABLED"
        del configuration["enabled_controls"]
        configuration["disabled_controls"] = {"@@assign": ["ACM.1"]}
        self.assert_error(
            "securityhub-cspm",
            document,
            "controls_configuration.disabled_controls: only allowed when default_control_association_status is ENABLED",
        )

    def test_cspm_requires_default_block_and_status(self):
        document = sample_policy("securityhub-cspm", "securityhub-cspm-fsbp")
        controls = document["securityhub_cspm"]["cspm_standards_controls"]
        controls["us-east-1"] = copy.deepcopy(controls.pop("default"))
        self.assert_error("securityhub-cspm", document, "must contain a 'default' block")
        del controls["us-east-1"]["controls_configuration"]["default_control_association_status"]
        self.assert_error(
            "securityhub-cspm", document, "missing required attribute 'default_control_association_status'"
        )

    def test_bedrock_identifier_without_version(self):
        document = sample_policy("bedrock", "bedrock-guardrail-us-east-1")
        config = document["bedrock"]["guardrail_inference"]["us-east-1"]["config_1"]
        config["identifier"]["@@assign"] = "arn:aws:bedrock:us-east-1:123456789012:guardrail/hu1dlsv9wy1d"
        self.assert_error("bedrock", document, "config_1.identifier.@@assign: value", "does not match")
        del config["identifier"]
        self.assert_error("bedrock", document, "missing required attribute 'identifier'")

    def test_bedrock_model_enforcement_and_guarding_rules(self):
        document = sample_policy("bedrock", "bedrock-guardrail-us-east-1")
        config = document["bedrock"]["guardrail_inference"]["us-east-1"]["config_1"]
        del config["model_enforcement"]["excluded_models"]
        config["selective_content_guarding"] = {}
        self.assert_error(
            "bedrock",
            document,
            "model_enforcement: missing required attribute 'excluded_models'",
            "selective_content_guarding: must contain system or messages",
        )

    def test_ec2_required_attributes_and_ranges(self):
        document = {
            "ec2_attributes": {
                "allowed_images_settings": {"image_criteria": {"criteria_1": {"image_providers": {"@@append": ["amazon"]}}}},
                "vpc_encryption_control": {"exclusions": {"@@assign": ["internet_gateway"]}},
                "instance_metadata_defaults": {"http_put_response_hop_limit": {"@@assign": "65"}},
            }
        }
        self.assert_error(
            "ec2",
            document,
            "ec2_attributes.allowed_images_settings: missing required attribute 'state'",
            "ec2_attributes.vpc_encryption_control: missing required attribute 'mode'",
            "http_put_response_hop_limit.@@assign: value 65 must be between -1 and 64",
        )

    def test_ec2_hop_limit_accepts_integer_or_string(self):
        for value in (2, "2", -1, "64"):
            document = {"ec2_attributes": {"instance_metadata_defaults": {"http_put_response_hop_limit": {"@@assign": value}}}}
            self.assertEqual(declarative_schemas.validate_document("ec2", document), [], value)

    def test_child_control_operator_values(self):
        document = {
            "securityhub": {
                "enable_in_regions": {"@@assign": ["ALL_SUPPORTED"], "@@operators_allowed_for_child_policies": ["@@delete"]},
                "disable_in_regions": {"@@assign": [], "@@operators_allowed_for_child_policies": []},
            }
        }
        self.assert_error(
            "securityhub", document, "invalid value '@@delete'", "must be a non-empty list"
        )

    def test_unknown_service_raises(self):
        with self.assertRaises(KeyError):
            declarative_schemas.validate_document("backup", {"backup": {}})


if __name__ == "__main__":
    unittest.main()
