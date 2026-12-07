# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""Unit tests of the pure functions of source/policy-processor (no subprocess, no AWS call)."""

import logging
import os
import sys
import unittest
from collections import OrderedDict

import helpers

sys.path.insert(0, os.path.join(helpers.SOURCE_ROOT, "policy-processor"))

import common  # noqa: E402
import main  # noqa: E402

# main.py attaches its handlers in main(); when imported as a module the logger has none,
# so Python's lastResort handler would print the expected error lines to stderr.
main.logger.addHandler(logging.NullHandler())
main.logger.propagate = False


def deny(actions, resource="*", condition=None, principal=None, sid=None):
    statement = OrderedDict()
    if sid:
        statement["Sid"] = sid
    statement["Effect"] = "Deny"
    if principal is not None:
        statement["Principal"] = principal
    statement["Action"] = actions
    statement["Resource"] = resource
    if condition is not None:
        statement["Condition"] = condition
    return statement


class OptimizeTest(unittest.TestCase):
    def test_merges_statements_with_equal_resource_and_condition(self):
        condition = {"Bool": {"aws:SecureTransport": "false"}}
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                deny(["s3:PutObject"], condition=condition),
                deny("s3:GetObject", resource=["*"], condition=condition),
                deny(["ec2:RunInstances"]),
            ],
        }
        optimized = main.optimize_iam_policy(policy, with_principal=False)
        statements = optimized["Statement"]
        self.assertEqual(len(statements), 2)
        merged = statements[0]
        self.assertEqual(merged["Action"], ["s3:GetObject", "s3:PutObject"])
        self.assertEqual(merged["Resource"], ["*"])
        self.assertEqual(merged["Condition"], condition)
        self.assertNotIn("Principal", merged)
        self.assertEqual(statements[1], deny(["ec2:RunInstances"]))

    def test_keeps_notaction_statements_separate(self):
        notaction = OrderedDict(
            [("Effect", "Deny"), ("NotAction", ["s3:*"]), ("Resource", "*")]
        )
        policy = {
            "Version": "2012-10-17",
            "Statement": [deny(["a:b"]), deny(["a:c"]), notaction],
        }
        statements = main.optimize_iam_policy(policy)["Statement"]
        self.assertEqual(len(statements), 2)
        self.assertEqual(statements[0]["Action"], ["a:b", "a:c"])
        self.assertEqual(statements[1], notaction)

    def test_with_principal_groups_by_principal(self):
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                deny(["s3:PutObject"], principal="*"),
                deny(["s3:GetObject"], principal={"AWS": "*"}),
                deny(["sqs:SendMessage"], principal={"AWS": "arn:aws:iam::111111111111:root"}),
                deny(["sqs:ReceiveMessage"], principal={"AWS": "arn:aws:iam::111111111111:root"}),
            ],
        }
        statements = main.optimize_iam_policy(policy, with_principal=True)["Statement"]
        self.assertEqual(len(statements), 2)
        self.assertEqual(statements[0]["Principal"], "*")
        self.assertEqual(statements[0]["Action"], ["s3:GetObject", "s3:PutObject"])
        self.assertEqual(list(statements[0]), ["Effect", "Principal", "Action", "Resource"])
        self.assertEqual(
            statements[1]["Principal"], {"AWS": "arn:aws:iam::111111111111:root"}
        )
        self.assertEqual(statements[1]["Action"], ["sqs:ReceiveMessage", "sqs:SendMessage"])

    def test_without_principal_ignores_principal_differences(self):
        policy = {
            "Version": "2012-10-17",
            "Statement": [deny(["a:b"], principal="*"), deny(["a:c"])],
        }
        statements = main.optimize_iam_policy(policy, with_principal=False)["Statement"]
        self.assertEqual(len(statements), 1)
        self.assertNotIn("Principal", statements[0])

    def test_remove_sids_from_policy(self):
        policy = OrderedDict(
            [("Version", "2012-10-17"), ("Statement", [deny(["a:b"], sid="One")])]
        )
        stripped = main.remove_sids_from_policy(policy)
        self.assertEqual(list(stripped), ["Version", "Statement"])
        self.assertNotIn("Sid", stripped["Statement"][0])
        self.assertEqual(stripped["Statement"][0]["Action"], ["a:b"])

    def test_normalize_principal(self):
        self.assertEqual(main.normalize_principal("*"), "*")
        self.assertEqual(main.normalize_principal(["*"]), "*")
        self.assertEqual(main.normalize_principal({"AWS": "*"}), "*")
        self.assertEqual(main.normalize_principal({"AWS": "x"}), {"AWS": "x"})
        with self.assertRaises(SystemExit):
            main.normalize_principal("")
        with self.assertRaises(SystemExit):
            main.normalize_principal(None)

    def test_normalize_condition_sorts_operators_and_values(self):
        condition = {"StringEquals": {"b": ["2", "1"], "a": "x"}, "Bool": {"c": "true"}}
        normalized = main.normalize_condition(condition)
        self.assertEqual(list(normalized), ["Bool", "StringEquals"])
        self.assertEqual(list(normalized["StringEquals"]), ["a", "b"])
        self.assertEqual(normalized["StringEquals"]["b"], ["1", "2"])


class CommonTest(unittest.TestCase):
    def setUp(self):
        self.logger = logging.getLogger("test-common")
        self.logger.addHandler(logging.NullHandler())
        self.logger.propagate = False

    def test_load_json_env_list_default_and_list(self):
        os.environ.pop("TEST_GATE", None)
        self.assertEqual(
            common.load_json_env_list("TEST_GATE", ["ERROR"], self.logger), ["ERROR"]
        )
        os.environ["TEST_GATE"] = '["ERROR", "SECURITY_WARNING"]'
        try:
            self.assertEqual(
                common.load_json_env_list("TEST_GATE", [], self.logger),
                ["ERROR", "SECURITY_WARNING"],
            )
        finally:
            del os.environ["TEST_GATE"]

    def test_load_json_env_list_rejects_non_list(self):
        for raw in ('"ERROR"', '{"a": 1}', "ERROR", "[1, 2]"):
            os.environ["TEST_GATE"] = raw
            try:
                with self.assertRaises(SystemExit):
                    common.load_json_env_list("TEST_GATE", [], self.logger)
            finally:
                del os.environ["TEST_GATE"]

    def test_validate_target_format(self):
        common.validate_target_format("Account", "012345678901", self.logger)
        common.validate_target_format("OU", "ou-0xxx-1x2xxx3x", self.logger)
        common.validate_target_format("Root", "r-1xxx", self.logger)
        for target_type, target_id in (
            ("Account", "0123456789012"),
            ("OU", "012345678901"),
            ("OU", "ou-1xxx"),
            ("Root", "ou-0xxx-1x2xxx3x"),
            ("Region", "us-east-1"),
        ):
            with self.assertRaises(SystemExit, msg=f"{target_type} {target_id}"):
                common.validate_target_format(target_type, target_id, self.logger)

    def test_split_named_id(self):
        self.assertEqual(common.split_named_id("App:012345678901", self.logger), "012345678901")
        self.assertEqual(common.split_named_id("Root:r-1xxx", self.logger), "r-1xxx")
        with self.assertRaises(SystemExit):
            common.split_named_id("012345678901", self.logger)

    def test_infer_target_type(self):
        self.assertEqual(common.infer_target_type("012345678901", self.logger), "Account")
        self.assertEqual(common.infer_target_type("ou-0xxx-1x2xxx3x", self.logger), "OU")
        self.assertEqual(common.infer_target_type("r-1xxx", self.logger), "Root")
        with self.assertRaises(SystemExit):
            common.infer_target_type("dev", self.logger)


if __name__ == "__main__":
    unittest.main()
