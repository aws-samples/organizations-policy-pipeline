# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""
The inheritance module must reproduce the six documented examples of
https://docs.aws.amazon.com/organizations/latest/userguide/inheritance-examples.html
(tag policies, which use the same operators as every management policy type).
"""

import os
import sys
import unittest

import helpers

sys.path.insert(0, os.path.join(helpers.SOURCE_ROOT, "policy-processor"))

from inheritance import effective_form, merge_policies  # noqa: E402

# Policy A: organization root tag policy of examples 1 to 3
POLICY_A = {
    "tags": {
        "costcenter": {
            "tag_key": {"@@assign": "CostCenter"},
            "tag_value": {"@@assign": ["Development", "Support"]},
        }
    }
}

# Policy B: OU1 tag policy (example 1)
POLICY_B = {
    "tags": {
        "costcenter": {
            "tag_key": {"@@assign": "CostCenter"},
            "tag_value": {"@@assign": ["Sandbox"]},
            "enforced_for": {"@@assign": ["redshift:*", "dynamodb:table"]},
        }
    }
}

# Policy C: OU2 tag policy for appending values (example 2)
POLICY_C = {
    "tags": {
        "costcenter": {
            "tag_key": {"@@assign": "CostCenter"},
            "tag_value": {"@@append": ["Marketing"]},
            "enforced_for": {"@@append": ["redshift:*", "dynamodb:table"]},
        }
    }
}

# Policy D: account 999999999999 tag policy for removing values (example 3), as printed on
# the page: the enforced_for block is nested inside the tag_value operator object
POLICY_D = {
    "tags": {
        "costcenter": {
            "tag_key": {"@@assign": "CostCenter"},
            "tag_value": {
                "@@remove": ["Development", "Marketing"],
                "enforced_for": {"@@remove": ["redshift:*", "dynamodb:table"]},
            },
        }
    }
}

# Policy E: organization root tag policy for restricting changes in child policies (example 4)
POLICY_E = {
    "tags": {
        "project": {
            "tag_key": {
                "@@operators_allowed_for_child_policies": ["@@none"],
                "@@assign": "Project",
            },
            "tag_value": {
                "@@operators_allowed_for_child_policies": ["@@append"],
                "@@assign": ["Maintenance", "Escalations"],
            },
        }
    }
}

# Policy F: OU tag policy (example 4)
POLICY_F = {
    "tags": {
        "project": {
            "tag_key": {"@@assign": "PROJECT"},
            "tag_value": {"@@append": ["Escalations - research"]},
        }
    }
}

# Policies G and H: two organization root tag policies (example 5)
POLICY_G = {
    "tags": {
        "project": {
            "tag_value": {
                "@@operators_allowed_for_child_policies": ["@@append"],
                "@@assign": ["Maintenance"],
            }
        }
    }
}
POLICY_H = {
    "tags": {
        "project": {
            "tag_value": {"@@operators_allowed_for_child_policies": ["@@append", "@@remove"]}
        }
    }
}

# Policies J and K: first and second tag policies attached to the organization root (example 6)
POLICY_J = {
    "tags": {
        "project": {
            "tag_key": {"@@assign": "PROJECT"},
            "tag_value": {"@@append": ["Maintenance"]},
        }
    }
}
POLICY_K = {"tags": {"project": {"tag_key": {"@@assign": "project"}}}}


class InheritanceExamplesTest(unittest.TestCase):
    def test_example_1_assign_overwrites_values_and_adds_enforced_for(self):
        effective, ignored = merge_policies([POLICY_A, POLICY_B])
        self.assertEqual(
            effective,
            {
                "tags": {
                    "costcenter": {
                        "tag_key": "CostCenter",
                        "tag_value": ["Sandbox"],
                        "enforced_for": ["redshift:*", "dynamodb:table"],
                    }
                }
            },
        )
        self.assertEqual(ignored, [])

    def test_example_2_append_adds_marketing(self):
        effective, ignored = merge_policies([POLICY_A, POLICY_C])
        self.assertEqual(
            effective,
            {
                "tags": {
                    "costcenter": {
                        "tag_key": "CostCenter",
                        "tag_value": ["Development", "Support", "Marketing"],
                        "enforced_for": ["redshift:*", "dynamodb:table"],
                    }
                }
            },
        )
        self.assertEqual(ignored, [])

    def test_example_3_remove_leaves_support(self):
        """
        Policies A, C and D merge for account 999999999999: Development and Marketing are removed
        and Support is the only acceptable value. The page prints policy D with enforced_for nested
        inside the tag_value operator object; the merger reports that misplaced key instead of
        guessing where it belongs, so the enforced_for list appended by policy C is kept.
        """
        effective, ignored = merge_policies([POLICY_A, POLICY_C, POLICY_D])
        self.assertEqual(effective["tags"]["costcenter"]["tag_key"], "CostCenter")
        self.assertEqual(effective["tags"]["costcenter"]["tag_value"], ["Support"])
        self.assertEqual(len(ignored), 1)
        self.assertEqual(ignored[0]["path"], "tags.costcenter.tag_value.enforced_for")
        self.assertIn("inside an operator object", ignored[0]["reason"])

        # With enforced_for next to tag_value (the evident intent), both values are removed
        policy_d = {
            "tags": {
                "costcenter": {
                    "tag_key": {"@@assign": "CostCenter"},
                    "tag_value": {"@@remove": ["Development", "Marketing"]},
                    "enforced_for": {"@@remove": ["redshift:*", "dynamodb:table"]},
                }
            }
        }
        effective, ignored = merge_policies([POLICY_A, POLICY_C, policy_d])
        self.assertEqual(
            effective,
            {"tags": {"costcenter": {"tag_key": "CostCenter", "tag_value": ["Support"], "enforced_for": []}}},
        )
        self.assertEqual(ignored, [])

    def test_example_4_none_blocks_tag_key_while_append_is_allowed(self):
        effective, ignored = merge_policies([POLICY_E, POLICY_F])
        self.assertEqual(
            effective,
            {
                "tags": {
                    "project": {
                        "tag_key": "Project",
                        "tag_value": ["Maintenance", "Escalations", "Escalations - research"],
                    }
                }
            },
        )
        self.assertEqual(len(ignored), 1)
        self.assertEqual(ignored[0]["operator"], "@@assign")
        self.assertEqual(ignored[0]["path"], "tags.project.tag_key")
        self.assertEqual(ignored[0]["level"], 1)

    def test_example_5_same_level_child_controls_intersect(self):
        """
        G allows @@append, H allows @@append and @@remove: child policies can append but not remove
        """
        child = {"tags": {"project": {"tag_value": {"@@append": ["Research"], "@@remove": ["Maintenance"]}}}}
        effective, ignored = merge_policies([[POLICY_G, POLICY_H], child])
        self.assertEqual(effective, {"tags": {"project": {"tag_value": ["Maintenance", "Research"]}}})
        self.assertEqual([item["operator"] for item in ignored], ["@@remove"])
        self.assertIn("@@append", ignored[0]["reason"])

    def test_example_6_first_attached_policy_wins_at_the_same_level(self):
        effective, ignored = merge_policies([[POLICY_J, POLICY_K]])
        self.assertEqual(effective, {"tags": {"project": {"tag_key": "PROJECT", "tag_value": ["Maintenance"]}}})
        self.assertEqual(len(ignored), 1)
        self.assertEqual(ignored[0]["operator"], "@@assign")
        self.assertEqual(ignored[0]["document"], 1)
        self.assertIn("attachment order", ignored[0]["reason"])

        # In the opposite order K wins
        effective, _ = merge_policies([[POLICY_K, POLICY_J]])
        self.assertEqual(effective["tags"]["project"]["tag_key"], "project")


class OperatorSemanticsTest(unittest.TestCase):
    def test_restrictions_cannot_be_widened_by_a_child(self):
        root = {"a": {"b": {"@@assign": ["x"], "@@operators_allowed_for_child_policies": ["@@append"]}}}
        ou = {"a": {"b": {"@@operators_allowed_for_child_policies": ["@@all"], "@@append": ["y"]}}}
        account = {"a": {"b": {"@@assign": ["z"]}}}
        effective, ignored = merge_policies([root, ou, account])
        self.assertEqual(effective, {"a": {"b": ["x", "y"]}})
        self.assertEqual([(item["level"], item["operator"]) for item in ignored], [(2, "@@assign")])

    def test_append_starts_a_list_and_remove_without_inherited_value_is_a_no_op(self):
        effective, ignored = merge_policies([{"a": {"b": {"@@append": ["x"]}, "c": {"@@remove": ["y"]}}}])
        self.assertEqual(effective, {"a": {"b": ["x"]}})
        self.assertEqual(ignored, [])

    def test_append_on_inherited_scalar_is_reported(self):
        effective, ignored = merge_policies([{"a": {"@@assign": "x"}}, {"a": {"@@append": ["y"]}}])
        self.assertEqual(effective, {"a": "x"})
        self.assertEqual(len(ignored), 1)
        self.assertIn("not a list", ignored[0]["reason"])

    def test_effective_form_strips_operator_wrappers(self):
        document = {
            "securityhub": {
                "enable_in_regions": {"@@assign": ["ALL_SUPPORTED"], "@@operators_allowed_for_child_policies": ["@@all"]},
                "disable_in_regions": {"@@append": []},
            }
        }
        self.assertEqual(
            effective_form(document),
            {"securityhub": {"enable_in_regions": ["ALL_SUPPORTED"], "disable_in_regions": []}},
        )

    def test_input_documents_are_not_modified(self):
        document = {"a": {"b": {"@@assign": ["x"]}}}
        effective, _ = merge_policies([document, {"a": {"b": {"@@append": ["y"]}}}])
        effective["a"]["b"].append("z")
        self.assertEqual(document, {"a": {"b": {"@@assign": ["x"]}}})


if __name__ == "__main__":
    unittest.main()
