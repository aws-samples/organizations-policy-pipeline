# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""
Golden equivalence: the unified processor must produce the same scps.json and rcps.json
as the two processors of commit 183d57f for the sample repository and the stub scenario
tests/python/golden/scenario.json. The expected files are produced by
tests/python/golden/regenerate_from_history.sh, which extracts the old processors with
git show and runs them with the same stub.

The comparison is done on parsed JSON: dictionaries are compared without regard to key
order (the old code wrote the keys of Account/OU entries and Environment/Tag entries in
different orders), lists must match in order.
"""

import os
import tempfile
import unittest

import helpers


class GoldenEquivalenceTest(unittest.TestCase):
    def run_and_compare(self, policy_type, expected_name):
        expected_path = os.path.join(helpers.GOLDEN_EXPECTED_DIR, expected_name)
        self.assertTrue(
            os.path.exists(expected_path),
            f"{expected_path} is missing; run tests/python/golden/regenerate_from_history.sh",
        )
        expected = helpers.read_json(expected_path)
        with tempfile.TemporaryDirectory() as tmpdir:
            helpers.make_layout(tmpdir)
            code, output, actual = helpers.run_processor(
                tmpdir, ["--type", policy_type], scenario=helpers.load_scenario()
            )
        self.assertEqual(code, 0, output)
        self.assertIsNotNone(actual)
        self.assertEqual(len(actual), len(expected))
        for index, (actual_entry, expected_entry) in enumerate(zip(actual, expected)):
            self.assertEqual(actual_entry, expected_entry, f"entry {index} differs")
        self.assertEqual(actual, expected)

    def test_scp_output_equals_old_processor(self):
        self.run_and_compare("scp", "scps.json")

    def test_rcp_output_equals_old_processor(self):
        self.run_and_compare("rcp", "rcps.json")


if __name__ == "__main__":
    unittest.main()
