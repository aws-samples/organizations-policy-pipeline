# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""
Helpers for the processor tests: build a temporary copy of the sample repository layout
and run a processor in it as a subprocess, with the boto3 stub on PYTHONPATH.
"""

import json
import os
import shutil
import subprocess
import sys

# Some tests import the shipped modules in-process. Do not leave __pycache__ under source/,
# because s3.tf packages that folder into source.zip.
sys.dont_write_bytecode = True

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(TESTS_DIR, "..", ".."))
STUBS_DIR = os.path.join(TESTS_DIR, "stubs")
SAMPLE_ROOT = os.path.join(REPO_ROOT, "sample-repository")
SOURCE_ROOT = os.path.join(REPO_ROOT, "source")
GOLDEN_SCENARIO = os.path.join(TESTS_DIR, "golden", "scenario.json")
GOLDEN_EXPECTED_DIR = os.path.join(TESTS_DIR, "golden", "expected")

SAMPLE_FOLDERS = (
    "scp-management",
    "rcp-management",
    "environments",
    "declarative-management",
)
OUTPUT_FILES = {"scp": "scps.json", "rcp": "rcps.json"}
DEFAULT_SECURITY_GATE = '["ERROR", "SECURITY_WARNING"]'


def load_scenario(path=GOLDEN_SCENARIO):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def make_layout(tmpdir, sample_root=SAMPLE_ROOT, source_root=SOURCE_ROOT):
    """
    Copy the sample repository folders into tmpdir and the pipeline scripts into
    tmpdir/source, reproducing the layout of the CodeBuild validation build.
    """
    for folder in SAMPLE_FOLDERS:
        source = os.path.join(sample_root, folder)
        if os.path.isdir(source):
            shutil.copytree(source, os.path.join(tmpdir, folder))
    shutil.copytree(
        source_root,
        os.path.join(tmpdir, "source"),
        ignore=shutil.ignore_patterns("__pycache__", "*.log", "scps.json", "rcps.json", "declarative.json"),
    )
    return tmpdir


def run_processor(
    tmpdir,
    args,
    env=None,
    scenario=None,
    script="../policy-processor/main.py",
    output_file=None,
):
    """
    Run a processor with cwd tmpdir/source/terraform and return
    (returncode, stdout + stderr, parsed output JSON or None).
    """
    scenario_path = os.path.join(tmpdir, "scenario.json")
    with open(scenario_path, "w", encoding="utf-8") as handle:
        json.dump(load_scenario() if scenario is None else scenario, handle)

    run_env = dict(os.environ)
    existing_path = run_env.get("PYTHONPATH")
    run_env["PYTHONPATH"] = STUBS_DIR + (os.pathsep + existing_path if existing_path else "")
    run_env["AWS_STUB_SCENARIO"] = scenario_path
    run_env.setdefault("SECURITY_GATE", DEFAULT_SECURITY_GATE)
    if env:
        run_env.update(env)

    cwd = os.path.join(tmpdir, "source", "terraform")
    completed = subprocess.run(
        [sys.executable, script] + list(args),
        cwd=cwd,
        env=run_env,
        capture_output=True,
        text=True,
    )

    if output_file is None:
        for policy_type, file_name in OUTPUT_FILES.items():
            if policy_type in args:
                output_file = file_name
    parsed = None
    if output_file:
        output_path = os.path.join(cwd, output_file)
        if os.path.exists(output_path):
            with open(output_path, "r", encoding="utf-8") as handle:
                parsed = json.load(handle)
    return completed.returncode, completed.stdout + completed.stderr, parsed


def read_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def write_json(path, content):
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(content, handle, indent=4)
