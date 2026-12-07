# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""
Policy processor for service control policies (SCP) and resource control policies (RCP).

Usage, from the source/terraform folder of the pipeline build:
    python3 ../policy-processor/main.py --type scp
    python3 ../policy-processor/main.py --type rcp

The processor reads the manifest of the selected policy type, merges and optimizes the
guardrails of each statement, validates the result with IAM Access Analyzer, resolves the
targets and writes ../terraform/scps.json or ../terraform/rcps.json for Terraform.
"""

import argparse
import copy
import json
import logging
import os
import sys
from collections import OrderedDict

import boto3

import common

# Handlers are attached in main(), once the policy type (and so the log file) is known
logger = logging.getLogger(__name__)

ENVIRONMENT_FILE_NAME = "environments.json"

# Settings that differ between the two policy types
POLICY_TYPES = {
    "scp": {
        "folder": "scp-management",
        "manifest": "scp-management.json",
        "label": "SCP",
        "log_file": "scp.log",
        "output": "../terraform/scps.json",
        "access_analyzer_type": "SERVICE_CONTROL_POLICY",
        "check_no_new_access_type": "IDENTITY_POLICY",
        "allow_all_statement": OrderedDict(
            [("Effect", "Allow"), ("Action", ["*"]), ("Resource", ["*"])]
        ),
        "with_principal": False,
    },
    "rcp": {
        "folder": "rcp-management",
        "manifest": "rcp-management.json",
        "label": "RCP",
        "log_file": "rcp.log",
        "output": "../terraform/rcps.json",
        "access_analyzer_type": "RESOURCE_CONTROL_POLICY",
        "check_no_new_access_type": "RESOURCE_POLICY",
        "allow_all_statement": OrderedDict(
            [
                ("Effect", "Allow"),
                ("Principal", "*"),
                ("Action", ["*"]),
                ("Resource", ["*"]),
            ]
        ),
        "with_principal": True,
    },
}


def parse_args():
    parser = argparse.ArgumentParser(description="AWS Organizations SCP/RCP policy processor")
    parser.add_argument(
        "--type",
        required=True,
        choices=sorted(POLICY_TYPES),
        help="policy type to process",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    settings = POLICY_TYPES[args.type]
    label = settings["label"]
    common.configure_logging(settings["log_file"], logger)

    logger.info("#################################")
    logger.info(f"# Starting {label} Policy Processor #")
    logger.info("#################################\n")

    security_gate = common.load_json_env_list(
        "SECURITY_GATE", ["ERROR", "SECURITY_WARNING"], logger
    )

    # Files and folders
    management_folder = os.getcwd() + "/../../" + settings["folder"] + "/"
    management_file_name = settings["manifest"]
    management_file_path = management_folder + management_file_name
    environment_file_path = os.getcwd() + "/../../environments/" + ENVIRONMENT_FILE_NAME
    guardrail_folder = management_folder + "guardrails/"
    policy_folder = management_folder + "policies/"

    # Load content from the management file
    policies = []
    with open(management_file_path, "r") as f:
        data = json.load(f)

    with open(environment_file_path, "r") as g:
        environment_ou_list = json.load(g)

    # Validate if "SID" field are unique
    sid_set = set()
    for item in data:
        sid = item.get("SID")
        if sid in sid_set:
            common.fail(
                logger,
                f"SIDs are not unique. Please, review {management_file_name} file.",
            )
        sid_set.add(sid)
    logger.info("SIDs are unique")

    org = common.OrganizationClient(logger)

    # Create the JSON file for import in Terraform
    for statement in data:
        if statement == {}:
            common.fail(
                logger,
                f"Empty statement found. Please, review {management_file_name} file.",
            )
        logger.info("[*] Processing statement ID: " + str(statement["SID"]))

        # Checks if statement is using GUARDRAIL or POLICY
        if statement["Guardrails"] != []:
            logger.info(
                f"Guardrails are being used for SID {statement['SID']}: {statement['Guardrails']}"
            )
            optmized_policy = mergeguardrails(
                statement["Guardrails"], guardrail_folder, security_gate, settings
            )
        elif statement["Policy"] != "":
            logger.info(
                f"Individual policy is being used for SID {statement['SID']}: {statement['Policy']}"
            )
            policy_content = load_policy_file(
                policy_folder + str(statement["Policy"]) + ".json"
            )

            # Validate individual policy with Access Analyzer
            logger.info(
                f"Validating individual {label} policy '{statement['Policy']}' with Access Analyzer"
            )
            logger.info(f"Security Gate: {security_gate}")

            access_analyzer_client = boto3.client("accessanalyzer")
            findings = []
            paginator = access_analyzer_client.get_paginator("validate_policy")

            for page in paginator.paginate(
                locale="EN",
                policyDocument=json.dumps(policy_content),
                policyType=settings["access_analyzer_type"],
            ):
                findings.extend(page["findings"])

            if findings:
                critical_findings = [
                    finding
                    for finding in findings
                    if finding.get("findingType") in security_gate
                ]

                if critical_findings:
                    common.fail(
                        logger,
                        f"Findings were found in {label} policy {statement['Policy']}: {json.dumps(critical_findings, indent=4)}",
                    )
                else:
                    logger.warning(
                        f"Non-critical findings were found in {label} policy {statement['Policy']}: {json.dumps(findings, indent=4)}"
                    )
            else:
                logger.info("No findings found")

            optmized_policy = policy_content
        else:
            common.fail(
                logger,
                "No policy or guardrails found for statement ID: " + str(statement["SID"]),
            )

        # Resolve the targets (Account, OU, Root, Environment or Tag)
        for target_id in common.resolve_targets(
            statement, environment_ou_list, org, logger
        ):
            policies.append(
                {
                    "target_id": target_id,
                    "sid": statement["SID"],
                    "comments": statement["Comments"],
                    "policy": optmized_policy,
                }
            )

        print()
    with open(settings["output"], "w") as o:
        json.dump(policies, o)


def load_policy_file(file_full_path):
    """
    Load an individual policy file, failing with a clear message when it is missing or invalid
    """
    try:
        with open(file_full_path, "r") as h:
            return json.load(h)
    except FileNotFoundError:
        common.fail(logger, f"Policy file not found: {file_full_path}")
    except json.JSONDecodeError as error:
        common.fail(logger, f"Policy file {file_full_path} is not valid JSON: {error}")


def mergeguardrails(guardrails_list, guardrails_folder, security_gate, settings):
    label = settings["label"]
    logger.info("Concatenating function")
    policy = OrderedDict(
        [
            ("Version", "2012-10-17"),
            ("Statement", concatenate_policy_files(guardrails_list, guardrails_folder)),
        ]
    )
    logger.debug(f"Value for policy: {policy}")

    logger.info(
        f"Length of the concatenated policy BEFORE optimization: {len(json.dumps(policy))} characters"
    )

    optimized_policy = optimize_iam_policy(policy, settings["with_principal"])
    logger.debug(f"Value for optimized_policy: {optimized_policy}")

    # Comparing if policy BEFORE and AFTER optmization has the same effect
    access_analyzer_client = boto3.client("accessanalyzer", config=common.RETRY_CONFIG)

    # Adding a statement with 'Allow All" so it can be used in IAM Access Analyzer
    allow_all_statement = copy.deepcopy(settings["allow_all_statement"])
    temp_optimized_policy = copy.deepcopy(optimized_policy)
    temp_optimized_policy["Statement"].append(allow_all_statement)
    temp_original_policy = copy.deepcopy(policy)
    temp_original_policy["Statement"].append(allow_all_statement)

    # Comparing both policies with Access Analyer
    response1 = access_analyzer_client.check_no_new_access(
        newPolicyDocument=json.dumps(temp_optimized_policy),
        existingPolicyDocument=json.dumps(temp_original_policy),
        policyType=settings["check_no_new_access_type"],
    )
    response2 = access_analyzer_client.check_no_new_access(
        newPolicyDocument=json.dumps(temp_original_policy),
        existingPolicyDocument=json.dumps(temp_optimized_policy),
        policyType=settings["check_no_new_access_type"],
    )

    if response1["message"] == response2["message"]:
        logger.info("Optimized policy has the same effect")
    else:
        common.fail(logger, "Optimized policy has different effects")

    # Validation with IAM Access Analyzer for security findings
    logger.info(f"Validating {label} policy with Access Analyzer")
    findings = []
    paginator = access_analyzer_client.get_paginator("validate_policy")

    for page in paginator.paginate(
        locale="EN",
        policyDocument=json.dumps(optimized_policy),
        policyType=settings["access_analyzer_type"],
    ):
        findings.extend(page["findings"])

    if findings:
        critical_findings = [
            finding
            for finding in findings
            if finding.get("findingType") in security_gate
        ]

        if critical_findings:
            common.fail(
                logger,
                f"Findings were found in {label} policy: {json.dumps(critical_findings, indent=4)}",
            )
        else:
            logger.warning(
                f"Non-critical findings were found in {label} policy: {json.dumps(findings, indent=4)}"
            )
    else:
        logger.info("No findings found")

    # Remove fields "SID" from statements to optmize size
    optimized_policy_no_sid = remove_sids_from_policy(optimized_policy)
    logger.debug(f"Value for optimized_policy_no_sid: {optimized_policy_no_sid}")

    logger.info(
        f"Length of the concatenated policy AFTER optimization: {len(json.dumps(optimized_policy_no_sid))} characters"
    )
    return optimized_policy_no_sid


def concatenate_policy_files(guardrails_list, guardrails_folder):
    """
    Function to concatenate multiple guardrails into a single policy.
    A missing or invalid guardrail file stops the processor (fix c).
    """

    logger.info(
        f"The following guardrails will be merged in a single policy: {guardrails_list}"
    )
    file_contents = []
    for file_name in guardrails_list:
        file_full_path = f"{guardrails_folder}{file_name}.json"
        try:
            with open(file_full_path, "r") as file:
                content = json.load(file, object_pairs_hook=OrderedDict)
        except FileNotFoundError:
            common.fail(logger, f"Guardrail file not found: {file_full_path}")
        except json.JSONDecodeError as error:
            common.fail(
                logger, f"Guardrail file {file_full_path} is not valid JSON: {error}"
            )
        file_contents.extend(
            [
                {k: v for k, v in statement.items() if k.lower() != "sid"}
                for statement in content
            ]
        )
    return file_contents


def remove_sids_from_policy(policy):
    """
    Function remove SID field from each statement to optimize size
    """

    if isinstance(policy, str):
        policy = json.loads(policy, object_pairs_hook=OrderedDict)

    new_policy = OrderedDict((k, v) for k, v in policy.items() if k != "Statement")
    new_policy["Statement"] = [
        {k: v for k, v in statement.items() if k.lower() != "sid"}
        for statement in policy.get("Statement", [])
    ]

    return new_policy


def normalize_condition(condition):
    """
    Recursively sort condition operators and their values to ensure consistent ordering
    """
    if isinstance(condition, dict):
        return OrderedDict(
            (k, normalize_condition(v)) for k, v in sorted(condition.items())
        )
    elif isinstance(condition, list):
        return sorted(condition)
    return condition


def normalize_resource(resource):
    """
    Normalize resource field to treat "*" and ["*"] as the same
    """
    if isinstance(resource, str):
        return [resource]
    elif isinstance(resource, list):
        return resource
    return []


def normalize_principal(principal):
    """
    Normalize principal field for RCPs - Access Analyzer validates requirements
    """
    if principal == "*" or principal == ["*"]:
        return "*"
    elif isinstance(principal, dict) and principal == {"AWS": "*"}:
        return "*"
    elif principal == "" or principal is None:
        # Provide clear error for missing/empty Principal
        logger.error("[!] Missing or empty Principal in RCP policy")
        logger.error("[!] RCP policies must have Principal set to '*'")
        logger.error(
            "[!] See: https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps_syntax.html#rcp-syntax-principal"
        )
        sys.exit(1)
    else:
        # Let Access Analyzer handle validation of invalid principals
        return principal


def optimize_iam_policy(policy, with_principal=False):
    """
    Function to optimize IAM policy with normalized condition ordering and resource handling.
    NotAction statements are kept separate to maintain their original security effects.
    With with_principal (RCP), statements are also grouped by their normalized Principal
    and the merged statement keeps the Principal field.
    """
    if isinstance(policy, str):
        policy = json.loads(policy, object_pairs_hook=OrderedDict)

    statements = policy.get("Statement", [])
    action_statements = []
    notaction_statements = []

    # First separate NotAction statements from Action statements
    for statement in statements:
        if "NotAction" in statement:
            notaction_statements.append(statement)
        else:
            action_statements.append(statement)

    # Only group and optimize Action statements
    grouped_statements = OrderedDict()
    for statement in action_statements:
        if "Action" not in statement:
            # A statement without Action or NotAction has no effect in an SCP or RCP
            logger.warning(
                f"Statement without Action or NotAction was skipped: {json.dumps(statement)}"
            )
            continue

        # Normalize the condition before creating the key
        normalized_condition = normalize_condition(statement.get("Condition", {}))

        # Normalize the resource field
        resource = statement.get("Resource", ["*"])
        normalized_resource = normalize_resource(resource)

        # If resource is "*" or ["*"], standardize to ["*"]
        if normalized_resource == ["*"] or normalized_resource == "*":
            resource_key = json.dumps(["*"], sort_keys=True)
        else:
            resource_key = json.dumps(normalized_resource, sort_keys=True)

        key = (
            resource_key,
            json.dumps(normalized_condition, sort_keys=True),
            statement.get("Effect", ""),
        )
        if with_principal:
            # Normalize the principal field
            normalized_principal = normalize_principal(statement.get("Principal", ""))
            key = key + (json.dumps(normalized_principal, sort_keys=True),)
        grouped_statements.setdefault(key, []).append(statement)

    optimized_statements = []

    # Process Action statements
    for key, group in grouped_statements.items():
        resource, condition, effect = key[0], key[1], key[2]
        if len(group) == 1:
            optimized_statements.append(group[0])
        else:
            merged_statement = OrderedDict([("Effect", effect)])
            if with_principal:
                merged_statement["Principal"] = group[0].get("Principal", "*")
            merged_statement["Action"] = sorted(
                set(
                    action
                    for stmt in group
                    for action in (
                        stmt.get("Action", [])
                        if isinstance(stmt.get("Action"), list)
                        else [stmt.get("Action")]
                    )
                )
            )
            merged_statement["Resource"] = json.loads(resource)
            if condition != "{}":
                merged_statement["Condition"] = json.loads(
                    condition, object_pairs_hook=OrderedDict
                )
            optimized_statements.append(merged_statement)

    # Add all NotAction statements without any merging
    optimized_statements.extend(notaction_statements)

    optimized_policy = policy.copy()
    optimized_policy["Statement"] = optimized_statements

    return optimized_policy


if __name__ == "__main__":
    main()
