# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""
Policy processor for the declarative policy types (Amazon Bedrock, Amazon EC2, Amazon GuardDuty,
Amazon Inspector, Amazon S3, AWS Security Hub and AWS Security Hub CSPM).

Usage, from the source/terraform folder of the pipeline build:
    python3 ../policy-processor/declarative.py

The services to process come from the DECLARATIVE_POLICY_TYPES environment variable (a JSON list
of service keys set by Terraform from var.declarative_policy_types). For each enabled service the
processor reads declarative-management/<service>-policies/<service>-management.json, validates the
policy documents against the documented syntax, resolves the targets, previews the effective policy
that the affected accounts have today (DescribeEffectivePolicy), simulates the effective policy that
the manifests would produce, and writes ../terraform/declarative.json for Terraform.

Declarative policies have no guardrails merge and no merge-and-optimize step: each statement
points to one policy document under policies/, which is deployed as written.
"""

import json
import logging
import os

from botocore.exceptions import ClientError

import common
import declarative_schemas
import inheritance

# Handlers are attached in main()
logger = logging.getLogger(__name__)

ENVIRONMENT_FILE_NAME = "environments.json"
MANAGEMENT_ROOT = "declarative-management"
OUTPUT_FILE = "../terraform/declarative.json"
LOG_FILE = "declarative.log"

# DescribeEffectivePolicy is called once per affected account and policy type; the preview stops
# after this many accounts per service so the log stays readable in large organizations.
PREVIEW_MAX_ACCOUNTS = 50

SIMULATION_HEADING = (
    "Simulated effective policy (pipeline-managed policies only; "
    "policies attached outside this pipeline are not included)"
)

DECLARATIVE_POLICIES_GUIDE = (
    "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_declarative_policies.html"
)


def main():
    common.configure_logging(LOG_FILE, logger)

    logger.info("#########################################")
    logger.info("# Starting Declarative Policy Processor #")
    logger.info("#########################################\n")

    enabled_services = common.load_json_env_list("DECLARATIVE_POLICY_TYPES", [], logger)
    unknown_services = [
        service for service in enabled_services if service not in declarative_schemas.SERVICES
    ]
    if unknown_services:
        common.fail(
            logger,
            f"Unknown declarative policy service keys {unknown_services}; valid keys are "
            f"{', '.join(declarative_schemas.SERVICES)}",
        )
    if not enabled_services:
        logger.info(
            "No declarative policy types enabled (var.declarative_policy_types is empty); nothing to do."
        )
        write_output({})
        return

    logger.info(f"Declarative policy types enabled: {enabled_services}")
    if "securityhub-cspm" in enabled_services:
        logger.warning(declarative_schemas.TERRAFORM_PROVIDER_NOTICE)

    org = common.OrganizationClient(logger)
    check_policy_types_enabled(enabled_services, org)

    environment_file_path = os.getcwd() + "/../../environments/" + ENVIRONMENT_FILE_NAME
    with open(environment_file_path, "r") as handle:
        environments = json.load(handle)

    tree = common.OrganizationTree(org, logger)
    output = {}
    for service in enabled_services:
        settings = declarative_schemas.SERVICES[service]
        logger.info(f"=== Processing {service} policies ({settings.policy_type}) ===")
        statements = process_service(service, settings, environments, org)
        preview_and_simulate(service, settings, statements, org, tree)
        output[service] = [
            {
                "sid": statement["sid"],
                "target_id": target_id,
                "comments": statement["comments"],
                "policy": statement["policy"],
                "policy_type": settings.policy_type,
            }
            for statement in statements
            for target_id in statement["targets"]
        ]
        print()
    write_output(output)


def write_output(output):
    with open(OUTPUT_FILE, "w") as handle:
        json.dump(output, handle)


def check_policy_types_enabled(enabled_services, org):
    """
    Pre-check: every enabled policy type must be ENABLED on the organization root, otherwise
    CreatePolicy and AttachPolicy fail during the apply stage.
    https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListRoots.html
    """
    root_id = org.root_ids()[0]
    statuses = org.root_policy_types()
    problems = []
    for service in enabled_services:
        settings = declarative_schemas.SERVICES[service]
        status = statuses.get(settings.policy_type)
        if status == "ENABLED":
            logger.info(f"Policy type {settings.policy_type} is enabled on root {root_id}")
            continue
        problems.append(
            f"Policy type {settings.policy_type} is not enabled on root {root_id} "
            f"(status: {status or 'not enabled'}). Enable it with: "
            f"aws organizations enable-policy-type --root-id {root_id} "
            f"--policy-type {settings.policy_type} (see {settings.doc_url} and {DECLARATIVE_POLICIES_GUIDE})"
        )
    if problems:
        common.fail(logger, "\n".join(problems))


def process_service(service, settings, environments, org):
    """
    Read the manifest of one service, validate every policy document and resolve the targets.
    Returns a list of {"sid", "comments", "policy", "policy_name", "targets"} in manifest order.
    """
    management_folder = os.getcwd() + "/../../" + MANAGEMENT_ROOT + "/" + settings.folder + "/"
    management_file_path = management_folder + settings.manifest
    policy_folder = management_folder + "policies/"

    if not os.path.isfile(management_file_path):
        common.fail(
            logger,
            f"Manifest not found for {service}: {management_file_path}. Remove '{service}' from "
            "var.declarative_policy_types or create the manifest.",
        )
    with open(management_file_path, "r") as handle:
        try:
            data = json.load(handle)
        except json.JSONDecodeError as error:
            common.fail(logger, f"Manifest {management_file_path} is not valid JSON: {error}")
    if not isinstance(data, list):
        common.fail(logger, f"Manifest {settings.manifest} must be a JSON list of statements")

    # Validate if "SID" field are unique
    sid_set = set()
    for item in data:
        sid = item.get("SID") if isinstance(item, dict) else None
        if sid in sid_set:
            common.fail(
                logger, f"SIDs are not unique. Please, review {settings.manifest} file."
            )
        sid_set.add(sid)
    logger.info("SIDs are unique")

    statements = []
    for statement in data:
        if statement == {} or not isinstance(statement, dict):
            common.fail(
                logger, f"Empty statement found. Please, review {settings.manifest} file."
            )
        logger.info("[*] Processing statement ID: " + str(statement["SID"]))

        if statement.get("Guardrails"):
            common.fail(
                logger,
                f"Statement {statement['SID']} lists Guardrails, but declarative policies have no "
                "guardrails merge; use Policy",
            )
        policy_name = statement.get("Policy")
        if not policy_name:
            common.fail(
                logger, "No policy found for statement ID: " + str(statement["SID"])
            )
        logger.info(f"Policy used for SID {statement['SID']}: {policy_name}")

        policy_path = policy_folder + str(policy_name) + ".json"
        document = load_policy_document(policy_path)
        errors = declarative_schemas.validate_document(service, document)
        if errors:
            common.fail(
                logger,
                f"Policy {policy_path} is not a valid {settings.policy_type} document:\n- "
                + "\n- ".join(errors),
            )
        logger.info(f"Policy {policy_name} follows the documented {service} syntax ({settings.doc_url})")

        size = len(json.dumps(document))
        size_message = (
            f"Policy {policy_name} has {size} characters "
            f"(maximum {declarative_schemas.SIZE_LIMIT_CHARACTERS} for declarative policies, see "
            "https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html#min-max-values)"
        )
        if size > declarative_schemas.SIZE_LIMIT_CHARACTERS:
            logger.warning(size_message)
        else:
            logger.info(size_message)

        targets = common.resolve_targets(statement, environments, org, logger)
        statements.append(
            {
                "sid": statement["SID"],
                "comments": statement["Comments"],
                "policy": document,
                "policy_name": policy_name,
                "targets": targets,
            }
        )
    logger.info(
        f"{service}: {len(statements)} statements, "
        f"{sum(len(statement['targets']) for statement in statements)} attachments"
    )
    return statements


def load_policy_document(policy_path):
    try:
        with open(policy_path, "r") as handle:
            return json.load(handle)
    except FileNotFoundError:
        common.fail(logger, f"Policy file not found: {policy_path}")
    except json.JSONDecodeError as error:
        common.fail(logger, f"Policy file {policy_path} is not valid JSON: {error}")


def affected_accounts(statements, tree):
    """
    Accounts whose effective policy may change: every account below a root or OU target and
    every account targeted directly (Environment and Tag targets are already resolved to IDs)
    """
    accounts = set()
    for statement in statements:
        for target_id in statement["targets"]:
            if target_id.startswith(("r-", "ou-")):
                accounts.update(tree.accounts_under(target_id))
            else:
                accounts.add(target_id)
    return sorted(accounts)


def current_effective_policy(org, policy_type, account_id):
    """
    PolicyContent of DescribeEffectivePolicy for the account, or None when the account has no
    effective policy of this type. Other errors propagate.
    https://docs.aws.amazon.com/organizations/latest/APIReference/API_DescribeEffectivePolicy.html
    """
    try:
        response = org.client.describe_effective_policy(
            PolicyType=policy_type, TargetId=account_id
        )
    except ClientError as error:
        if error.response["Error"]["Code"] == "EffectivePolicyNotFoundException":
            return None
        raise
    return response["EffectivePolicy"]["PolicyContent"]


def simulate_effective_policy(account_id, statements, tree):
    """
    Merge the manifest policies attached along the chain root -> OUs -> account of the account,
    same-level policies in manifest order. Returns (effective_document, ignored_operations).
    """
    levels = []
    for node_id in tree.chain(account_id):
        documents = [
            statement["policy"] for statement in statements if node_id in statement["targets"]
        ]
        if documents:
            levels.append(documents)
    return inheritance.merge_policies(levels)


def preview_and_simulate(service, settings, statements, org, tree):
    """
    Log, for the accounts affected by the manifest of a service, the effective policy they have
    today and the effective policy simulated from the pipeline-managed policies only
    """
    if not statements:
        logger.info(f"{service}: the manifest has no statements, nothing to preview")
        return
    accounts = affected_accounts(statements, tree)
    logger.info(f"{service}: {len(accounts)} accounts affected by the manifest targets")
    if len(accounts) > PREVIEW_MAX_ACCOUNTS:
        logger.info(
            f"{service}: preview limited to the first {PREVIEW_MAX_ACCOUNTS} of {len(accounts)} affected accounts"
        )
        accounts = accounts[:PREVIEW_MAX_ACCOUNTS]

    logger.info(f"Current effective {settings.policy_type} policy per account (DescribeEffectivePolicy)")
    current_groups = {}
    for account_id in accounts:
        content = current_effective_policy(org, settings.policy_type, account_id)
        current_groups.setdefault(content, []).append(account_id)
    for content, group in current_groups.items():
        if content is None:
            logger.info(f"Accounts {group}: no effective {settings.policy_type} policy today")
        else:
            logger.info(f"Accounts {group}: current effective policy {content}")

    logger.info(SIMULATION_HEADING)
    simulated_groups = {}
    for account_id in accounts:
        effective, ignored = simulate_effective_policy(account_id, statements, tree)
        messages = [item["message"] for item in ignored]
        key = json.dumps({"effective": effective, "ignored": messages}, sort_keys=True)
        group = simulated_groups.setdefault(key, {"accounts": [], "effective": effective, "ignored": messages})
        group["accounts"].append(account_id)
    for group in simulated_groups.values():
        logger.info(
            f"Accounts {group['accounts']}: simulated effective policy {json.dumps(group['effective'])}"
        )
        for message in group["ignored"]:
            logger.warning(f"Accounts {group['accounts']}: ignored operation, {message}")


if __name__ == "__main__":
    main()
