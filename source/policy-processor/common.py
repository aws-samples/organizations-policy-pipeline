# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""
Helpers shared by the AWS Organizations policy processors: logging, environment
parsing, target validation and the Organizations API calls used to resolve targets.
"""

import json
import logging
import os
import re
import sys

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

# Config to handle throttling
RETRY_CONFIG = Config(retries={"max_attempts": 1000, "mode": "adaptive"})

LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"

# Target ID patterns documented for the TargetId parameter of AttachPolicy:
# https://docs.aws.amazon.com/organizations/latest/APIReference/API_AttachPolicy.html
TARGET_ID_PATTERNS = {
    "Account": r"^\d{12}$",
    "OU": r"^ou-[0-9a-z]{4,32}-[a-z0-9]{8,32}$",
    "Root": r"^r-[0-9a-z]{4,32}$",
}


def configure_logging(log_file, logger=None):
    """
    Attach a file handler and a console handler to the logger and return it.
    When no logger is given, a logger named after the log file is used.
    """
    if logger is None:
        logger = logging.getLogger(os.path.splitext(os.path.basename(log_file))[0])
    logger.setLevel(logging.INFO)
    logger.propagate = False
    formatter = logging.Formatter(LOG_FORMAT)
    for handler in (logging.FileHandler(log_file), logging.StreamHandler()):
        handler.setLevel(logging.INFO)
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger


def fail(logger, message):
    """
    Log the message as critical and stop the processor with exit code 1
    """
    logger.critical("[!] " + message)
    sys.exit(1)


def load_json_env_list(name, default, logger):
    """
    Read an environment variable that holds a JSON list of strings (fix a).
    The variable is set by Terraform with jsonencode(), so the raw value is a
    string such as '["ERROR", "SECURITY_WARNING"]' and must be parsed before use.
    """
    raw_value = os.getenv(name)
    if raw_value is None:
        return list(default)
    try:
        value = json.loads(raw_value)
    except json.JSONDecodeError as error:
        fail(
            logger,
            f"Environment variable {name} must be a JSON list of strings, got {raw_value!r}: {error}",
        )
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        fail(
            logger,
            f"Environment variable {name} must be a JSON list of strings, got {raw_value!r}",
        )
    return value


def split_named_id(value, logger):
    """
    Return the ID part of a 'Name:ID' value used by Account, OU and Root targets
    """
    if ":" not in value:
        fail(
            logger,
            f"Target ID '{value}' must use the Name:ID form, for example 'Workloads:ou-1xxx-2xxxxxxx'",
        )
    return value.rsplit(":", 1)[1]


def validate_target_format(target_type, target_id, logger):
    """
    Check that the target ID matches the documented pattern of its Target.Type (fix d)
    """
    pattern = TARGET_ID_PATTERNS.get(target_type)
    if pattern is None:
        fail(logger, "Invalid Target Type: " + str(target_type))
    if not re.match(pattern, target_id):
        fail(
            logger,
            f"Target ID '{target_id}' is not a valid {target_type} ID (expected pattern {pattern}, "
            "see https://docs.aws.amazon.com/organizations/latest/APIReference/API_AttachPolicy.html)",
        )


def infer_target_type(target_id, logger):
    """
    Return the Target.Type that matches an ID listed in environments.json
    """
    for target_type, pattern in TARGET_ID_PATTERNS.items():
        if re.match(pattern, target_id):
            return target_type
    fail(
        logger,
        f"Environment target '{target_id}' is not an account ID, an OU ID or a root ID "
        "(see https://docs.aws.amazon.com/organizations/latest/APIReference/API_AttachPolicy.html)",
    )


class OrganizationClient:
    """
    AWS Organizations calls used to check that targets exist and to resolve tag
    targets. The account tag map is built once per run and reused by every statement.
    """

    def __init__(self, logger):
        self._logger = logger
        self._client = None
        self._roots = None
        self._account_tags = None

    @property
    def client(self):
        if self._client is None:
            self._client = boto3.client("organizations", config=RETRY_CONFIG)
        return self._client

    def assert_account_exists(self, account_id):
        try:
            self.client.describe_account(AccountId=account_id)
        except ClientError as error:
            if error.response["Error"]["Code"] == "AccountNotFoundException":
                fail(
                    self._logger,
                    f"Account {account_id} does not exist in the organization (AccountNotFoundException)",
                )
            raise
        self._logger.info(f"Account {account_id} exists")

    def assert_ou_exists(self, ou_id):
        try:
            self.client.describe_organizational_unit(OrganizationalUnitId=ou_id)
        except ClientError as error:
            if error.response["Error"]["Code"] == "OrganizationalUnitNotFoundException":
                fail(
                    self._logger,
                    f"Organizational unit {ou_id} does not exist in the organization "
                    "(OrganizationalUnitNotFoundException)",
                )
            raise
        self._logger.info(f"Organizational unit {ou_id} exists")

    def roots(self):
        """
        Roots of the organization, read once with ListRoots
        """
        if self._roots is None:
            self._roots = self.client.list_roots()["Roots"]
        return self._roots

    def root_ids(self):
        """
        IDs of the organization roots
        """
        return [root["Id"] for root in self.roots()]

    def root_policy_types(self):
        """
        Policy types of the first root as {Type: Status}, with Status in
        ENABLED | PENDING_ENABLE | PENDING_DISABLE; a type that was never enabled is absent.
        https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListRoots.html
        """
        roots = self.roots()
        if not roots:
            fail(self._logger, "ListRoots returned no root for this organization")
        return {
            policy_type["Type"]: policy_type["Status"]
            for policy_type in roots[0].get("PolicyTypes", [])
        }

    def assert_root_exists(self, root_id):
        if root_id not in self.root_ids():
            fail(
                self._logger,
                f"Root {root_id} does not exist in the organization (ListRoots returned {self.root_ids()})",
            )
        self._logger.info(f"Root {root_id} exists")

    def assert_target_exists(self, target_type, target_id):
        if target_type == "Account":
            self.assert_account_exists(target_id)
        elif target_type == "OU":
            self.assert_ou_exists(target_id)
        elif target_type == "Root":
            self.assert_root_exists(target_id)
        else:
            fail(self._logger, "Invalid Target Type: " + str(target_type))

    def account_tags(self):
        """
        Tags of every account in the organization as {account_id: {key: value}}.
        One ListAccounts (paginated) and one ListTagsForResource per account, computed
        on first use and cached for the rest of the run (fix b and performance).
        """
        if self._account_tags is None:
            self._logger.info("Listing the organization accounts and their tags")
            accounts = []
            paginator = self.client.get_paginator("list_accounts")
            for page in paginator.paginate():
                accounts.extend(page["Accounts"])

            tags_by_account = {}
            for account in accounts:
                tags = self.client.list_tags_for_resource(ResourceId=account["Id"])["Tags"]
                tags_by_account[account["Id"]] = {tag["Key"]: tag["Value"] for tag in tags}
            self._logger.info(f"Tags collected for {len(tags_by_account)} accounts")
            self._account_tags = tags_by_account
        return self._account_tags


class OrganizationTree:
    """
    Roots, OUs and accounts of the organization, read lazily on first use with ListRoots,
    ListOrganizationalUnitsForParent and ListAccountsForParent (paginated) and cached for the
    rest of the run. Used by the declarative processor to find the accounts under a target and
    the chain root -> OUs -> account along which policies are inherited.
    IAM resource types of these calls:
    https://docs.aws.amazon.com/service-authorization/latest/reference/list_organizations.html
    """

    def __init__(self, org, logger):
        self._org = org
        self._logger = logger
        self._children = None
        self._parent = None

    def _walk(self):
        if self._children is not None:
            return
        self._logger.info("Reading the organization tree (OUs and accounts under every root)")
        client = self._org.client
        children = {}
        parent = {}
        pending = list(self._org.root_ids())
        while pending:
            node_id = pending.pop(0)
            ou_ids = []
            paginator = client.get_paginator("list_organizational_units_for_parent")
            for page in paginator.paginate(ParentId=node_id):
                ou_ids.extend(ou["Id"] for ou in page["OrganizationalUnits"])
            account_ids = []
            paginator = client.get_paginator("list_accounts_for_parent")
            for page in paginator.paginate(ParentId=node_id):
                account_ids.extend(account["Id"] for account in page["Accounts"])
            children[node_id] = {"ous": ou_ids, "accounts": account_ids}
            for child_id in ou_ids + account_ids:
                parent[child_id] = node_id
            pending.extend(ou_ids)
        self._children = children
        self._parent = parent
        self._logger.info(
            f"Organization tree read: {len(children)} roots and OUs, "
            f"{sum(len(node['accounts']) for node in children.values())} accounts"
        )

    def accounts_under(self, node_id):
        """
        IDs of every account below a root or OU (recursively), in tree order
        """
        self._walk()
        if node_id not in self._children:
            fail(self._logger, f"{node_id} is not a root or OU of this organization")
        accounts = []
        pending = [node_id]
        while pending:
            current = pending.pop(0)
            accounts.extend(self._children[current]["accounts"])
            pending.extend(self._children[current]["ous"])
        return accounts

    def chain(self, account_id):
        """
        [root_id, ou_id, ..., account_id] from the root down to the account
        """
        self._walk()
        if account_id not in self._parent:
            fail(self._logger, f"Account {account_id} was not found under any root of this organization")
        chain = [account_id]
        while chain[0] in self._parent:
            chain.insert(0, self._parent[chain[0]])
        return chain


def resolve_targets(statement, environments, org, logger):
    """
    Return the list of target IDs (account, OU or root IDs) of a manifest statement.
    Every ID is validated against its Target.Type and checked in the organization.
    """
    target_type = statement["Target"]["Type"]
    target_id = statement["Target"]["ID"]
    logger.info(f"Target type is {target_type}")

    if target_type in ("Account", "OU", "Root"):
        resolved_id = split_named_id(target_id, logger)
        validate_target_format(target_type, resolved_id, logger)
        org.assert_target_exists(target_type, resolved_id)
        return [resolved_id]

    if target_type == "Environment":
        targets = []
        for environment in environments:
            if environment["ID"] == target_id:
                logger.info(f'Environment ID found: {environment["ID"]}')
                targets = environment["Target"].copy()

        if targets == []:
            fail(
                logger,
                f"Environment ID not found for SID {statement['SID']}: {target_id}",
            )

        logger.info(
            f"The environment {target_type} has the following targets: {targets}"
        )
        resolved_ids = []
        for each_target in targets:
            resolved_id = split_named_id(each_target, logger)
            entry_type = infer_target_type(resolved_id, logger)
            validate_target_format(entry_type, resolved_id, logger)
            org.assert_target_exists(entry_type, resolved_id)
            resolved_ids.append(resolved_id)
        return resolved_ids

    if target_type == "Tag":
        if ":" not in target_id:
            fail(logger, f"Tag target '{target_id}' must use the key:value form")
        tag_key, tag_value = target_id.split(":", 1)
        if tag_key == "" or tag_value == "":
            fail(logger, f"Tag target '{target_id}' must have a non-empty key and value")
        matching_accounts = [
            account_id
            for account_id, tags in org.account_tags().items()
            if tags.get(tag_key) == tag_value
        ]
        if not matching_accounts:
            fail(logger, f"Tag target {tag_key}:{tag_value} resolved to zero accounts")
        logger.info(
            f"The tag {tag_key}:{tag_value} has the following accounts: {matching_accounts}"
        )
        return matching_accounts

    fail(logger, "Invalid Target Type: " + str(target_type))
