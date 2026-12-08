# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""
Offline stand-in for boto3 driven by a JSON scenario file.

Put this directory first on PYTHONPATH and point AWS_STUB_SCENARIO at a JSON file with
any of these keys (every key is optional):

  accounts          list of account IDs (or account dicts with Id, Name, Email, Status)
  tags              {account_id: {key: value}} returned by list_tags_for_resource
  tags_error        when true, list_tags_for_resource raises TooManyRequestsException
  extra_accounts    account IDs that describe_account knows but list_accounts omits
  ous               list of OU IDs that describe_organizational_unit knows
  roots             list of roots ({Id, Arn, Name, PolicyTypes: [{Type, Status}]}) for list_roots
  tree              {parent_id: {"ous": [...], "accounts": [...]}} for the *_for_parent paginators
  effective         {policy_type: {account_id: policy document or JSON string}} for describe_effective_policy
                    (a string "__raise__<Code>" makes the call raise a ClientError with that code)
  findings          list of Access Analyzer findings returned by validate_policy
  bedrock_response_file   text file streamed back by bedrock-runtime converse_stream
  bedrock_sequence        list of {"text": ..., "stop_reason": ...} returned by successive converse_stream
                          calls (needs bedrock_counter_file, a path used to count the calls)
  prompt_capture_file     file to which converse_stream writes the text of the request messages
  sns_capture_file        file to which sns publish appends every call as a JSON line

When AWS_STUB_CALL_LOG names a file, every API call is appended to it as a JSON line, so
tests can assert which calls were made. Unknown services or operations raise an error.
"""

import datetime
import json
import os

from botocore.exceptions import ClientError

__version__ = "0.0.0-stub"

DEFAULT_SCENARIO = {
    "accounts": ["111111111111", "222222222222", "333333333333"],
    "tags": {
        "111111111111": {"type": "core"},
        "222222222222": {"type": "workload"},
        "333333333333": {"type": "core"},
    },
    "extra_accounts": [],
    "ous": [],
    "roots": [
        {
            "Id": "r-1xxx",
            "Arn": "arn:aws:organizations::111111111111:root/o-abcdefghij/r-1xxx",
            "Name": "Root",
            "PolicyTypes": [
                {"Type": "SERVICE_CONTROL_POLICY", "Status": "ENABLED"},
                {"Type": "RESOURCE_CONTROL_POLICY", "Status": "ENABLED"},
            ],
        }
    ],
    "tree": {},
    "effective": {},
    "findings": [],
}

ORG_ARN_PREFIX = "arn:aws:organizations::111111111111"
ORG_ID = "o-abcdefghij"
PAGE_SIZE = 2
TIMESTAMP = datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc)


def _load_scenario():
    path = os.environ.get("AWS_STUB_SCENARIO")
    if not path:
        return json.loads(json.dumps(DEFAULT_SCENARIO))
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _error(code, message, operation_name):
    return ClientError({"Error": {"Code": code, "Message": message}}, operation_name)


def _record(service, operation, kwargs):
    path = os.environ.get("AWS_STUB_CALL_LOG")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(
                json.dumps(
                    {"service": service, "operation": operation, "kwargs": kwargs},
                    default=str,
                )
                + "\n"
            )


def _pages(key, items):
    pages = [
        {key: items[index : index + PAGE_SIZE]}
        for index in range(0, len(items), PAGE_SIZE)
    ]
    return pages or [{key: []}]


def _account_record(entry):
    if isinstance(entry, str):
        entry = {"Id": entry}
    account_id = entry["Id"]
    record = {
        "Id": account_id,
        "Arn": f"{ORG_ARN_PREFIX}:account/{ORG_ID}/{account_id}",
        "Email": f"account-{account_id}@example.com",
        "Name": f"account-{account_id}",
        "Status": "ACTIVE",
        "JoinedMethod": "CREATED",
        "JoinedTimestamp": TIMESTAMP,
    }
    record.update(entry)
    return record


def _ou_record(entry):
    if isinstance(entry, str):
        entry = {"Id": entry}
    record = {
        "Id": entry["Id"],
        "Arn": f"{ORG_ARN_PREFIX}:ou/{ORG_ID}/{entry['Id']}",
        "Name": f"ou-{entry['Id']}",
    }
    record.update(entry)
    return record


def _root_record(entry):
    if isinstance(entry, str):
        entry = {"Id": entry}
    record = {
        "Id": entry["Id"],
        "Arn": f"{ORG_ARN_PREFIX}:root/{ORG_ID}/{entry['Id']}",
        "Name": "Root",
        "PolicyTypes": [],
    }
    record.update(entry)
    return record


class _Paginator:
    def __init__(self, pages_function):
        self._pages_function = pages_function

    def paginate(self, **kwargs):
        return self._pages_function(**kwargs)


class _BaseClient:
    service_name = ""

    def __init__(self, scenario):
        self._scenario = scenario

    def get_paginator(self, operation_name):
        method = getattr(self, "_paginate_" + operation_name, None)
        if method is None:
            raise ValueError(
                f"boto3 stub: no paginator for {self.service_name}.{operation_name}"
            )
        return _Paginator(method)

    def __getattr__(self, name):
        raise AttributeError(
            f"boto3 stub: the {self.service_name} client has no operation {name}"
        )


class _Organizations(_BaseClient):
    service_name = "organizations"

    def _accounts(self):
        return [_account_record(entry) for entry in self._scenario.get("accounts", [])]

    def _known_account_ids(self):
        ids = {account["Id"] for account in self._accounts()}
        ids.update(self._scenario.get("extra_accounts", []))
        return ids

    def _known_parent_ids(self):
        ids = set(self._scenario.get("ous", []))
        ids.update(_root_record(root)["Id"] for root in self._scenario.get("roots", []))
        ids.update(self._scenario.get("tree", {}).keys())
        return ids

    def _paginate_list_accounts(self, **kwargs):
        _record(self.service_name, "ListAccounts", kwargs)
        return _pages("Accounts", self._accounts())

    def list_accounts(self, **kwargs):
        _record(self.service_name, "ListAccounts", kwargs)
        return {"Accounts": self._accounts()}

    def list_tags_for_resource(self, **kwargs):
        _record(self.service_name, "ListTagsForResource", kwargs)
        if self._scenario.get("tags_error"):
            raise _error("TooManyRequestsException", "Rate exceeded", "ListTagsForResource")
        tags = self._scenario.get("tags", {}).get(kwargs["ResourceId"], {})
        if isinstance(tags, dict):
            tags = [{"Key": key, "Value": value} for key, value in tags.items()]
        return {"Tags": tags}

    def describe_account(self, **kwargs):
        _record(self.service_name, "DescribeAccount", kwargs)
        account_id = kwargs["AccountId"]
        if account_id not in self._known_account_ids():
            raise _error(
                "AccountNotFoundException",
                f"You specified an account that doesn't exist: {account_id}",
                "DescribeAccount",
            )
        return {"Account": _account_record(account_id)}

    def describe_organizational_unit(self, **kwargs):
        _record(self.service_name, "DescribeOrganizationalUnit", kwargs)
        ou_id = kwargs["OrganizationalUnitId"]
        if ou_id not in self._scenario.get("ous", []):
            raise _error(
                "OrganizationalUnitNotFoundException",
                f"You specified an organizational unit that doesn't exist: {ou_id}",
                "DescribeOrganizationalUnit",
            )
        return {"OrganizationalUnit": _ou_record(ou_id)}

    def list_roots(self, **kwargs):
        _record(self.service_name, "ListRoots", kwargs)
        return {"Roots": [_root_record(root) for root in self._scenario.get("roots", [])]}

    def _paginate_list_roots(self, **kwargs):
        return [self.list_roots(**kwargs)]

    def _children(self, parent_id, kind, operation_name):
        if parent_id not in self._known_parent_ids():
            raise _error(
                "ParentNotFoundException",
                f"You specified a parent that doesn't exist: {parent_id}",
                operation_name,
            )
        return self._scenario.get("tree", {}).get(parent_id, {}).get(kind, [])

    def _paginate_list_organizational_units_for_parent(self, **kwargs):
        _record(self.service_name, "ListOrganizationalUnitsForParent", kwargs)
        children = self._children(
            kwargs["ParentId"], "ous", "ListOrganizationalUnitsForParent"
        )
        return _pages("OrganizationalUnits", [_ou_record(child) for child in children])

    def _paginate_list_accounts_for_parent(self, **kwargs):
        _record(self.service_name, "ListAccountsForParent", kwargs)
        children = self._children(kwargs["ParentId"], "accounts", "ListAccountsForParent")
        return _pages("Accounts", [_account_record(child) for child in children])

    def describe_effective_policy(self, **kwargs):
        _record(self.service_name, "DescribeEffectivePolicy", kwargs)
        policy_type = kwargs["PolicyType"]
        target_id = kwargs.get("TargetId")
        policies = self._scenario.get("effective", {}).get(policy_type, {})
        if target_id not in policies:
            raise _error(
                "EffectivePolicyNotFoundException",
                f"No effective policy of type {policy_type} for {target_id}",
                "DescribeEffectivePolicy",
            )
        content = policies[target_id]
        if isinstance(content, str) and content.startswith("__raise__"):
            code = content[len("__raise__"):]
            raise _error(code, f"{code} raised by the stub scenario", "DescribeEffectivePolicy")
        if not isinstance(content, str):
            content = json.dumps(content)
        return {
            "EffectivePolicy": {
                "PolicyContent": content,
                "LastUpdatedTimestamp": TIMESTAMP,
                "TargetId": target_id,
                "PolicyType": policy_type,
            }
        }


class _AccessAnalyzer(_BaseClient):
    service_name = "accessanalyzer"

    def _paginate_validate_policy(self, **kwargs):
        _record(self.service_name, "ValidatePolicy", kwargs)
        return [{"findings": self._scenario.get("findings", [])}]

    def check_no_new_access(self, **kwargs):
        _record(self.service_name, "CheckNoNewAccess", kwargs)
        return {"result": "PASS", "message": "same"}


class _BedrockRuntime(_BaseClient):
    service_name = "bedrock-runtime"

    def converse_stream(self, **kwargs):
        _record(self.service_name, "ConverseStream", kwargs)
        capture_path = self._scenario.get("prompt_capture_file")
        if capture_path:
            with open(capture_path, "w", encoding="utf-8") as handle:
                for message in kwargs.get("messages", []):
                    for block in message.get("content", []):
                        handle.write(block.get("text", ""))
        stop_reason = "end_turn"
        sequence = self._scenario.get("bedrock_sequence")
        if sequence:
            counter = self._scenario["bedrock_counter_file"]
            calls = 0
            if os.path.exists(counter):
                with open(counter, "r", encoding="utf-8") as handle:
                    calls = int(handle.read() or 0)
            with open(counter, "w", encoding="utf-8") as handle:
                handle.write(str(calls + 1))
            step = sequence[min(calls, len(sequence) - 1)]
            text = step.get("text", "")
            stop_reason = step.get("stop_reason", "end_turn")
        else:
            path = self._scenario.get("bedrock_response_file")
            if not path:
                raise ValueError("boto3 stub: the scenario has no bedrock_response_file")
            with open(path, "r", encoding="utf-8") as handle:
                text = handle.read()
        chunk_size = 200
        events = [
            {
                "contentBlockDelta": {
                    "contentBlockIndex": 0,
                    "delta": {"text": text[index : index + chunk_size]},
                }
            }
            for index in range(0, len(text), chunk_size)
        ]
        events.append({"messageStop": {"stopReason": stop_reason}})
        return {"stream": events}


class _Sns(_BaseClient):
    service_name = "sns"

    def publish(self, **kwargs):
        _record(self.service_name, "Publish", kwargs)
        path = self._scenario.get("sns_capture_file")
        if not path:
            raise ValueError("boto3 stub: the scenario has no sns_capture_file")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(kwargs) + "\n")
        return {"MessageId": "stub"}


_SERVICES = {
    "organizations": _Organizations,
    "accessanalyzer": _AccessAnalyzer,
    "bedrock-runtime": _BedrockRuntime,
    "sns": _Sns,
}


def client(service_name, **kwargs):
    try:
        client_class = _SERVICES[service_name]
    except KeyError:
        raise ValueError(f"boto3 stub: unsupported service {service_name}") from None
    return client_class(_load_scenario())
