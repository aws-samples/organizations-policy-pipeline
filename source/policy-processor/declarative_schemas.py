# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""
Registry and document validation for the declarative policy types managed by the pipeline.

SERVICES maps the service key used in sample-repository/declarative-management/<service>-policies
to the AWS Organizations policy type, the top-level key of the policy document and a schema tree
built from the policy syntax pages of the AWS Organizations user guide (doc_url of each entry).

The schema describes the authored form of a policy: every leaf is an operator object such as
{"@@assign": "enabled"}. validate_document() returns the list of problems found (empty when the
document is valid) so the processor can report them all at once.
"""

import re

# Inheritance operators accepted in a leaf of an authored policy:
# https://docs.aws.amazon.com/organizations/latest/userguide/policy-operators.html
VALUE_OPERATORS = ("@@assign", "@@append", "@@remove")
CHILD_CONTROL_OPERATOR = "@@operators_allowed_for_child_policies"
OPERATOR_KEYS = VALUE_OPERATORS + (CHILD_CONTROL_OPERATOR,)
CHILD_CONTROL_VALUES = ("@@all", "@@none") + VALUE_OPERATORS

# Maximum size of a policy document. The quotas table lists "Declarative policies: 10,000
# characters" and "Security Hub policies: 10,000 characters" and has no separate row for the
# Bedrock, GuardDuty, Inspector, S3 or Security Hub CSPM types, so the processor logs the size
# of every declarative policy against this figure:
# https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html#min-max-values
SIZE_LIMIT_CHARACTERS = 10000

# Terraform support for SECURITYHUB_CSPM_POLICY (decision 4 of the implementation plan). The
# provider validates aws_organizations_policy.type against the policy type enum of the vendored
# aws-sdk-go-v2/service/organizations module:
# https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/internal/service/organizations/policy.go
# https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/go.mod
# https://github.com/aws/aws-sdk-go-v2/blob/service/organizations/v1.63.0/service/organizations/CHANGELOG.md
TERRAFORM_PROVIDER_NOTICE = (
    "securityhub-cspm is enabled: Terraform AWS provider support for SECURITYHUB_CSPM_POLICY "
    "requires a provider release vendoring aws-sdk-go-v2/service/organizations >= v1.63.0; "
    "v6.75.0 pins v1.62.2 and rejects this policy type at plan time. The ~> 6.0 constraint picks "
    "the newest 6.x release at terraform init, so no code change is needed once such a release exists."
)

REGION_PATTERN = r"^[a-z]{2}(-gov)?-[a-z]+-\d+$"
REGION_OR_ALL_SUPPORTED_PATTERN = r"^(ALL_SUPPORTED|[a-z]{2}(-gov)?-[a-z]+-\d+)$"
DEFAULT_OR_REGION_PATTERN = r"^(default|[a-z]{2}(-gov)?-[a-z]+-\d+)$"
BEDROCK_CONFIG_PATTERN = r"^config_\d+$"
# Guardrail ARN followed by ":<version>" (the version cannot be DRAFT)
BEDROCK_GUARDRAIL_PATTERN = r"^arn:aws:bedrock:[a-z0-9-]+:\d{12}:guardrail/[A-Za-z0-9]+:\d+$"

ENABLED_DISABLED = ("enabled", "disabled")
NO_PREFERENCE_ENABLED_DISABLED = ("no_preference", "enabled", "disabled")


class Object:
    """
    A JSON object with a fixed set of child attributes
    """

    def __init__(self, children, required=(), allow_unknown=False):
        self.children = children
        self.required = tuple(required)
        self.allow_unknown = allow_unknown


class Wildcard:
    """
    A JSON object whose keys must match a pattern (Region names, config_<n>) and whose values
    all follow the same child schema
    """

    def __init__(self, pattern, child, description):
        self.pattern = pattern
        self.child = child
        self.description = description


class Leaf:
    """
    A policy setting. In the authored form the value is an object of inheritance operators;
    kind describes the operand of @@assign (and the items of @@append/@@remove for lists):
    enum, string, int_or_str_int, list, list_enum or any (accepted without deep validation).
    """

    LIST_KINDS = ("list", "list_enum")
    KINDS = ("enum", "string", "int_or_str_int", "any") + LIST_KINDS

    def __init__(self, kind, values=None, minimum=None, maximum=None, pattern=None):
        if kind not in self.KINDS:
            raise ValueError(f"unknown leaf kind {kind}")
        self.kind = kind
        self.values = tuple(values) if values else None
        self.minimum = minimum
        self.maximum = maximum
        self.pattern = pattern


class Service:
    def __init__(self, policy_type, folder, manifest, root_key, doc_url, schema, rules=()):
        self.policy_type = policy_type
        self.folder = folder
        self.manifest = manifest
        self.root_key = root_key
        self.doc_url = doc_url
        self.schema = schema
        self.rules = tuple(rules)


def _status_block():
    return Object({"status": Leaf("enum", ENABLED_DISABLED)}, required=("status",))


def _region_lists():
    return {
        "enable_in_regions": Leaf("list", pattern=REGION_OR_ALL_SUPPORTED_PATTERN),
        "disable_in_regions": Leaf("list", pattern=REGION_OR_ALL_SUPPORTED_PATTERN),
    }


REGION_LIST_KEYS = ("enable_in_regions", "disable_in_regions")

# EC2: https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_ec2_syntax.html
EC2_SCHEMA = Object(
    {
        "exception_message": Leaf("string"),
        "vpc_block_public_access": Object(
            {
                "internet_gateway_block": Object(
                    {
                        "mode": Leaf("enum", ("off", "block_ingress", "block_bidirectional")),
                        "exclusions_allowed": Leaf("enum", ENABLED_DISABLED),
                    }
                )
            }
        ),
        "serial_console_access": Object({"status": Leaf("enum", ENABLED_DISABLED)}),
        "image_block_public_access": Object(
            {"state": Leaf("enum", ("unblocked", "block_new_sharing"))}
        ),
        "allowed_images_settings": Object(
            {
                "state": Leaf("enum", ("enabled", "disabled", "audit_mode")),
                # criteria_1..criteria_10 blocks are accepted without deep validation
                "image_criteria": Leaf("any"),
            },
            required=("state",),
        ),
        "instance_metadata_defaults": Object(
            {
                "http_tokens": Leaf("enum", ("no_preference", "required", "optional")),
                # The page's example writes the hop limit as the string "4"; integers are accepted too
                "http_put_response_hop_limit": Leaf("int_or_str_int", minimum=-1, maximum=64),
                "http_endpoint": Leaf("enum", NO_PREFERENCE_ENABLED_DISABLED),
                "instance_metadata_tags": Leaf("enum", NO_PREFERENCE_ENABLED_DISABLED),
                "http_tokens_enforced": Leaf("enum", NO_PREFERENCE_ENABLED_DISABLED),
            }
        ),
        "snapshot_block_public_access": Object(
            {"state": Leaf("enum", ("block_all_sharing", "block_new_sharing", "unblocked"))}
        ),
        "vpc_encryption_control": Object(
            {
                "mode": Leaf("enum", ("unmanaged", "attempt_monitor", "attempt_enforce")),
                "exclusions": Leaf(
                    "list_enum",
                    (
                        "internet_gateway",
                        "nat_gateway",
                        "vpc_lattice",
                        "vpc_peering",
                        "lambda",
                        "egress_only_internet_gateway",
                        "elastic_file_system",
                        "virtual_private_gateway",
                        "global_accelerator",
                        "api_gateway_v2",
                    ),
                ),
            },
            required=("mode",),
        ),
        # natgw, ec2 and pcx blocks are accepted without deep validation
        "networking_flex_cost_allocation": Leaf("any"),
    }
)

# GuardDuty: https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_guardduty_syntax.html
GUARDDUTY_FEATURE_BLOCK = Object(
    {
        "foundational": _status_block(),
        "s3_data_events": _status_block(),
        "eks_audit_logs": _status_block(),
        "ebs_malware_protection": _status_block(),
        "rds_login_events": _status_block(),
        "lambda_network_logs": _status_block(),
        "runtime_monitoring": Object(
            {
                "status": Leaf("enum", ENABLED_DISABLED),
                "additional_configuration": Object(
                    {
                        "eks_addon_management": _status_block(),
                        "ec2_agent_management": _status_block(),
                        "ecs_fargate_agent_management": _status_block(),
                    }
                ),
            },
            required=("status",),
        ),
        "ai_protection": _status_block(),
    }
)
GUARDDUTY_SCHEMA = Object(
    {
        "enablement": Wildcard(
            DEFAULT_OR_REGION_PATTERN, GUARDDUTY_FEATURE_BLOCK, "'default' or a Region name"
        )
    },
    required=("enablement",),
)

# Inspector: https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_inspector_syntax.html
INSPECTOR_SCAN_TYPE = Object(_region_lists(), required=REGION_LIST_KEYS)
INSPECTOR_SCHEMA = Object(
    {
        "enablement": Object(
            {
                "lambda_standard_scanning": Object(
                    dict(_region_lists(), lambda_code_scanning=INSPECTOR_SCAN_TYPE),
                    required=REGION_LIST_KEYS,
                ),
                "ec2_scanning": INSPECTOR_SCAN_TYPE,
                "ecr_scanning": INSPECTOR_SCAN_TYPE,
                "code_repository_scanning": INSPECTOR_SCAN_TYPE,
                "ami_scanning": INSPECTOR_SCAN_TYPE,
            }
        )
    },
    required=("enablement",),
)

# S3: https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_s3_syntax.html
S3_SCHEMA = Object(
    {"public_access_block_configuration": Leaf("enum", ("all", "none"))},
    required=("public_access_block_configuration",),
)

# Security Hub: https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_security_hub_syntax.html
SECURITYHUB_SCHEMA = Object(
    dict(
        _region_lists(),
        features=Object(
            {"network_scanning": Object(_region_lists(), required=REGION_LIST_KEYS)}
        ),
    ),
    required=REGION_LIST_KEYS,
)

# Security Hub CSPM: https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_security_hub_cspm_syntax.html
SECURITYHUB_CSPM_BLOCK = Object(
    {
        "enabled_standards": Leaf("list"),
        "controls_configuration": Object(
            {
                "default_control_association_status": Leaf("enum", ("ENABLED", "DISABLED")),
                "enabled_controls": Leaf("list"),
                "disabled_controls": Leaf("list"),
            },
            required=("default_control_association_status",),
        ),
        # {SecurityControlId: {ParameterName: {"@@assign": value}}}, accepted without deep validation
        "custom_control_parameters": Leaf("any"),
    },
    required=("controls_configuration",),
)
SECURITYHUB_CSPM_SCHEMA = Object(
    {
        "cspm_enablement": Object(_region_lists(), required=REGION_LIST_KEYS),
        "cspm_standards_controls": Wildcard(
            DEFAULT_OR_REGION_PATTERN, SECURITYHUB_CSPM_BLOCK, "'default' or a Region name"
        ),
    },
    required=("cspm_enablement", "cspm_standards_controls"),
)

# Bedrock: https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_bedrock_syntax.html
BEDROCK_CONFIG = Object(
    {
        "identifier": Leaf("string", pattern=BEDROCK_GUARDRAIL_PATTERN),
        "selective_content_guarding": Object(
            {
                "system": Leaf("enum", ("comprehensive", "selective")),
                "messages": Leaf("enum", ("comprehensive", "selective")),
            }
        ),
        "model_enforcement": Object(
            {"included_models": Leaf("list"), "excluded_models": Leaf("list")},
            required=("included_models", "excluded_models"),
        ),
    },
    required=("identifier",),
)
BEDROCK_SCHEMA = Object(
    {
        "guardrail_inference": Wildcard(
            REGION_PATTERN,
            Wildcard(BEDROCK_CONFIG_PATTERN, BEDROCK_CONFIG, "config_<n>"),
            "a Region name",
        )
    },
    required=("guardrail_inference",),
)


def _assigned(node, *keys):
    """
    Return the @@assign operand found at node[keys...] or None when absent
    """
    for key in keys:
        if not isinstance(node, dict):
            return None
        node = node.get(key)
    if isinstance(node, dict):
        return node.get("@@assign")
    return None


def _guardduty_rules(root, path):
    """
    At least one block under enablement; in every block foundational must be enabled when any
    other feature of the block is enabled
    """
    errors = []
    enablement = root.get("enablement")
    if not isinstance(enablement, dict):
        return errors
    if not enablement:
        errors.append(
            (f"{path}.enablement", "must contain at least one block ('default' or a Region name)")
        )
    for block_name, block in enablement.items():
        if not isinstance(block, dict):
            continue
        enabled_features = [
            feature
            for feature, config in block.items()
            if feature != "foundational" and _assigned(config, "status") == "enabled"
        ]
        if enabled_features and _assigned(block.get("foundational"), "status") != "enabled":
            errors.append(
                (
                    f"{path}.enablement.{block_name}",
                    "foundational.status must be enabled when "
                    f"{', '.join(enabled_features)} is enabled in the same block",
                )
            )
    return errors


def _securityhub_cspm_rules(root, path):
    """
    cspm_standards_controls needs a default block; enabled_controls is only allowed when
    default_control_association_status is DISABLED and disabled_controls only when ENABLED
    """
    errors = []
    controls = root.get("cspm_standards_controls")
    if not isinstance(controls, dict):
        return errors
    if "default" not in controls:
        errors.append((f"{path}.cspm_standards_controls", "must contain a 'default' block"))
    for block_name, block in controls.items():
        if not isinstance(block, dict):
            continue
        configuration = block.get("controls_configuration")
        if not isinstance(configuration, dict):
            continue
        block_path = f"{path}.cspm_standards_controls.{block_name}.controls_configuration"
        status = _assigned(configuration, "default_control_association_status")
        if status == "ENABLED" and "enabled_controls" in configuration:
            errors.append(
                (
                    f"{block_path}.enabled_controls",
                    "only allowed when default_control_association_status is DISABLED",
                )
            )
        if status == "DISABLED" and "disabled_controls" in configuration:
            errors.append(
                (
                    f"{block_path}.disabled_controls",
                    "only allowed when default_control_association_status is ENABLED",
                )
            )
    return errors


def _bedrock_rules(root, path):
    """
    selective_content_guarding needs system or messages when present
    """
    errors = []
    inference = root.get("guardrail_inference")
    if not isinstance(inference, dict):
        return errors
    for region, configs in inference.items():
        if not isinstance(configs, dict):
            continue
        for config_name, config in configs.items():
            if not isinstance(config, dict):
                continue
            guarding = config.get("selective_content_guarding")
            if isinstance(guarding, dict) and not ("system" in guarding or "messages" in guarding):
                errors.append(
                    (
                        f"{path}.guardrail_inference.{region}.{config_name}.selective_content_guarding",
                        "must contain system or messages",
                    )
                )
    return errors


USER_GUIDE = "https://docs.aws.amazon.com/organizations/latest/userguide/"

SERVICES = {
    "bedrock": Service(
        policy_type="BEDROCK_POLICY",
        folder="bedrock-policies",
        manifest="bedrock-management.json",
        root_key="bedrock",
        doc_url=USER_GUIDE + "orgs_manage_policies_bedrock_syntax.html",
        schema=BEDROCK_SCHEMA,
        rules=(_bedrock_rules,),
    ),
    "ec2": Service(
        policy_type="DECLARATIVE_POLICY_EC2",
        folder="ec2-policies",
        manifest="ec2-management.json",
        root_key="ec2_attributes",
        doc_url=USER_GUIDE + "orgs_manage_policies_ec2_syntax.html",
        schema=EC2_SCHEMA,
    ),
    "guardduty": Service(
        policy_type="GUARDDUTY_POLICY",
        folder="guardduty-policies",
        manifest="guardduty-management.json",
        root_key="guardduty",
        doc_url=USER_GUIDE + "orgs_manage_policies_guardduty_syntax.html",
        schema=GUARDDUTY_SCHEMA,
        rules=(_guardduty_rules,),
    ),
    "inspector": Service(
        policy_type="INSPECTOR_POLICY",
        folder="inspector-policies",
        manifest="inspector-management.json",
        root_key="inspector",
        doc_url=USER_GUIDE + "orgs_manage_policies_inspector_syntax.html",
        schema=INSPECTOR_SCHEMA,
    ),
    "s3": Service(
        policy_type="S3_POLICY",
        folder="s3-policies",
        manifest="s3-management.json",
        root_key="s3_attributes",
        doc_url=USER_GUIDE + "orgs_manage_policies_s3_syntax.html",
        schema=S3_SCHEMA,
    ),
    "securityhub": Service(
        policy_type="SECURITYHUB_POLICY",
        folder="securityhub-policies",
        manifest="securityhub-management.json",
        root_key="securityhub",
        doc_url=USER_GUIDE + "orgs_manage_policies_security_hub_syntax.html",
        schema=SECURITYHUB_SCHEMA,
    ),
    "securityhub-cspm": Service(
        policy_type="SECURITYHUB_CSPM_POLICY",
        folder="securityhub-cspm-policies",
        manifest="securityhub-cspm-management.json",
        root_key="securityhub_cspm",
        doc_url=USER_GUIDE + "orgs_manage_policies_security_hub_cspm_syntax.html",
        schema=SECURITYHUB_CSPM_SCHEMA,
        rules=(_securityhub_cspm_rules,),
    ),
}


class _Validator:
    def __init__(self, doc_url):
        self.doc_url = doc_url
        self.errors = []

    def error(self, path, message):
        self.errors.append(f"{path}: {message} (see {self.doc_url})")

    def walk(self, schema, value, path):
        if isinstance(schema, Object):
            self._walk_object(schema, value, path)
        elif isinstance(schema, Wildcard):
            self._walk_wildcard(schema, value, path)
        else:
            self._walk_leaf(schema, value, path)

    def _walk_object(self, schema, value, path):
        if not isinstance(value, dict):
            self.error(path, "must be a JSON object")
            return
        for key in schema.required:
            if key not in value:
                self.error(path, f"missing required attribute '{key}'")
        for key, child in value.items():
            if key in schema.children:
                self.walk(schema.children[key], child, f"{path}.{key}")
            elif not schema.allow_unknown:
                self.error(path, f"unknown attribute '{key}'")

    def _walk_wildcard(self, schema, value, path):
        if not isinstance(value, dict):
            self.error(path, "must be a JSON object")
            return
        for key, child in value.items():
            if not re.match(schema.pattern, key):
                self.error(path, f"key '{key}' is not {schema.description}")
                continue
            self.walk(schema.child, child, f"{path}.{key}")

    def _walk_leaf(self, leaf, value, path):
        if leaf.kind == "any":
            return
        if not isinstance(value, dict):
            self.error(
                path,
                "must be an object of inheritance operators, for example {\"@@assign\": ...}",
            )
            return
        unknown = [key for key in value if key not in OPERATOR_KEYS]
        for key in unknown:
            self.error(path, f"unknown key '{key}'; allowed keys are {', '.join(OPERATOR_KEYS)}")
        if not any(key in value for key in OPERATOR_KEYS):
            self.error(path, f"must contain at least one of {', '.join(OPERATOR_KEYS)}")

        if "@@assign" in value:
            self._check_operand(leaf, value["@@assign"], f"{path}.@@assign")
        for operator in ("@@append", "@@remove"):
            if operator not in value:
                continue
            if leaf.kind not in Leaf.LIST_KINDS:
                self.error(path, f"{operator} is only valid for list attributes")
                continue
            if not isinstance(value[operator], list):
                self.error(f"{path}.{operator}", "must be a list")
                continue
            self._check_list_items(leaf, value[operator], f"{path}.{operator}")
        if CHILD_CONTROL_OPERATOR in value:
            allowed = value[CHILD_CONTROL_OPERATOR]
            if not isinstance(allowed, list) or not allowed:
                self.error(f"{path}.{CHILD_CONTROL_OPERATOR}", "must be a non-empty list")
            else:
                for item in allowed:
                    if item not in CHILD_CONTROL_VALUES:
                        self.error(
                            f"{path}.{CHILD_CONTROL_OPERATOR}",
                            f"invalid value {item!r}; valid values are {', '.join(CHILD_CONTROL_VALUES)}",
                        )

    def _check_operand(self, leaf, operand, path):
        if leaf.kind == "enum":
            if operand not in leaf.values:
                self.error(path, f"invalid value {operand!r}; valid values are {', '.join(leaf.values)}")
        elif leaf.kind == "string":
            if not isinstance(operand, str):
                self.error(path, "must be a string")
            elif leaf.pattern and not re.match(leaf.pattern, operand):
                self.error(path, f"value {operand!r} does not match {leaf.pattern}")
        elif leaf.kind == "int_or_str_int":
            self._check_integer(leaf, operand, path)
        elif leaf.kind in Leaf.LIST_KINDS:
            if not isinstance(operand, list):
                self.error(path, "must be a list")
            else:
                self._check_list_items(leaf, operand, path)

    def _check_integer(self, leaf, operand, path):
        if isinstance(operand, bool) or not isinstance(operand, (int, str)):
            self.error(path, "must be an integer or a string holding an integer")
            return
        if isinstance(operand, str):
            if not re.match(r"^-?\d+$", operand):
                self.error(path, f"value {operand!r} is not an integer")
                return
            operand = int(operand)
        if (leaf.minimum is not None and operand < leaf.minimum) or (
            leaf.maximum is not None and operand > leaf.maximum
        ):
            self.error(path, f"value {operand} must be between {leaf.minimum} and {leaf.maximum}")

    def _check_list_items(self, leaf, items, path):
        for item in items:
            if not isinstance(item, str):
                self.error(path, f"item {item!r} must be a string")
            elif leaf.kind == "list_enum" and item not in leaf.values:
                self.error(path, f"invalid item {item!r}; valid values are {', '.join(leaf.values)}")
            elif leaf.pattern and not re.match(leaf.pattern, item):
                self.error(path, f"item {item!r} does not match {leaf.pattern}")


def validate_document(service, document):
    """
    Validate the authored policy document of a service and return the list of problems found
    (an empty list means the document is valid). Raises KeyError for an unknown service key.
    """
    settings = SERVICES[service]
    validator = _Validator(settings.doc_url)
    if not isinstance(document, dict):
        validator.error("document", "the policy document must be a JSON object")
        return validator.errors
    if list(document) != [settings.root_key]:
        validator.error(
            "document",
            f"must have exactly one top-level key '{settings.root_key}', found {list(document)}",
        )
        if settings.root_key not in document:
            return validator.errors
    root = document[settings.root_key]
    validator.walk(settings.schema, root, settings.root_key)
    if isinstance(root, dict):
        for rule in settings.rules:
            for rule_path, message in rule(root, settings.root_key):
                validator.error(rule_path, message)
    return validator.errors
