# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""
Pure functions that merge authored declarative policies into an effective policy, following
the inheritance operators of AWS Organizations management policies:
https://docs.aws.amazon.com/organizations/latest/userguide/policy-operators.html
https://docs.aws.amazon.com/organizations/latest/userguide/inheritance-examples.html

merge_policies() receives the policies attached along the path from the organization root down
to an account, one list of documents per level, and returns the effective document in the form
returned by DescribeEffectivePolicy (operator wrappers resolved, so {"@@assign": "X"} becomes
"X") together with the operations it had to ignore.

Rules implemented:
- A node that contains any "@@" key is a value node. @@assign replaces the inherited value
  (scalar or list), @@append adds the listed values to the inherited list (or starts one),
  @@remove deletes the listed values from the inherited list. Objects without operators merge
  recursively.
- @@operators_allowed_for_child_policies restricts the operators that the levels below may use
  at that path: @@all (the default) allows everything, @@none blocks everything and a list allows
  only the listed operators. A child policy can only narrow an inherited restriction, and the
  restrictions declared by several documents at the same level intersect (example 5). An
  operation that a parent policy does not allow is ignored and reported.
- Documents attached at the same level are evaluated in order: the first document that assigns
  a value at a path wins over later @@assign operations at the same level (example 6), while
  @@append and @@remove from every document apply in order.

Caveat for the pipeline simulation: this module orders same-level documents as they appear in
the manifest, while AWS Organizations evaluates them in the order in which they were attached
to the entity (inheritance-examples.html, example 6). Policies attached outside the pipeline
are not part of the input, so they are not merged into the simulated result.
"""

import copy

VALUE_OPERATORS = ("@@assign", "@@append", "@@remove")
CHILD_CONTROL_OPERATOR = "@@operators_allowed_for_child_policies"
ALL_OPERATORS = frozenset(VALUE_OPERATORS)


def _is_value_node(node):
    return isinstance(node, dict) and any(key.startswith("@@") for key in node)


def _path_text(path):
    return ".".join(path) if path else "<root>"


class _MergeState:
    """
    Mutable state shared by one merge_policies() call
    """

    def __init__(self):
        self.effective = {}
        # path -> operators that the levels below may use at this path (absent = all)
        self.allowed = {}
        self.ignored = []
        # state of the level being processed
        self.level_index = 0
        self.document_index = 0
        self.assigned_at_level = set()
        self.declared_at_level = {}

    def allowed_for(self, path):
        return self.allowed.get(path, ALL_OPERATORS)

    def ignore(self, path, operator, reason):
        self.ignored.append(
            {
                "level": self.level_index,
                "document": self.document_index,
                "path": _path_text(path),
                "operator": operator,
                "reason": reason,
                "message": (
                    f"level {self.level_index} document {self.document_index}: "
                    f"{operator or 'value'} at {_path_text(path)} ignored, {reason}"
                ),
            }
        )

    def declare(self, path, allowed_values):
        if not isinstance(allowed_values, list):
            self.ignore(path, CHILD_CONTROL_OPERATOR, "operand must be a list")
            return
        allowed = set()
        for value in allowed_values:
            if value == "@@all":
                allowed |= ALL_OPERATORS
            elif value == "@@none":
                pass
            elif value in ALL_OPERATORS:
                allowed.add(value)
            else:
                self.ignore(path, CHILD_CONTROL_OPERATOR, f"unknown operator {value!r}")
        previous = self.declared_at_level.get(path)
        self.declared_at_level[path] = allowed if previous is None else previous & allowed

    def start_level(self, level_index):
        self.level_index = level_index
        self.assigned_at_level = set()
        self.declared_at_level = {}

    def finish_level(self):
        # Restrictions declared at this level apply to every level below and can only narrow
        for path, declared in self.declared_at_level.items():
            self.allowed[path] = self.allowed_for(path) & declared


def _apply_value(node, parent, key, path, state):
    for extra_key in [item for item in node if not item.startswith("@@")]:
        state.ignore(
            path + (extra_key,),
            None,
            "found inside an operator object; move it next to the attribute that holds the operators",
        )
    for unknown in [item for item in node if item.startswith("@@") and item not in VALUE_OPERATORS + (CHILD_CONTROL_OPERATOR,)]:
        state.ignore(path, unknown, "unknown inheritance operator")

    if CHILD_CONTROL_OPERATOR in node:
        state.declare(path, node[CHILD_CONTROL_OPERATOR])

    allowed = state.allowed_for(path)
    for operator in VALUE_OPERATORS:
        if operator not in node:
            continue
        if operator not in allowed:
            allowed_text = ", ".join(sorted(allowed)) if allowed else "none"
            state.ignore(
                path,
                operator,
                f"a parent policy only allows these operators here: {allowed_text}",
            )
            continue
        operand = node[operator]
        if operator == "@@assign":
            if path in state.assigned_at_level:
                state.ignore(
                    path,
                    operator,
                    "the value was already assigned by an earlier policy at the same level "
                    "(AWS evaluates same-level policies in attachment order)",
                )
                continue
            parent[key] = copy.deepcopy(operand)
            state.assigned_at_level.add(path)
        elif operator == "@@append":
            if not isinstance(operand, list):
                state.ignore(path, operator, "operand must be a list")
                continue
            current = parent.get(key)
            if current is None:
                current = []
                parent[key] = current
            elif not isinstance(current, list):
                state.ignore(path, operator, "the inherited value is not a list")
                continue
            for value in operand:
                if value not in current:
                    current.append(copy.deepcopy(value))
        else:  # @@remove
            if not isinstance(operand, list):
                state.ignore(path, operator, "operand must be a list")
                continue
            current = parent.get(key)
            if isinstance(current, list):
                parent[key] = [value for value in current if value not in operand]
            # Nothing inherited: there is nothing to remove


def _apply_node(node, parent, key, path, state):
    if not isinstance(node, dict):
        state.ignore(path, None, "a setting must be written as an object of inheritance operators")
        return
    if _is_value_node(node):
        _apply_value(node, parent, key, path, state)
        return

    existed = key in parent
    target = parent.get(key)
    if not isinstance(target, dict):
        if existed:
            state.ignore(path, None, "the inherited value is not an object")
            return
        target = {}
        parent[key] = target
    for child_key, child_node in node.items():
        _apply_node(child_node, target, child_key, path + (child_key,), state)
    if not existed and target == {}:
        # Nothing was set below this path (for example an @@remove with nothing inherited)
        del parent[key]


def _levels(documents):
    """
    Accept a list of levels (lists of documents) and, for convenience, single documents in
    place of one-document levels
    """
    levels = []
    for item in documents:
        if isinstance(item, dict):
            levels.append([item])
        else:
            levels.append(list(item))
    return levels


def merge_policies(documents):
    """
    Merge the authored policies attached from the organization root down to an account.

    documents: list ordered from the root to the account; each item is the list of documents
    attached at that level in evaluation order (a single document may be given instead of a
    one-document list). Returns (effective_document, ignored_operations) where every ignored
    operation is a dict with level, document, path, operator, reason and message.
    """
    state = _MergeState()
    wrapper = {"root": state.effective}
    for level_index, level in enumerate(_levels(documents)):
        state.start_level(level_index)
        for document_index, document in enumerate(level):
            state.document_index = document_index
            if not isinstance(document, dict):
                state.ignore((), None, "a policy document must be a JSON object")
                continue
            for key, node in document.items():
                _apply_node(node, wrapper["root"], key, (key,), state)
        state.finish_level()
    return wrapper["root"], state.ignored


def effective_form(document):
    """
    Return the effective form of a single authored document: operator wrappers are resolved,
    so {"@@assign": "X"} becomes "X" and {"@@append": [...]} becomes the list
    """
    effective, _ = merge_policies([[document]])
    return effective
