#!/usr/bin/env python3
"""Find likely secret-bearing state fields while emitting metadata only."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
from typing import Any, Iterable


SECRET_KEY = re.compile(
    r"(?:password|secret|token|api[_-]?key|private[_-]?key|credential|auth|cert|connection[_-]?string)",
    re.IGNORECASE,
)
REFERENCE_KEY = re.compile(r"(?:_id|_arn|_name|_version)$", re.IGNORECASE)
WRITE_ONLY_METADATA_KEY = re.compile(r"(?:_wo_version$|^has_.*_wo$)", re.IGNORECASE)
SENSITIVE_RESOURCE_ATTRIBUTES = {
    "random_password": {"bcrypt_hash", "result"},
    "random_string": {"result"},
    "aws_secretsmanager_secret_version": {"secret_binary", "secret_string", "secret_string_wo"},
    "azurerm_key_vault_secret": {"value", "value_wo"},
}

AZURE_PERMISSION_VALUES = {
    "Backup", "Create", "Decrypt", "Delete", "Encrypt", "Get", "GetIssuers",
    "GetRotationPolicy", "Import", "List", "ListIssuers", "ManageContacts",
    "ManageIssuers", "Purge", "Recover", "Release", "Restore", "Rotate", "Set",
    "SetIssuers", "SetRotationPolicy", "Sign", "UnwrapKey", "Update", "Verify", "WrapKey",
}


def authorization_metadata(resource_type: str, path: tuple[str, ...], value: Any) -> bool:
    """Recognize actual Key Vault authorization settings, not arbitrary name suffixes."""
    if resource_type not in {"azurerm_key_vault", "azurerm_key_vault_access_policy"}:
        return False
    if len(path) == 1 and path[0] in {"enable_rbac_authorization", "rbac_authorization_enabled"}:
        return isinstance(value, bool)
    permission_field = path[-1] in {"key_permissions", "secret_permissions", "certificate_permissions"}
    expected_path = (resource_type == "azurerm_key_vault_access_policy" and len(path) == 1) or (
        resource_type == "azurerm_key_vault" and len(path) == 3 and path[0] == "access_policy" and path[1].isdigit()
    )
    return permission_field and expected_path and isinstance(value, list) and all(
        isinstance(item, str) and item in AZURE_PERMISSION_VALUES for item in value
    )


def populated(value: Any) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, dict, tuple, set)):
        return bool(value)
    return True


def walk_attributes(value: Any, prefix: tuple[str, ...] = ()) -> Iterable[tuple[tuple[str, ...], Any]]:
    if isinstance(value, dict):
        for key, child in value.items():
            path = prefix + (str(key),)
            yield path, child
            yield from walk_attributes(child, path)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from walk_attributes(child, prefix + (str(index),))


def scan_state(state: dict[str, Any]) -> list[str]:
    findings: set[str] = set()
    if not isinstance(state, dict):
        raise ValueError("state root must be an object")

    resources = state.get("resources", [])
    if not isinstance(resources, list):
        raise ValueError("resources must be a list")

    # A count-zero resource may coexist with populated resources or outputs.
    has_attributes = False
    for resource_index, resource in enumerate(resources):
        if not isinstance(resource, dict):
            raise ValueError("resource entries must be objects")
        resource_type = resource.get("type")
        if not isinstance(resource_type, str) or not resource_type.strip() or resource_type != resource_type.strip():
            raise ValueError("invalid resource type")
        instances = resource.get("instances")
        if not isinstance(instances, list):
            raise ValueError("resource instances must be a list")

        for instance_index, instance in enumerate(instances):
            if not isinstance(instance, dict):
                raise ValueError("resource instance must be an object")
            attributes = instance.get("attributes")
            if not isinstance(attributes, dict) or not attributes:
                raise ValueError("resource attributes must be a nonempty object")
            has_attributes = True

            for path, value in walk_attributes(attributes):
                if not path or not populated(value):
                    continue
                key = path[-1]
                exact_sensitive = key in SENSITIVE_RESOURCE_ATTRIBUTES.get(resource_type, set())
                suspicious_name = (
                    bool(SECRET_KEY.search(key))
                    and not REFERENCE_KEY.search(key)
                    and not WRITE_ONLY_METADATA_KEY.search(key)
                    and not authorization_metadata(resource_type, path, value)
                )
                if exact_sensitive or suspicious_name:
                    reason = (
                        "known secret-bearing attribute is populated"
                        if exact_sensitive
                        else "secret-like attribute is populated"
                    )
                    findings.add(
                        f"resources[{resource_index}].instances[{instance_index}]: {reason}"
                    )

    outputs = state.get("outputs", {})
    if not isinstance(outputs, dict):
        raise ValueError("outputs must be an object")
    if not has_attributes and not outputs:
        raise ValueError("no attributes or outputs to inspect")
    for output_index, (name, output) in enumerate(outputs.items()):
        if not isinstance(output, dict) or "value" not in output:
            raise ValueError("output entries must be objects with a value field")
        if "sensitive" in output and not isinstance(output["sensitive"], bool):
            raise ValueError("output sensitivity must be a boolean")
        value = output["value"]
        if not populated(value):
            continue
        suspicious_name = bool(SECRET_KEY.search(str(name))) and not REFERENCE_KEY.search(str(name))
        suspicious_nested = any(
            populated(child) and SECRET_KEY.search(path[-1])
            and not REFERENCE_KEY.search(path[-1])
            and not WRITE_ONLY_METADATA_KEY.search(path[-1])
            for path, child in walk_attributes(value)
        )
        if output.get("sensitive") is True or suspicious_name or suspicious_nested:
            findings.add(f"outputs entry [{output_index}]: persisted sensitive value is present")

    return sorted(findings)


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # Never let a later duplicate silently replace an earlier field.
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def reject_constant(_: str) -> None:
    raise ValueError("invalid JSON number")


def load_state(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
        state = json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise ValueError("state could not be read as JSON") from None
    if not isinstance(state, dict):
        raise ValueError("state root must be an object")
    return state


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("ERROR: scanner requires exactly one state file", file=sys.stderr)
        return 2

    try:
        state = load_state(Path(argv[1]))
        findings = scan_state(state)
    except (ValueError, RecursionError):
        # Do not echo parser input or exception text; malformed state may itself
        # contain a secret value.
        print("ERROR: Terraform state is unreadable, malformed or empty", file=sys.stderr)
        return 2

    if findings:
        print("FAIL: likely secret-bearing fields are persisted in Terraform state")
        print("Only field locations are shown; values are intentionally redacted.")
        for finding in findings:
            print(f"- {finding}")
        return 1

    print("PASS: no likely secret-bearing values were found in Terraform state")
    print("Treat the state as sensitive even when this heuristic scan passes.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
