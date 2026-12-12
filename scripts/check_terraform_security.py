#!/usr/bin/env python3
"""Fail if the two secure examples regress to state-persisted secret inputs."""

from __future__ import annotations

from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
SECURE_DIRECTORIES = {
    ROOT / "01-good-write-only": "aws_secretsmanager_secret_version",
    ROOT / "03-azure-write-only": "azurerm_key_vault_secret",
}
WRITE_ONLY = {
    "aws_secretsmanager_secret_version": "secret_string_wo",
    "azurerm_key_vault_secret": "value_wo",
}
HARDCODED_SECRET = re.compile(
    r"(?i)\b(?:password|secret|token|api[_-]?key|private[_-]?key|credential)\s*=\s*\""
)


def without_comments(text: str) -> str:
    """Keep line numbers and block labels. Ignore braces inside quoted values."""
    token = re.compile(r'"(?:\\[^\n]|[^"\\\n])*"|#[^\n]*|//[^\n]*|/\*[\s\S]*?\*/|/\*|"|<<')

    def mask(match: re.Match[str]) -> str:
        value = match.group()
        if value in ('"', "/*", "<<"):
            raise ValueError("unsupported heredoc or unclosed token")
        if value.startswith('"'):
            if re.fullmatch(r'"[A-Za-z0-9_-]+"', value):
                return value
            return '""'
        return re.sub(r"[^\n]", " ", value)

    return token.sub(mask, text)


def resource_blocks(text: str) -> list[tuple[str, int, str]]:
    blocks: list[tuple[str, int, str]] = []
    header = re.compile(r'(?m)^[ \t]*resource\s+"([^"]+)"\s+"[^"]+"\s*\{')
    for match in header.finditer(text):
        depth = 0
        end = match.end()
        for index in range(match.end() - 1, len(text)):
            if text[index] == "{":
                depth += 1
            elif text[index] == "}":
                depth -= 1
                if depth == 0:
                    end = index + 1
                    break
        if depth:
            raise ValueError("unclosed resource block")
        blocks.append((match.group(1), text.count("\n", 0, match.start()) + 1, text[match.start():end]))
    return blocks


def scan_text(text: str) -> list[tuple[int, str]]:
    clean = without_comments(text)
    findings: list[tuple[int, str]] = []

    for match in re.finditer(r'(?m)^\s*resource\s+"random_(?:password|string)"', clean):
        findings.append((clean.count("\n", 0, match.start()) + 1, "persistent random secret resource"))

    for match in HARDCODED_SECRET.finditer(clean):
        findings.append((clean.count("\n", 0, match.start()) + 1, "hardcoded secret literal"))

    for resource_type, start_line, block in resource_blocks(clean):
        forbidden_attribute = None
        if resource_type == "aws_secretsmanager_secret_version":
            forbidden_attribute = "secret_string"
        elif resource_type == "azurerm_key_vault_secret":
            forbidden_attribute = "value"

        patterns = [("password", "state-persisted password argument")]
        if forbidden_attribute:
            patterns.append((forbidden_attribute, f"state-persisted {forbidden_attribute} argument"))
        for attribute, message in patterns:
            match = re.search(rf"\b{re.escape(attribute)}\s*=(?!=)", block)
            if match:
                findings.append((start_line + block.count("\n", 0, match.start()), message))

    return sorted(set(findings))


def verify_example(directory: Path, expected: str) -> list[str]:
    files = sorted(directory.glob("*.tf"))
    findings = []
    seen = False
    ephemeral = False
    for path in files:
        try:
            source = path.read_text(encoding="utf-8")
            clean = without_comments(source)
            findings.extend(f"{path.name}:{line}: {message}" for line, message in scan_text(source))
            ephemeral |= bool(re.search(r'(?m)^[ \t]*ephemeral\s+"random_password"\s+"db_password"\s*\{', clean))
            for resource_type, start, block in resource_blocks(clean):
                if resource_type not in WRITE_ONLY:
                    continue
                seen |= resource_type == expected
                field = WRITE_ONLY[resource_type]
                if not re.search(rf"\b{field}\s*=\s*ephemeral\.random_password\.db_password\.result\s*(?:\n|}})", block):
                    findings.append(f"{path.name}:{start}: missing direct ephemeral write-only input")
                if not re.search(rf"\b{field}_version\s*=\s*[1-9]\d*\s*(?:\n|}})", block):
                    findings.append(f"{path.name}:{start}: missing positive write-only version")
        except (OSError, ValueError):
            findings.append(f"{path.name}: unreadable or unsupported example syntax")
    if not seen or not ephemeral:
        findings.append("missing expected secret resource or ephemeral password")
    return findings


def main() -> int:
    findings: list[str] = []
    for directory, expected in SECURE_DIRECTORIES.items():
        findings.extend(f"{directory.name}/{message}" for message in verify_example(directory, expected))

    if findings:
        print("Secure-example policy failed:", file=sys.stderr)
        for finding in findings:
            print(f"- {finding}", file=sys.stderr)
        return 1

    print("PASS: secure examples use ephemeral generation and write-only secret arguments")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
