"""Exercise the Python scanner on synthetic local files only."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCANNER = Path(__file__).resolve().parents[1] / "scripts" / "scan_state.py"
MARKER = "SYNTHETIC-REDACTION-CHECK"


class ScannerTests(unittest.TestCase):
    def check(self, state, expected):
        text = state if isinstance(state, str) else json.dumps(state)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.json"
            path.write_text(text, encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-I", "-B", str(SCANNER), str(path)],
                capture_output=True, text=True, timeout=10, check=False,
            )
        combined = result.stdout + result.stderr
        self.assertFalse(MARKER in combined, "scanner echoed synthetic data")
        self.assertFalse("Traceback" in combined, "uncaught scanner error")
        self.assertEqual(result.returncode, expected)
        self.assertTrue(combined.startswith(("PASS:", "FAIL:", "ERROR:")[expected]))

    def test_write_only_fields_and_metadata(self):
        for kind, field in (
            ("azurerm_key_vault_secret", "value_wo"),
            ("aws_secretsmanager_secret_version", "secret_string_wo"),
        ):
            with self.subTest(kind=kind):
                attrs = {field: None, field + "_version": 3, "has_" + field: True}
                resource = {"type": kind, "name": MARKER, "instances": [{"attributes": attrs}]}
                state = {"resources": [resource]}
                self.check(state, 0)
                attrs[field] = MARKER
                self.check(state, 1)

    def test_output_only_and_empty_instances(self):
        state = {"resources": [{"type": "example", "instances": []}]}
        self.check(state, 2)
        state["outputs"] = {MARKER: {"value": MARKER, "sensitive": False}}
        self.check(state, 0)
        state["outputs"][MARKER]["sensitive"] = True
        self.check(state, 1)
        self.check({"outputs": state["outputs"]}, 1)

    def test_nested_outputs_report_only_the_output_position(self):
        for field, value, expected in (
            ("private_key", MARKER, 1), ("api_token", MARKER, 1),
            ("secret_id", MARKER, 0), ("password", None, 0),
        ):
            with self.subTest(field=field):
                self.check({"outputs": {"info": {
                    "sensitive": False, "value": [{MARKER: [{field: value}]}],
                }}}, expected)

    def test_malformed_resource_invalidates_otherwise_clean_state(self):
        instance = {"attributes": {"id": MARKER}}
        for index, resource in enumerate((
            MARKER, {}, {"instances": [instance]},
            {"type": 7, "instances": [instance]}, {"type": " ", "instances": [instance]},
            {"type": "example"}, {"type": "example", "instances": None},
            {"type": "example", "instances": [instance, MARKER]},
            {"type": "example", "instances": [{}]},
            *({"type": "example", "instances": [{"attributes": value}]}
              for value in (None, {}, [], MARKER)),
        )):
            with self.subTest(index=index):
                self.check({"resources": [resource], "outputs": {"ok": {"value": MARKER}}}, 2)

    def test_malformed_outputs_are_errors_even_with_findings(self):
        resource = {"type": "random_password", "instances": [{"attributes": {"result": MARKER}}]}
        for index, outputs in enumerate((
            None, [], {MARKER: MARKER}, {MARKER: {}},
            {MARKER: {"value": MARKER, "sensitive": "true"}},
        )):
            with self.subTest(index=index):
                self.check({"resources": [resource], "outputs": outputs}, 2)

    def test_invalid_or_ambiguous_json_and_invalid_root(self):
        for index, raw in enumerate((
            '["' + MARKER + '"]', '{"' + MARKER + '":', '{}',
            '{"resources":null,"outputs":{"ok":{"value":1}}}',
            '{"outputs":{"ok":{"value":"' + MARKER + '","value":null}}}',
            '{"outputs":{"ok":{"value":NaN}}}',
        )):
            with self.subTest(index=index):
                self.check(raw, 2)


if __name__ == "__main__":
    unittest.main()
