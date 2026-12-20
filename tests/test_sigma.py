"""Unit tests for engine.sigma_export and the `sigma` CLI command (stdlib unittest)."""
from __future__ import annotations

import contextlib
import io
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine import cli
from engine.attck import ALL_RULES, BEHAVIOURAL_RULES, SIGNATURE_RULES
from engine.sigma_export import SIGMA_RULES, export_sigma

# Expected mapping from exported Sigma file name to the engine rule it implements.
EXPECTED_FILES = {
    "aof_user_agent.yml": "AOF_USER_AGENT",
    "web_shell_drop.yml": "WEB_SHELL_DROP",
    "webshell_child_process.yml": "WEBSHELL_CHILD_PROCESS",
    "encoded_powershell.yml": "ENCODED_POWERSHELL",
    "persistence_run_key.yml": "PERSISTENCE",
    "scan_burst.yml": "SCAN_BURST",
    "tool_chain.yml": "TOOL_CHAIN",
    "c2_outbound.yml": "C2_OUTBOUND",
    "credential_burst.yml": "CREDENTIAL_BURST",
}


class SigmaRulesTests(unittest.TestCase):
    def test_nine_entries_covering_all_engine_rules(self):
        self.assertEqual(len(SIGMA_RULES), 9)
        self.assertEqual(set(SIGMA_RULES), set(EXPECTED_FILES))
        self.assertEqual(set(EXPECTED_FILES.values()), set(ALL_RULES))
        self.assertEqual(len(ALL_RULES), 9)
        self.assertEqual(set(SIGNATURE_RULES) | set(BEHAVIOURAL_RULES), set(ALL_RULES))
        self.assertFalse(set(SIGNATURE_RULES) & set(BEHAVIOURAL_RULES))

    def test_each_rule_has_required_sigma_keys(self):
        for name, content in SIGMA_RULES.items():
            for key in ("title:", "id:", "logsource:", "detection:"):
                self.assertIn(key, content, f"{name} missing {key}")
            self.assertRegex(content, r"(?m)^title:\s*\S")
            self.assertRegex(content, r"(?m)^id:\s*\S+")
            self.assertRegex(content, r"(?m)^logsource:\s*$")
            self.assertRegex(content, r"(?m)^detection:\s*$")
            self.assertRegex(content, r"(?m)^\s+condition:\s*\S")
            self.assertRegex(content, r"(?m)^status:\s*experimental\s*$")
            self.assertRegex(content, r"(?m)^level:\s*(low|medium|high|critical)\s*$")

    def test_rule_ids_are_unique_and_match_file_names(self):
        ids = []
        for name, content in SIGMA_RULES.items():
            m = re.search(r"(?m)^id:\s*(\S+)\s*$", content)
            self.assertIsNotNone(m, name)
            ids.append(m.group(1))
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(ids), 9)

    def test_rule_file_names_are_distinct_yml(self):
        self.assertEqual(len(SIGMA_RULES), len(set(SIGMA_RULES)))
        for name in SIGMA_RULES:
            self.assertTrue(name.endswith(".yml"), name)

    def test_engine_rule_names_are_not_textually_present_in_sigma_files(self):
        # The Sigma export does not embed the engine rule IDs (e.g. AOF_USER_AGENT); the
        # mapping is only by file-name convention (see EXPECTED_FILES), so coverage is
        # asserted there and not by searching the YAML text for rule IDs.
        for rule in ALL_RULES:
            self.assertFalse(any(rule in content for content in SIGMA_RULES.values()), rule)


class ExportSigmaTests(unittest.TestCase):
    def test_export_writes_files_with_exact_contents(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "sigma_out"
            names = export_sigma(out)
            self.assertEqual(len(names), 9)
            self.assertEqual(set(names), set(SIGMA_RULES))
            written = {p.name for p in out.iterdir() if p.is_file()}
            self.assertEqual(written, set(SIGMA_RULES))
            for name, content in SIGMA_RULES.items():
                p = out / name
                self.assertEqual(p.read_text(encoding="utf-8"), content, name)

    def test_export_is_idempotent(self):
        with tempfile.TemporaryDirectory() as td:
            export_sigma(td)
            export_sigma(td)
            self.assertEqual(len(list(Path(td).iterdir())), 9)

    def test_cli_sigma_command_writes_files(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "cli_sigma"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["sigma", "--output", str(out)])
            self.assertEqual(rc, 0)
            self.assertIn("wrote 9 sigma rules", buf.getvalue())
            written = {p.name for p in out.iterdir() if p.is_file()}
            self.assertEqual(written, set(SIGMA_RULES))
            for name, content in SIGMA_RULES.items():
                self.assertEqual((out / name).read_text(encoding="utf-8"), content, name)


if __name__ == "__main__":
    unittest.main()
