"""Run with:  python -m unittest discover -s tests -v"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from markdown_formatter import format_markdown  # noqa: E402

CHECK = "#### Check Content\n"
FIX = "#### Fix Text\n"


class FormatterTests(unittest.TestCase):

    def test_front_matter_and_metadata_untouched(self):
        src = ("---\ntitle: T\ntags:\n  - stig\n---\n# T\n\n**Version:** 1\n\n"
               "#### Severity\nCAT I\n\n#### CCI\n- CCI-000366\n")
        self.assertEqual(format_markdown(src), src)

    def test_powershell_block(self):
        out = format_markdown(CHECK + "Get-Process | Where Name -eq x\n\nIf any, this is a finding.\n")
        self.assertIn("```powershell\nGet-Process | Where Name -eq x\n```", out)

    def test_prose_after_command_without_blank_line_is_not_swallowed(self):
        out = format_markdown(FIX + "Run the following command:\nsudo systemctl enable auditd\n"
                              "Then restart the service.\n")
        self.assertIn("```shell\nsudo systemctl enable auditd\n```\nThen restart the service.", out)

    def test_registry_block(self):
        out = format_markdown(CHECK + "Registry Hive: HKEY_LOCAL_MACHINE\nRegistry Path: \\SOFTWARE\\x\\\n"
                              "Value Name: v\nType: REG_DWORD\nValue: 0x1\n\nDone.\n")
        self.assertIn("```registry\nRegistry Hive:", out)
        self.assertIn("Value: 0x1\n```", out)

    def test_sql_block(self):
        out = format_markdown(CHECK + "SELECT name\nFROM sys.databases\nWHERE x = 1;\nGO\n\nNext.\n")
        self.assertIn("```sql\nSELECT name\nFROM sys.databases\nWHERE x = 1;\nGO\n```", out)

    def test_inline_command(self):
        out = format_markdown(CHECK + 'Run "Get-Process | Where Name -eq x".\n')
        self.assertIn('Run `Get-Process | Where Name -eq x`.', out)

    def test_inline_command_with_trailing_prose(self):
        out = format_markdown(CHECK + 'Run "net accounts" and verify the value.\n')
        self.assertIn('Run `net accounts` and verify the value.', out)

    def test_nested_quotes(self):
        out = format_markdown(CHECK + 'Run "sqlcmd -Q "SELECT name FROM sys.databases"".\n')
        self.assertIn('Run `sqlcmd -Q "SELECT name FROM sys.databases"`.', out)

    def test_navigation_and_labels(self):
        out = format_markdown(FIX + 'Go to Computer Configuration -> Windows Settings -> Security Settings.\n')
        self.assertIn('**Computer Configuration** >> **Windows Settings** >> **Security Settings**', out)

    def test_generic_labels_not_bolded_without_navigation(self):
        out = format_markdown(FIX + 'Security is important for the System.\n')
        self.assertEqual(out, FIX + 'Security is important for the System.\n')

    def test_registry_path_and_quoted_value(self):
        out = format_markdown(CHECK + 'Set "HKLM\\SOFTWARE\\x" to "Enabled" in %SystemRoot%\\system32.\n')
        self.assertIn('`HKLM\\SOFTWARE\\x`', out)
        self.assertIn('**Enabled**', out)
        self.assertIn('`%SystemRoot%\\system32`', out)

    def test_root_prompt_is_not_a_heading(self):
        out = format_markdown(CHECK + '# grep -i "^PermitRootLogin" /etc/ssh/sshd_config\n\nIf x.\n')
        self.assertIn('```shell\n# grep', out)

    def test_prose_is_not_fenced(self):
        for prose in ("Select the server from the list of options.",
                      "Note: This check applies to domain controllers only.",
                      "Verify the setting is correct."):
            self.assertEqual(format_markdown(CHECK + prose + "\n"), CHECK + prose + "\n")

    def test_zero_length_block_regression(self):
        # An indented '# with' once produced an empty block and an endless loop (OOM in CI).
        out = format_markdown(CHECK + "\n # with\n")
        self.assertIn('# with', out)

    def test_existing_fences_preserved(self):
        src = CHECK + "```\nGet-Process\n```\n"
        self.assertEqual(format_markdown(src), src)

    def test_idempotent(self):
        src = (CHECK + 'Run "net accounts".\nGet-Service\nSubject: CN=x\nThumbprint: ABC\n\n'
               'Open "Registry Editor" -> Computer Configuration.\n')
        once = format_markdown(src)
        self.assertEqual(format_markdown(once), once)

    def test_fences_balanced(self):
        out = format_markdown(CHECK + "net accounts\nSubject: x\nIssuer: y\nSELECT 1;\n")
        self.assertEqual(sum(1 for l in out.split("\n") if l.startswith("```")) % 2, 0)


if __name__ == '__main__':
    unittest.main()
