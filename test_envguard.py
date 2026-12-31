import json
import tempfile
import unittest
from pathlib import Path

import envguard


class TestEnvGuard(unittest.TestCase):
    def test_check_env_passes_with_example_and_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text(
                "PORT=8080\nDEBUG=false\nAPI_URL=https://example.com\nAPI_KEY=<YOUR_API_KEY>\n",
                encoding="utf-8",
            )
            (root / ".env").write_text(
                "PORT=3000\nDEBUG=true\nAPI_URL=https://api.myapp.dev\nAPI_KEY=real_non_placeholder_value_99\n",
                encoding="utf-8",
            )
            schema = {
                "PORT": {"type": "int", "required": True},
                "DEBUG": {"type": "bool", "required": True},
                "API_URL": {"type": "url", "required": True},
                "API_KEY": {"type": "nonempty", "required": True, "min_length": 12},
            }
            (root / "env.schema.json").write_text(json.dumps(schema), encoding="utf-8")

            errors, warnings = envguard.check_env(
                root / ".env",
                example_path=root / ".env.example",
                schema_path=root / "env.schema.json",
            )
            self.assertEqual(errors, [])
            self.assertEqual(warnings, [])

    def test_check_env_catches_missing_placeholder_and_bad_type(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.example").write_text("PORT=8080\nSECRET_KEY=<YOUR_SECRET>\n", encoding="utf-8")
            (root / ".env").write_text("PORT=not_a_number\nEXTRA_VAR=1\n", encoding="utf-8")
            schema = {"PORT": {"type": "int", "required": True}}
            (root / "env.schema.json").write_text(json.dumps(schema), encoding="utf-8")

            errors, _ = envguard.check_env(
                root / ".env",
                example_path=root / ".env.example",
                schema_path=root / "env.schema.json",
            )
            joined = "\n".join(errors)
            self.assertIn("MISSING key 'SECRET_KEY'", joined)
            self.assertIn("EXTRA key 'EXTRA_VAR'", joined)
            self.assertIn("SCHEMA TYPE 'PORT'", joined)

    def test_scan_detects_secrets_and_respects_ignore_marker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_openai = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2"
            fake_aws = "AKIA" + "1234567890ABCDEF"
            (root / "app.py").write_text(
                f'OPENAI = "{fake_openai}"\n'
                f'IGNORED = "{fake_aws}"  # envguard:ignore\n',
                encoding="utf-8",
            )
            findings, scanned = envguard.scan_files(root)
            self.assertEqual(scanned, 1)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule, "OPENAI_KEY")
            self.assertNotIn(fake_openai, findings[0].preview)

    def test_scan_detects_db_url_with_password(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.yml").write_text(
                "database_url: postgresql://admin:supersecretpass@db.internal:5432/prod\n",  # envguard:ignore
                encoding="utf-8",
            )
            findings, _ = envguard.scan_files(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule, "DB_URL_WITH_PASSWORD")

    def test_template_sanitizes_secrets_and_preserves_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text(
                "# Core settings\n"
                "PORT=8080\n"
                "DEBUG=true\n"
                "OPENAI_API_KEY=super_real_value_123456789\n"
                "DATABASE_URL=postgresql://admin:mysecret99@db.prod.local/app\n",  # envguard:ignore
                encoding="utf-8",
            )
            tpl = envguard.generate_template_text(root / ".env")
            self.assertIn("# Core settings", tpl)
            self.assertIn("PORT=8080", tpl)
            self.assertIn("DEBUG=false", tpl)
            self.assertIn("OPENAI_API_KEY=<YOUR_OPENAI_API_KEY>", tpl)
            self.assertIn("DATABASE_URL=postgresql://USER:PASSWORD@db.prod.local/app", tpl)  # envguard:ignore
            self.assertNotIn("super_real_value_123456789", tpl)
            self.assertNotIn("mysecret99", tpl)

    def test_cli_json_output_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.py").write_text("x = 1 + 1\n", encoding="utf-8")
            rc = envguard.main(["scan", str(root), "--format", "json"])
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
