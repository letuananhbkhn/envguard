#!/usr/bin/env python3
"""
envguard.py — Zero-Dependency .env Validator, Secret Leak Scanner & Safe Template Generator.

Pure Python 3.9+ standard library. No pip install required.
Commands:
  check         Validate .env against .env.example and/or a JSON schema.
  scan          Scan repository files (or git staged files) for hardcoded secrets.
  template      Generate a sanitized .env.example from a real .env file.
  install-hook  Print or install a Git pre-commit hook running envguard scan.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

__version__ = "1.0.0"

DEFAULT_IGNORE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    "coverage",
    ".next",
    ".nuxt",
    "target",
    "vendor",
}

DEFAULT_IGNORE_EXTS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".7z",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".pyc",
    ".pyo",
    ".woff",
    ".woff2",
    ".ttf",
    ".mp3",
    ".mp4",
    ".wav",
    ".lock",
}

PLACEHOLDER_VALUES = {
    "",
    "changeme",
    "change_me",
    "change-me",
    "replace_me",
    "replace-me",
    "todo",
    "tbd",
    "your_api_key",
    "your-api-key",
    "your_api_key_here",
    "your_secret_here",
    "example",
    "placeholder",
    "xxx",
    "xxxx",
}

SECRET_RULES: List[Tuple[str, str, re.Pattern[str]]] = [
    ("OPENAI_KEY", "HIGH", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("ANTHROPIC_KEY", "HIGH", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("GITHUB_TOKEN", "HIGH", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("AWS_ACCESS_KEY", "HIGH", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GOOGLE_API_KEY", "HIGH", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("STRIPE_LIVE_KEY", "HIGH", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b")),
    ("SLACK_TOKEN", "HIGH", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    (
        "PRIVATE_KEY_HEADER",
        "CRITICAL",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ),
    (
        "DB_URL_WITH_PASSWORD",
        "HIGH",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+[s]rv)?|redis)://[^:\s/@]+:[^@\s/]{6,}@[^\s/]+"),
    ),
    (
        "GENERIC_INLINE_SECRET",
        "MEDIUM",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|db[_-]?password)\b\s*[:=]\s*['\"]([A-Za-z0-9+/=._-]{16,})['\"]"
        ),
    ),
]

SENSITIVE_KEY_HINTS = (
    "SECRET",
    "TOKEN",
    "KEY",
    "PASSWORD",
    "PASSWD",
    "PWD",
    "PRIVATE",
    "CREDENTIAL",
    "AUTH",
    "WEBHOOK",
    "DSN",
    "JWT",
)

ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    severity: str
    preview: str


def strip_quotes_and_inline_comment(raw_value: str) -> str:
    val = raw_value.strip()
    if not val:
        return ""
    if val[0] in ("'", '"'):
        quote = val[0]
        end_idx = val.find(quote, 1)
        if end_idx != -1:
            return val[1:end_idx]
        return val[1:]
    # Strip unquoted inline comment preceded by whitespace
    comment_match = re.search(r"\s+#.*$", val)
    if comment_match:
        val = val[: comment_match.start()].strip()
    return val


def parse_env_file(path: Path) -> Dict[str, str]:
    entries: Dict[str, str] = {}
    text = path.read_text(encoding="utf-8", errors="replace")
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = ENV_LINE_RE.match(line)
        if not match:
            continue
        key, raw_val = match.group(1), match.group(2)
        entries[key] = strip_quotes_and_inline_comment(raw_val)
    return entries


def is_placeholder(value: str) -> bool:
    v = value.strip()
    if not v:
        return True
    low = v.lower()
    if low in PLACEHOLDER_VALUES:
        return True
    if (v.startswith("<") and v.endswith(">")) or (v.startswith("${") and v.endswith("}")):
        return True
    return False


def validate_type(value: str, expected_type: str) -> Optional[str]:
    t = expected_type.lower()
    if t == "string":
        return None
    if t == "nonempty":
        return None if value.strip() else "must be non-empty"
    if t == "int":
        try:
            int(value)
            return None
        except ValueError:
            return f"expected int, got '{value}'"
    if t == "float":
        try:
            float(value)
            return None
        except ValueError:
            return f"expected float, got '{value}'"
    if t == "bool":
        if value.lower() in {"true", "false", "1", "0", "yes", "no"}:
            return None
        return f"expected bool (true/false/1/0), got '{value}'"
    if t == "url":
        parsed = urlparse(value)
        if parsed.scheme and parsed.netloc:
            return None
        return f"expected valid URL with scheme and host, got '{value}'"
    return f"unknown schema type '{expected_type}'"


def check_env(
    env_path: Path,
    example_path: Optional[Path] = None,
    schema_path: Optional[Path] = None,
    allow_extra: bool = False,
    strict_placeholders: bool = True,
) -> Tuple[List[str], List[str]]:
    errors: List[str] = []
    warnings: List[str] = []

    if not env_path.is_file():
        errors.append(f"Env file not found: {env_path}")
        return errors, warnings

    env_map = parse_env_file(env_path)

    if example_path is not None:
        if not example_path.is_file():
            errors.append(f"Example file not found: {example_path}")
        else:
            example_map = parse_env_file(example_path)
            for key in sorted(example_map):
                if key not in env_map:
                    errors.append(f"MISSING key '{key}' (defined in {example_path.name})")
                elif strict_placeholders and is_placeholder(env_map[key]):
                    errors.append(f"PLACEHOLDER/EMPTY value for key '{key}'")
            extra_keys = sorted(set(env_map) - set(example_map))
            for key in extra_keys:
                msg = f"EXTRA key '{key}' not documented in {example_path.name}"
                if allow_extra:
                    warnings.append(msg)
                else:
                    errors.append(msg)

    if schema_path is not None:
        if not schema_path.is_file():
            errors.append(f"Schema file not found: {schema_path}")
        else:
            try:
                schema = json.loads(schema_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                errors.append(f"Invalid JSON schema ({schema_path.name}): {exc}")
                return errors, warnings

            if not isinstance(schema, dict):
                errors.append("Schema root must be a JSON object mapping KEY -> rules.")
                return errors, warnings

            for key, spec in sorted(schema.items()):
                if not isinstance(spec, dict):
                    continue
                required = bool(spec.get("required", True))
                expected_type = str(spec.get("type", "string"))
                choices = spec.get("choices")
                pattern = spec.get("pattern")
                min_len = spec.get("min_length")

                if key not in env_map or not env_map[key].strip():
                    if required:
                        errors.append(f"SCHEMA MISSING required key '{key}'")
                    continue

                val = env_map[key]
                if strict_placeholders and is_placeholder(val):
                    errors.append(f"SCHEMA PLACEHOLDER value for key '{key}'")
                    continue

                type_err = validate_type(val, expected_type)
                if type_err:
                    errors.append(f"SCHEMA TYPE '{key}': {type_err}")

                if isinstance(choices, list) and val not in [str(c) for c in choices]:
                    errors.append(f"SCHEMA CHOICES '{key}': '{val}' not in {choices}")

                if isinstance(min_len, int) and len(val) < min_len:
                    errors.append(f"SCHEMA LENGTH '{key}': length {len(val)} < min_length {min_len}")

                if isinstance(pattern, str):
                    if not re.search(pattern, val):
                        errors.append(f"SCHEMA PATTERN '{key}': value did not match /{pattern}/")

    return errors, warnings


def mask_preview(text: str, start: int, end: int) -> str:
    token = text[start:end]
    if len(token) <= 8:
        masked = "***"
    else:
        masked = f"{token[:4]}...{token[-4:]}"
    snippet = text[:start] + masked + text[end:]
    snippet = snippet.strip()
    return snippet[:120] + ("..." if len(snippet) > 120 else "")


def is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample[:4096]


def iter_target_files(root: Path, staged_only: bool = False, extra_ignore: Sequence[str] = ()) -> Iterable[Path]:
    ignore_dirs = DEFAULT_IGNORE_DIRS | set(extra_ignore)
    if staged_only:
        proc = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git diff --cached failed: {proc.stderr.strip()}")
        for rel in proc.stdout.splitlines():
            rel = rel.strip()
            if not rel:
                continue
            p = (root / rel).resolve()
            if p.is_file():
                yield p
        return

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in ignore_dirs)
        for fname in sorted(filenames):
            p = Path(dirpath) / fname
            if p.suffix.lower() in DEFAULT_IGNORE_EXTS:
                continue
            yield p


def scan_files(
    root: Path,
    staged_only: bool = False,
    max_file_bytes: int = 1_000_000,
    ignore_dirs: Sequence[str] = (),
) -> Tuple[List[Finding], int]:
    findings: List[Finding] = []
    scanned = 0

    for fpath in iter_target_files(root, staged_only=staged_only, extra_ignore=ignore_dirs):
        try:
            rel = fpath.relative_to(root).as_posix()
        except ValueError:
            rel = fpath.as_posix()

        # Flag real .env files when scanning git staged files
        if staged_only and (fpath.name == ".env" or (fpath.name.startswith(".env.") and not fpath.name.endswith(".example"))):
            findings.append(
                Finding(
                    file=rel,
                    line=1,
                    rule="ENV_FILE_STAGED",
                    severity="CRITICAL",
                    preview=f"Sensitive environment file staged for commit: {fpath.name}",
                )
            )

        try:
            size = fpath.stat().st_size
            if size > max_file_bytes:
                continue
            raw = fpath.read_bytes()
        except OSError:
            continue

        if is_binary_bytes(raw):
            continue

        scanned += 1
        text = raw.decode("utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if "envguard:ignore" in line:
                continue
            for rule_name, severity, regex in SECRET_RULES:
                match = regex.search(line)
                if not match:
                    continue
                if rule_name == "GENERIC_INLINE_SECRET":
                    captured = match.group(1)
                    if is_placeholder(captured):
                        continue
                findings.append(
                    Finding(
                        file=rel,
                        line=lineno,
                        rule=rule_name,
                        severity=severity,
                        preview=mask_preview(line, match.start(), match.end()),
                    )
                )
                break  # one finding per line is sufficient

    return findings, scanned


def sanitize_value(key: str, value: str) -> str:
    upper_key = key.upper()
    if any(hint in upper_key for hint in SENSITIVE_KEY_HINTS):
        return f"<YOUR_{upper_key}>"
    low = value.lower()
    if low in {"true", "false"}:
        return "false"
    if re.fullmatch(r"-?\d+", value):
        return value if upper_key in {"PORT", "TIMEOUT", "MAX_RETRIES", "WORKERS"} else "0"
    parsed = urlparse(value)
    if parsed.scheme and parsed.netloc:
        if parsed.password:
            return f"{parsed.scheme}://USER:PASSWORD@{parsed.hostname or 'localhost'}{parsed.path}"
        return f"{parsed.scheme}://example.com{parsed.path}"
    if not value:
        return ""
    return f"<{upper_key}>"


def generate_template_text(env_path: Path) -> str:
    out_lines: List[str] = [
        "# Generated by EnvGuard — safe to commit (all sensitive values sanitized)",
    ]
    raw_lines = env_path.read_text(encoding="utf-8", errors="replace").splitlines()
    for line in raw_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            out_lines.append(line)
            continue
        match = ENV_LINE_RE.match(line)
        if not match:
            out_lines.append(line)
            continue
        key, raw_val = match.group(1), match.group(2)
        val = strip_quotes_and_inline_comment(raw_val)
        safe_val = sanitize_value(key, val)
        prefix = "export " if stripped.startswith("export ") else ""
        out_lines.append(f"{prefix}{key}={safe_val}")
    return "\n".join(out_lines) + "\n"


PRE_COMMIT_HOOK_SCRIPT = """#!/bin/sh
# Installed by EnvGuard — blocks commits containing hardcoded secrets or staged .env files.
python3 envguard.py scan --staged
status=$?
if [ $status -ne 0 ]; then
  echo ""
  echo "[EnvGuard] Commit blocked: secret leak or .env file detected."
  echo "[EnvGuard] Fix the findings above or add '# envguard:ignore' on false positives."
  exit $status
fi
"""


def cmd_check(args: argparse.Namespace) -> int:
    env_path = Path(args.env).resolve()
    example_path = Path(args.example).resolve() if args.example else None
    schema_path = Path(args.schema).resolve() if args.schema else None
    if example_path is None and schema_path is None:
        default_example = env_path.parent / ".env.example"
        if default_example.is_file():
            example_path = default_example

    errors, warnings = check_env(
        env_path=env_path,
        example_path=example_path,
        schema_path=schema_path,
        allow_extra=args.allow_extra,
        strict_placeholders=not args.allow_placeholders,
    )

    if args.format == "json":
        print(json.dumps({"ok": len(errors) == 0, "errors": errors, "warnings": warnings}, indent=2))
    else:
        for w in warnings:
            print(f"[WARN] {w}")
        for e in errors:
            print(f"[FAIL] {e}")
        if not errors:
            print(f"[PASS] {env_path.name} passed all checks ({len(warnings)} warning(s)).")
    return 0 if not errors else 2


def cmd_scan(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    try:
        findings, scanned = scan_files(
            root=root,
            staged_only=args.staged,
            ignore_dirs=args.ignore_dir or (),
        )
    except RuntimeError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        payload = {
            "ok": len(findings) == 0,
            "scanned_files": scanned,
            "finding_count": len(findings),
            "findings": [asdict(f) for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule} {f.file}:{f.line} -> {f.preview}")
        if not findings:
            print(f"[PASS] Scanned {scanned} file(s): 0 secrets detected.")
        else:
            print(f"[FAIL] Scanned {scanned} file(s): {len(findings)} finding(s) detected.")
    return 0 if not findings else 3


def cmd_template(args: argparse.Namespace) -> int:
    env_path = Path(args.env).resolve()
    if not env_path.is_file():
        print(f"[ERROR] Env file not found: {env_path}", file=sys.stderr)
        return 1
    rendered = generate_template_text(env_path)
    if args.output:
        out_path = Path(args.output).resolve()
        out_path.write_text(rendered, encoding="utf-8")
        print(f"[PASS] Wrote sanitized template to {out_path}")
    else:
        print(rendered, end="")
    return 0


def cmd_install_hook(args: argparse.Namespace) -> int:
    if args.print_only:
        print(PRE_COMMIT_HOOK_SCRIPT, end="")
        return 0
    repo = Path(args.repo).resolve()
    hooks_dir = repo / ".git" / "hooks"
    if not hooks_dir.is_dir():
        print(f"[ERROR] Not a git repository (missing {hooks_dir})", file=sys.stderr)
        return 1
    hook_path = hooks_dir / "pre-commit"
    if hook_path.exists() and not args.force:
        print(f"[ERROR] Hook already exists at {hook_path}. Use --force to overwrite.", file=sys.stderr)
        return 1
    hook_path.write_text(PRE_COMMIT_HOOK_SCRIPT, encoding="utf-8", newline="\n")
    try:
        current_mode = hook_path.stat().st_mode
        hook_path.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass
    print(f"[PASS] Installed EnvGuard pre-commit hook at {hook_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envguard",
        description="Zero-dependency .env validator, secret leak scanner, and safe template generator.",
    )
    parser.add_argument("--version", action="version", version=f"envguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Validate .env against .env.example and/or JSON schema.")
    p_check.add_argument("--env", default=".env", help="Path to .env file (default: .env)")
    p_check.add_argument("--example", help="Path to .env.example file")
    p_check.add_argument("--schema", help="Path to JSON schema file")
    p_check.add_argument("--allow-extra", action="store_true", help="Warn instead of fail on extra undocumented keys")
    p_check.add_argument("--allow-placeholders", action="store_true", help="Allow empty/placeholder values")
    p_check.add_argument("--format", choices=["text", "json"], default="text", help="Output format")
    p_check.set_defaults(func=cmd_check)

    p_scan = sub.add_parser("scan", help="Scan files for hardcoded secrets.")
    p_scan.add_argument("path", nargs="?", default=".", help="Directory to scan (default: current directory)")
    p_scan.add_argument("--staged", action="store_true", help="Scan only git staged files (for pre-commit hooks)")
    p_scan.add_argument("--ignore-dir", action="append", help="Additional directory name to ignore (repeatable)")
    p_scan.add_argument("--format", choices=["text", "json"], default="text", help="Output format")
    p_scan.set_defaults(func=cmd_scan)

    p_tpl = sub.add_parser("template", help="Generate a sanitized .env.example from a real .env file.")
    p_tpl.add_argument("--env", default=".env", help="Input .env file (default: .env)")
    p_tpl.add_argument("-o", "--output", help="Output path (default: stdout)")
    p_tpl.set_defaults(func=cmd_template)

    p_hook = sub.add_parser("install-hook", help="Install or print a Git pre-commit hook.")
    p_hook.add_argument("--repo", default=".", help="Path to git repository (default: current directory)")
    p_hook.add_argument("--force", action="store_true", help="Overwrite existing pre-commit hook")
    p_hook.add_argument("--print-only", action="store_true", help="Print hook script to stdout without writing")
    p_hook.set_defaults(func=cmd_install_hook)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
