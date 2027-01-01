# EnvGuard — Zero-Dependency `.env` Validator, Secret Leak Scanner & Safe Template Generator

**EnvGuard** is a single-file Python 3.9+ CLI (standard library only, zero `pip install`) that stops three recurring engineering failures before they reach Git or production:

## Benchmark & Footprint (Verified)

| Metric | Measured Result |
| :--- | :--- |
| **Single-File Size** | **`20.3 KB`** (`615` lines of pure Python 3.9+ stdlib) |
| **External Dependencies** | **`0`** (`pip install` not required, no binary downloads) |
| **Cold-Start + Workload** | **`91.5 ms`** median (scan 50-file repo for hardcoded secrets, 5 runs on Python 3.13) |
| **Network / Telemetry** | **`0 bytes`** (100% local offline execution) |

> Part of the **Zero-Dependency Python Dev & SRE Suite** — get the [Pro Kit ($9)](https://letuananhbkhn.gumroad.com/l/ppycip) or the **[Complete 8-in-1 All-Access Pro Bundle ($42 — save $30)](https://letuananhbkhn.gumroad.com/l/mbztl)**.

1. **Hardcoded Secret Leaks:** Scans your repository or `git diff --cached` staged files for leaked API keys, private keys, and database credentials with passwords.
2. **`.env` Drift & Production Crashes:** Validates `.env` against `.env.example` and/or a strict JSON schema (`int`, `bool`, `url`, `nonempty`, `choices`, `min_length`, `pattern`) and catches forgotten placeholder values.
3. **Unsafe `.env.example` Files:** Automatically generates a sanitized `.env.example` from your local `.env`, preserving comments and structure while stripping sensitive values.

---

## Quick Start

Requires **Python 3.9+** (standard library only — works on Windows, macOS, and Linux).

```bash
# 1. Validate .env against .env.example and an optional JSON schema
python3 envguard.py check --env .env --example .env.example --schema templates/env.schema.json

# 2. Scan the entire repository for hardcoded secrets
python3 envguard.py scan .

# 3. Scan only Git staged files (ideal for pre-commit hooks)
python3 envguard.py scan --staged

# 4. Emit machine-readable JSON for CI/CD pipelines
python3 envguard.py scan . --format json

# 5. Generate a sanitized .env.example from your local .env
python3 envguard.py template --env .env -o .env.example

# 6. Install a Git pre-commit hook in the current repository
python3 envguard.py install-hook
```

---

## Inline False-Positive Suppression

If a test fixture or documentation line triggers a false positive, append `# envguard:ignore` to that specific line:

```python
EXAMPLE_TOKEN = "demo_value_for_docs"  # envguard:ignore
```

---

## Exit Codes (CI/CD Friendly)

| Code | Meaning |
| :---: | :--- |
| `0` | All checks / scans passed cleanly |
| `1` | Usage error or missing file / Git repository |
| `2` | `.env` validation failed (`check` command) |
| `3` | Hardcoded secret or staged `.env` detected (`scan` command) |

---

## Running the Unit Tests

```bash
python3 -m unittest discover -s . -p "test_*.py" -v
```

---

## Pro Kit Contents

Get the **EnvGuard Pro Kit (`$9` one-time on Gumroad)**: https://letuananhbkhn.gumroad.com/l/ppycip

Includes:
- `envguard.py` + `test_envguard.py` (MIT License)
- `templates/` — Ready-to-drop GitHub Actions workflow, GitLab CI job, Git pre-commit hook, and production `env.schema.json`
- `playbooks/` — 10 Battle-Tested Secret Hygiene & Security Incident Playbooks (`01` through `10`)

---

## License

MIT License for the CLI code (`envguard.py`, `test_envguard.py`). See `LICENSE` for details.
