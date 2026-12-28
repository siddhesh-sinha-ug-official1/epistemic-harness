# Contributing to Epistemic Harness

Thank you for helping improve Epistemic Harness. All runtime scripts rely strictly on the **Python 3.10+ standard library** (zero third-party `pip` dependencies).

## Local Verification Checklist

Before opening a pull request, run every gate from the repository root:

```powershell
# 1. Static lint (matches pyproject.toml)
ruff check .

# 2. Unit and subprocess test suite
python -B -m unittest discover -s tests -v

# 3. Allocator calibration benchmark
python -B eval/benchmark_allocator.py

# 4. NASA JPL Power-of-10 AST gate on orchestration code
python -B scripts/p10_orchestration_lint.py orchestration/safe_agy_runner.py

# 5. Cleanroom public-release hygiene check
python -B scripts/cleanroom_audit.py --root . --profile public-release --run-ruff
```

## Guidelines

- Keep changes minimal, cohesive, and free of workstation paths, private vault files, secrets, or session UUIDs.
- Pin every third-party GitHub Action in `.github/workflows/` to a full 40-character commit SHA.
- Preserve existing copyright notices and verify new tests fail on invalid inputs rather than silently skipping.
- Report bugs or propose features via [GitHub Issues](https://github.com/siddhesh-sinha-ug-official1/epistemic-harness/issues).

## Licensing

Contributions are licensed under the **GNU Affero General Public License v3.0** ([`LICENSE`](LICENSE)) with the **User Workspace & Generated Output Exception** ([`LICENSE-EXCEPTIONS.md`](LICENSE-EXCEPTIONS.md)) and attribution notice ([`NOTICE`](NOTICE)).
