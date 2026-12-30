# Changelog

## [0.1.0] - 2026-12-30

### License & Packaging Fixes
- Fixed AGPL-3.0 vs GPL-3.0 inconsistency across LICENSE, COMMERCIAL-LICENSE.md, LICENSING.md
- Added SPDX headers to all source files (26 Python + shell scripts)
- Added NOTICE file (AGPL-3.0 Section 4 requirement)
- Added pyproject.toml with PEP 621 metadata for PyPI publishing
- Added .github/FUNDING.yml for GitHub Sponsors
- Rewrote CONTRIBUTING.md with DCO sign-off requirements
- Restored truncated Python files after SPDX script bug

### Security & Quality
- All tests passing (105 passed, 66% coverage)
- Static analysis passing (ruff, bandit, mypy)
- CodeQL analysis passing

### Bot Infrastructure
- Added MR. Cyber Pulse [bot] GitHub Actions workflow
- Automated security scanning (Bandit, Safety, Semgrep)
- Code quality checks (Ruff, MyPy, pytest)
- PR review comments with summary badges and findings
- Manual trigger via `@mr-cyber-pulse review` comment
- Scheduled weekly deep scans
