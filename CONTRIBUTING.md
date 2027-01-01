# Contributing to IoT Hunter

Thank you for your interest in contributing to IoT Hunter! We welcome contributions from the community.

## 📋 Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [Development Setup](#development-setup)
- [Making Changes](#making-changes)
- [Testing](#testing)
- [Code Style](#code-style)
- [Security](#security)
- [Licensing & DCO](#licensing--dco)
- [Pull Request Process](#pull-request-process)

---

## Code of Conduct

This project follows the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md). By participating, you are expected to uphold this code. Please report unacceptable behavior to **manager.prachi@zohomail.in**.

---

## Getting Started

1. **Fork** the repository on GitHub
2. **Clone** your fork locally:
   ```bash
   git clone https://github.com/YOUR_USERNAME/iot-hunter.git
   cd iot-hunter
   ```
3. **Add upstream remote**:
   ```bash
   git remote add upstream https://github.com/mrcyberharsh/iot-hunter.git
   ```

---

## Development Setup

### Prerequisites

- Python 3.11+
- Git
- bubblewrap (for firmware sandboxing)
- binwalk, squashfs-tools (optional, for firmware analysis)

### Install in Development Mode

```bash
# Create virtual environment
python -m venv .venv
source .venv/bin/activate

# Install with dev dependencies
pip install -e .[dev]

# Install pre-commit hooks
pre-commit install
```

### Run the Dashboard

```bash
iot-hunter-web
# Open http://127.0.0.1:8080
```

---

## Making Changes

### Branch Naming

| Type | Prefix | Example |
|------|--------|---------|
| Feature | `feat/` | `feat/add-mqtt-scanner` |
| Fix | `fix/` | `fix/firmware-extraction-timeout` |
| Docs | `docs/` | `docs/update-readme` |
| Refactor | `refactor/` | `refactor/scan-engine` |
| Test | `test/` | `test/add-firmware-tests` |
| Chore | `chore/` | `chore/update-dependencies` |

### Commit Messages

Follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <short description>

[optional body]

[optional footer]
```

Examples:
```
feat(scanner): add MQTT broker detection
fix(firmware): handle sandbox process death in validator
docs(readme): update installation instructions
test(firmware): add parametrized limit tests
```

---

## Testing

### Run All Tests

```bash
pytest
```

### Run Specific Test Categories

```bash
# Unit tests only
pytest -m unit

# Integration tests
pytest -m integration

# Skip slow tests
pytest -m "not slow"

# With coverage
pytest --cov=backend --cov=modules --cov-report=html
```

### Test Requirements

- All new code must include tests
- Tests must pass in CI before merge
- Aim for >80% coverage on new code

---

## Code Style

### Python

- **Formatter**: Ruff (replaces Black, isort, flake8)
- **Linter**: Ruff + Bandit (security)
- **Type Checker**: MyPy

```bash
# Format code
ruff format backend/ modules/ tests/

# Lint
ruff check backend/ modules/ tests/

# Security scan
bandit -r backend/ modules/

# Type check
mypy backend/
```

### Configuration

Settings are in `pyproject.toml`:
- Line length: 100
- Target: Python 3.11
- Double quotes

---

## Security

### Reporting Vulnerabilities

**Do not open public issues** for security vulnerabilities.

Email: **manager.prachi@zohomail.in** (CC: cyber.h4rsh@zohomail.in)

Include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

We follow [Coordinated Vulnerability Disclosure](SECURITY.md).

### Secure Coding Practices

- Never commit secrets, keys, or credentials
- Use parameterized queries (SQLAlchemy ORM)
- Validate all external input
- Run `bandit` and `pip-audit` before committing

---

## Licensing & DCO

### License

IoT Hunter is dual-licensed:

- **Community**: [GNU AGPL-3.0](LICENSE)
- **Commercial**: [Commercial License](COMMERCIAL-LICENSE.md)

By contributing, you agree that your contributions will be licensed under the same terms.

### Developer Certificate of Origin (DCO)

**All commits must be signed off** to confirm you have the right to submit them under the project's license.

```bash
git commit -s -m "feat(scanner): add new feature"
```

This adds a `Signed-off-by: Your Name <email@example.com>` line to the commit message.

By signing off, you certify that:

> (a) The contribution was created in whole or in part by me and I have the right to submit it under the open source license indicated in the file; or
>
> (b) The contribution is based upon previous work that, to the best of my knowledge, is covered under an appropriate open source license and I have the right under that license to submit that work with modifications, whether created in whole or in part by me, under the same open source license (unless I am permitted to submit under a different license), as indicated in the file; or
>
> (c) The contribution was provided directly to me by some other person who certified (a), (b) or (c) and I have not modified it.
>
> (d) I understand and agree that this project and the contribution are public and that a record of the contribution (including all personal information I submit with it, including my sign-off) is maintained indefinitely and may be redistributed consistent with this project or the open source license(s) involved.

---

## Pull Request Process

1. **Update documentation** for any user-facing changes
2. **Add tests** for new functionality
3. **Ensure all checks pass**:
   - `ruff check`
   - `ruff format --check`
   - `bandit -r backend/ modules/`
   - `mypy backend/`
   - `pytest`
4. **Sign off** your commits (`git commit -s`)
5. **Request review** from maintainers
6. **Address feedback** promptly

### PR Title Format

Use conventional commit format in PR title:
- `feat(scanner): add MQTT support`
- `fix(firmware): handle extraction timeout`
- `docs: update architecture diagram`

### Review Criteria

- Code quality and style
- Test coverage
- Security implications
- Documentation completeness
- Backward compatibility

---

## Recognition

Contributors will be acknowledged in:
- Release notes
- CONTRIBUTORS.md (auto-generated)
- GitHub contributors graph

---

## Questions?

- Open a [Discussion](https://github.com/mrcyberharsh/iot-hunter/discussions)
- Email: manager.prachi@zohomail.in
- Check existing [Issues](https://github.com/mrcyberharsh/iot-hunter/issues)

---

*Thank you for contributing to IoT Hunter! 🛡️*