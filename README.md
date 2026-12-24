# Orbit AI Security

Security policies and guardrails for Orbit AI applications.

## Scope

Define input and output safety boundaries, prompt-injection handling, sensitive-data detection and redaction, tool authorization, policy enforcement, and audit integration.

## Architecture

See [the architecture guide](docs/architecture.md) for ownership, contracts, security boundaries, and planned integration points. This package follows Orbit's plugin-first design: contracts stay provider-neutral, optional implementations remain replaceable, and provider credentials are never embedded in source or examples.

## Status

This repository is in pre-alpha development. The first version defines Pydantic inspection and tool-authorization contracts, a deny-all safe default, and an explicit actor/tool allow-list with optional human review. It does not claim to detect every prompt injection or sensitive-data pattern; detection engines must be selected and evaluated separately.

## Installation

The package has not been published and targets Python 3.11 through 3.14. Install the sibling AI
contracts and this package from a local Orbit workspace:

```bash
python -m pip install -e ./orbit-ai -e './orbit-ai-security[dev]'
```

## Development

Read [CONTRIBUTING.md](CONTRIBUTING.md) before making changes. The [development and release
guide](docs/development.md) documents quality checks and security-contract requirements. Use
deterministic local tests by default. Provider calls, model downloads, paid APIs, and external
services must remain opt-in.

## Security and license

Report vulnerabilities using [SECURITY.md](SECURITY.md). This project is licensed under Apache-2.0; see [LICENSE](LICENSE).
