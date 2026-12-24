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

## Local tool authorization

The built-in policies decide whether an actor may use a named tool. They do not inspect content
for prompt injection or sensitive data; those checks require an application-selected inspector.

```python
import asyncio

from orbit_ai_security import (
    AllowListToolAuthorizer,
    DenyAllToolAuthorizer,
    ToolAuthorizationRequest,
    ToolGrant,
    TrustBoundary,
)


async def main() -> None:
    request = ToolAuthorizationRequest(
        actor_id="operator-1",
        tool_name="lookup_order",
        session_id="session-1",
        source=TrustBoundary.PROVIDER_OUTPUT,
        arguments={"order_id": "order-123"},
    )

    default_decision = await DenyAllToolAuthorizer().authorize(request)
    print(default_decision.effect.value)  # deny

    policy = AllowListToolAuthorizer(
        [ToolGrant(actor_id="operator-1", tool_name="lookup_order")],
        policy_id="orders-v1",
    )
    decision = await policy.authorize(request)
    print(decision.effect.value)  # allow


asyncio.run(main())
```

An exact actor/tool grant is required for the allow result. Set `requires_review=True` on a grant
to return a review decision; this package does not implement the human approval workflow.

## Development

Read [CONTRIBUTING.md](CONTRIBUTING.md) before making changes. The [development and release
guide](docs/development.md) documents quality checks and security-contract requirements. Use
deterministic local tests by default. Provider calls, model downloads, paid APIs, and external
services must remain opt-in.

## Security and license

Report vulnerabilities using [SECURITY.md](SECURITY.md). This project is licensed under Apache-2.0; see [LICENSE](LICENSE).
