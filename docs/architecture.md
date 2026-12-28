# Architecture

## Purpose and ownership

Define input and output safety boundaries, prompt-injection handling, sensitive-data detection and redaction, tool authorization, policy enforcement, and audit integration.

This repository owns the named boundary above. It depends on `orbit-ai` for shared AI contracts when needed and must not copy those contracts into a private parallel namespace. Provider-specific behavior, credentials, transport details, and vendor error translation belong in provider adapters.

The initial implementation provides `ContentInspectionRequest` and `ContentInspectionResult`, a
`ContentInspector` protocol, and `ToolAuthorizer` policy contracts. `DenyAllToolAuthorizer` blocks
tool execution unless an application explicitly selects another policy. `AllowListToolAuthorizer`
matches actor and tool grants; a grant can require human review. Exact actor grants take precedence
over wildcard actor grants. Both built-in authorizers require a non-empty, non-whitespace policy
identifier of at most 128 characters.

These contracts do not include a prompt-injection classifier, PII detector, or content safety model.
Detection quality depends on the selected engine, data, language, and threat model. No scanner
should be presented as complete protection. Applications must keep authorization independent from
model output and must not execute a tool merely because an inspector returned a low risk score.

## Contract principles

- Use typed, validated Pydantic v2 models at public data boundaries where validation is required.
- Make ownership, cancellation, retries, timeouts, resource cleanup, and error redaction explicit.
- Keep network services and provider SDKs out of deterministic unit tests.
- Use capability interfaces and small adapters so applications can replace providers.
- Version public contracts deliberately and document compatibility changes.

## Security boundary

Treat prompts, documents, model output, tool results, and provider errors as untrusted input. Do not log secrets, raw credentials, or sensitive prompt and response content by default. Any operation that can invoke tools, spend provider credits, or transmit user data must be explicit and bounded.

## Integration

Applications compose this package with Orbit's existing vector, search, secret, tracing, metrics, and runtime packages where relevant. Dependencies remain optional unless this package cannot fulfill its documented contract without them. Cross-repository integration tests must use local fakes by default; live tests require an explicit marker and documented credentials.
