# Development and release checks

`orbit-ai-security` owns provider-neutral content-inspection and tool-authorization contracts.
Detection engines and provider integrations remain separate implementations; no prompt-injection
or sensitive-data scanner is implicit. Read [the architecture guide](architecture.md) before
changing these security boundaries.

## Local setup

The package supports CPython 3.11 through 3.14. From the workspace root, install the local AI
contracts and development tools:

```bash
python -m pip install -e ./orbit-ai -e './orbit-ai-security[dev]'
```

Run the repository's baseline checks from its root:

```bash
python -m pytest -q
python -m ruff check src tests
python -m ruff format --check src tests
python -m mypy
python -m build
pip-audit --skip-editable --progress-spinner off
```

Keep default tests local and deterministic. Do not place real prompts, customer content, provider
responses, credentials, or private data in fixtures or assertion output.

## Security contract changes

- Preserve `DenyAllToolAuthorizer` as the safe default. Tool execution must remain a separate,
  explicit application action after authorization; a content inspection result does not grant
  permission.
- Preserve exact actor/tool grants and exact-actor precedence over wildcard actor grants. Review
  any policy change for confused-deputy and privilege-expansion effects.
- Keep inspection decisions bounded and avoid copying raw prompts, tool arguments, or sensitive
  evidence into reason text, diagnostics, or logs. Treat `redacted_content` as potentially
  sensitive application data.
- Keep content and argument limits aligned with the public models. Clearly document that model
  output and retrieved/tool content are untrusted and that no detector provides complete protection.
- Add focused deterministic tests for allow, deny, human-review, wildcard precedence, malformed
  input, bounds, and repr/output redaction when behavior changes.
- Update the changelog and migration guidance when public fields, decision categories, grant
  precedence, or authorization behavior changes. Review compatibility with `orbit-ai` and agent
  consumers.

## Release readiness

This repository is in pre-alpha development and has no published release. CI validates the source
checkout on CPython 3.11–3.14, builds package artifacts, and audits installed dependencies; it does
not install built artifacts or publish a package.

Before a release:

- Align the version and dated changelog entry. Review the Python range, Pydantic and `orbit-ai`
  bounds, Apache-2.0 metadata, and wheel/source contents.
- Require the hosted Python 3.11–3.14 matrix on the release commit, including security-policy tests,
  lint/format checks, strict typing, artifact builds, and dependency audit.
- Install wheel and source distributions in clean environments. Verify public policy contracts and
  `py.typed` are packaged and runtime installation does not include development tools or detection
  engines that are not declared as dependencies.
- Review deny-by-default behavior, grant precedence, review outcomes, sensitive-field repr behavior,
  and limits. Record what was tested without describing the package as a prompt-injection detector,
  complete PII scanner, or substitute for application authorization.
- Verify package ownership, release permissions, and protected publishing controls. Use artifact
  provenance and short-lived credentials where supported.

Until artifacts and publishing controls are verified, do not publish from a local checkout or claim
that these contracts provide complete detection or execution protection.
