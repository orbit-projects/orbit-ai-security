# Changelog

All notable changes to `orbit-ai-security` are documented here.

## [0.1.0a1] - Unreleased

### Changed

- Remove workspace-specific sibling checkout instructions from the README and development guides.
- Validate policy identifiers when either built-in authorizer is constructed.
- Point package metadata source, issue, and documentation links to the Orbit Projects repository.

### Added

- Added a local example for deny-all, explicit actor/tool grants, and review decisions.
- Established the initial repository boundary and development policy.
- Use the upstream Orbit AI repository in CI, skip editable workspace dependencies during audit,
  and upgrade setuptools before the Python 3.11 audit.
- Added bounded content-inspection and tool-authorization models with explicit decisions.
- Added deny-all and actor/tool allow-list policies, including optional human approval gates.
- Corrected the unpublished package installation instructions and added development/release gates
  for the security contracts.
