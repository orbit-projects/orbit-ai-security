# Copyright 2026-present Orbit Contributors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Explicit tool authorization policies with deny-by-default behavior."""

from __future__ import annotations

from collections.abc import Sequence
from enum import StrEnum
from typing import Annotated, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, JsonValue


class TrustBoundary(StrEnum):
    """Origin classification for content that may influence model or tool behavior."""

    APPLICATION = "application"
    USER = "user"
    RETRIEVED_DOCUMENT = "retrieved_document"
    PROVIDER_OUTPUT = "provider_output"
    TOOL_OUTPUT = "tool_output"


class SecurityEffect(StrEnum):
    """Explicit policy outcome for an inspected input or proposed action."""

    ALLOW = "allow"
    REQUIRE_REVIEW = "require_review"
    DENY = "deny"


class SecurityCategory(StrEnum):
    """Normalized security reason categories that adapters may report."""

    UNAUTHORIZED = "unauthorized"
    AUTHORIZED = "authorized"
    PROMPT_INJECTION = "prompt_injection"
    SENSITIVE_DATA = "sensitive_data"
    UNSAFE_TOOL_CALL = "unsafe_tool_call"
    CONTENT_POLICY = "content_policy"
    HUMAN_REVIEW = "human_review"
    UNKNOWN = "unknown"


class ToolAuthorizationRequest(BaseModel):
    """Sensitive request context used only to decide whether one tool may execute."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    actor_id: Annotated[str, Field(min_length=1, max_length=256)]
    tool_name: Annotated[str, Field(min_length=1, max_length=64)]
    session_id: Annotated[str, Field(min_length=1, max_length=256)]
    source: TrustBoundary
    arguments: dict[str, JsonValue] = Field(repr=False)


class SecurityDecision(BaseModel):
    """Bounded policy outcome that contains no raw prompt or argument values."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    effect: SecurityEffect
    category: SecurityCategory
    policy_id: Annotated[str, Field(min_length=1, max_length=128)]
    reason: Annotated[str, Field(min_length=1, max_length=512)]


class ToolGrant(BaseModel):
    """One explicit actor-to-tool permission; ``*`` grants apply to any actor."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    actor_id: Annotated[str, Field(min_length=1, max_length=256)]
    tool_name: Annotated[str, Field(min_length=1, max_length=64)]
    requires_review: bool = False


class ContentKind(StrEnum):
    """Kind of content passed to a security inspection adapter."""

    USER_INPUT = "user_input"
    RETRIEVED_DOCUMENT = "retrieved_document"
    MODEL_OUTPUT = "model_output"
    TOOL_OUTPUT = "tool_output"


class ContentInspectionRequest(BaseModel):
    """Untrusted content and provenance supplied to an inspection implementation."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    kind: ContentKind
    source: TrustBoundary
    content: Annotated[str, Field(min_length=1, max_length=4_194_304, repr=False)]


class ContentInspectionResult(BaseModel):
    """Bounded inspection outcome; raw evidence should not be copied into reason text."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    effect: SecurityEffect
    categories: Annotated[tuple[SecurityCategory, ...], Field(max_length=32)] = ()
    reason: Annotated[str, Field(min_length=1, max_length=512)]
    redacted_content: str | None = Field(default=None, max_length=4_194_304, repr=False)


def _validated_policy_id(policy_id: str) -> str:
    if not policy_id or not policy_id.strip() or len(policy_id) > 128:
        raise ValueError("policy_id must contain between 1 and 128 non-whitespace characters")
    return policy_id


@runtime_checkable
class ToolAuthorizer(Protocol):
    """Application policy interface required before executing a model-requested tool."""

    async def authorize(self, request: ToolAuthorizationRequest) -> SecurityDecision:
        """Return an explicit allow, review, or deny decision."""


@runtime_checkable
class ContentInspector(Protocol):
    """Application-selected content inspection interface; no heuristic is implicit."""

    async def inspect(self, request: ContentInspectionRequest) -> ContentInspectionResult:
        """Return an explicit inspection result without exposing sensitive evidence."""


class AllowListToolAuthorizer:
    """Authorize only exact actor/tool grants and optionally require human review."""

    def __init__(self, grants: Sequence[ToolGrant], *, policy_id: str) -> None:
        """Create a fixed, auditable set of grants for one application policy."""
        self._policy_id = _validated_policy_id(policy_id)
        self._grants = frozenset(grants)

    async def authorize(self, request: ToolAuthorizationRequest) -> SecurityDecision:
        """Deny unmatched requests and distinguish grants that need human approval."""
        exact_grant = next(
            (
                item
                for item in self._grants
                if item.tool_name == request.tool_name and item.actor_id == request.actor_id
            ),
            None,
        )
        wildcard_grant = next(
            (
                item
                for item in self._grants
                if item.tool_name == request.tool_name and item.actor_id == "*"
            ),
            None,
        )
        grant = exact_grant or wildcard_grant
        if grant is None:
            return SecurityDecision(
                effect=SecurityEffect.DENY,
                category=SecurityCategory.UNAUTHORIZED,
                policy_id=self._policy_id,
                reason="No application policy grants this actor access to the tool.",
            )
        if grant.requires_review:
            return SecurityDecision(
                effect=SecurityEffect.REQUIRE_REVIEW,
                category=SecurityCategory.HUMAN_REVIEW,
                policy_id=self._policy_id,
                reason="This tool action requires explicit human approval.",
            )
        return SecurityDecision(
            effect=SecurityEffect.ALLOW,
            category=SecurityCategory.AUTHORIZED,
            policy_id=self._policy_id,
            reason="An explicit application grant authorizes this tool.",
        )


class DenyAllToolAuthorizer:
    """Safe fallback that denies every model-requested tool action."""

    def __init__(self, *, policy_id: str = "deny-all") -> None:
        """Create a policy that can be safely used when authorization is not configured."""
        self._policy_id = _validated_policy_id(policy_id)

    async def authorize(self, request: ToolAuthorizationRequest) -> SecurityDecision:
        """Deny the request without retaining or displaying its arguments."""
        del request
        return SecurityDecision(
            effect=SecurityEffect.DENY,
            category=SecurityCategory.UNAUTHORIZED,
            policy_id=self._policy_id,
            reason="Tool execution is denied because no allow policy is configured.",
        )
