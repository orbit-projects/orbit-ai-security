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
"""Tests for default-deny tool policy and bounded content inspection contracts."""

from __future__ import annotations

import asyncio

import pytest

from orbit_ai_security import (
    AllowListToolAuthorizer,
    ContentInspectionRequest,
    ContentInspectionResult,
    ContentKind,
    DenyAllToolAuthorizer,
    SecurityCategory,
    SecurityEffect,
    ToolAuthorizationRequest,
    ToolGrant,
    TrustBoundary,
)


def _request(actor_id: str = "user-1") -> ToolAuthorizationRequest:
    return ToolAuthorizationRequest(
        actor_id=actor_id,
        tool_name="send_payment",
        session_id="session-1",
        source=TrustBoundary.PROVIDER_OUTPUT,
        arguments={"amount": 100, "account": "private-value"},
    )


def test_deny_all_policy_blocks_model_requested_tools() -> None:
    decision = asyncio.run(DenyAllToolAuthorizer().authorize(_request()))

    assert decision.effect is SecurityEffect.DENY
    assert decision.category is SecurityCategory.UNAUTHORIZED
    assert "private-value" not in decision.reason


def test_allow_list_requires_exact_actor_and_tool_grant() -> None:
    authorizer = AllowListToolAuthorizer(
        [ToolGrant(actor_id="user-2", tool_name="send_payment")],
        policy_id="payments-v1",
    )

    decision = asyncio.run(authorizer.authorize(_request()))

    assert decision.effect is SecurityEffect.DENY
    assert decision.policy_id == "payments-v1"


def test_explicit_tool_grant_can_require_human_review() -> None:
    authorizer = AllowListToolAuthorizer(
        [ToolGrant(actor_id="*", tool_name="send_payment", requires_review=True)],
        policy_id="payments-v1",
    )

    decision = asyncio.run(authorizer.authorize(_request()))

    assert decision.effect is SecurityEffect.REQUIRE_REVIEW
    assert decision.category is SecurityCategory.HUMAN_REVIEW


def test_exact_grant_takes_precedence_over_wildcard_review() -> None:
    authorizer = AllowListToolAuthorizer(
        [
            ToolGrant(actor_id="*", tool_name="send_payment", requires_review=True),
            ToolGrant(actor_id="user-1", tool_name="send_payment"),
        ],
        policy_id="payments-v1",
    )

    decision = asyncio.run(authorizer.authorize(_request()))

    assert decision.effect is SecurityEffect.ALLOW
    assert decision.category is SecurityCategory.AUTHORIZED


def test_authorizers_reject_blank_and_oversized_policy_ids() -> None:
    for invalid_policy_id in ("", "   ", "p" * 129):
        with pytest.raises(ValueError, match="policy_id"):
            DenyAllToolAuthorizer(policy_id=invalid_policy_id)
        with pytest.raises(ValueError, match="policy_id"):
            AllowListToolAuthorizer([], policy_id=invalid_policy_id)


def test_content_and_tool_arguments_are_hidden_from_representations() -> None:
    request = _request()
    inspection = ContentInspectionRequest(
        kind=ContentKind.USER_INPUT,
        source=TrustBoundary.USER,
        content="private prompt content",
    )

    assert "private-value" not in repr(request)
    assert "private prompt content" not in repr(inspection)


def test_content_inspection_result_has_explicit_effect_and_safe_reason() -> None:
    result = ContentInspectionResult(
        effect=SecurityEffect.REQUIRE_REVIEW,
        categories=(SecurityCategory.PROMPT_INJECTION,),
        reason="Instructions in retrieved content need review.",
        redacted_content="quoted text removed",
    )

    assert result.effect is SecurityEffect.REQUIRE_REVIEW
    assert result.categories == (SecurityCategory.PROMPT_INJECTION,)
    assert "quoted text removed" not in repr(result)
