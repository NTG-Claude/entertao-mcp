"""Manifest contract rules that go beyond the shared conformance fixtures. Test data only, no network."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from entertao_mcp.audit import UsageAuditLog
from entertao_mcp.contract import grants_access
from entertao_mcp.models import ManifestAccessMethod, ManifestEndpoint, ManifestOperation, ServiceManifest
from entertao_mcp.provider import ProviderCallError, call_gamma_service
from tests.test_security_suite import FakeGammaAdapter, _call_adapter, _make_settings, _op, _sample_manifest

PUBLIC_IP = "93.184.216.34"


async def _call(
    manifest: ServiceManifest,
    tmp_path: Path,
    adapter: FakeGammaAdapter,
    path: str,
    **settings: object,
) -> str:
    res = await call_gamma_service(
        manifest=manifest,
        path=path,
        method="POST",
        body=None,
        settings=_make_settings(tmp_path, **settings),
        adapter=adapter,
        audit_log=UsageAuditLog(tmp_path / "usage.jsonl"),
        resolver=lambda _h, _p: [PUBLIC_IP],
        transport=httpx.MockTransport(lambda _: httpx.Response(200, json={})),
    )
    return res.url


@pytest.mark.parametrize(
    ("path", "summary", "operation_id"),
    [
        ("/v1/objects/presigned-url", None, None),
        ("/v1/objects", "Generate signed URL", None),
        ("/v1/objects", None, "getPreSignedURL"),
        ("/v1/api-keys", None, None),
        ("/v1/keys", None, "createAPIKey"),
        ("/oauth/token", None, None),
        ("/v1/x", "Issue an access token", None),
        ("/v1/x", None, "create_token"),
        ("/v1/credentials", None, None),
        ("/v1/sessions", None, None),
        ("/v1/x", "Create client secret", None),
    ],
)
def test_operations_that_issue_access_are_detected(path: str, summary: str | None, operation_id: str | None) -> None:
    assert grants_access(path, summary, operation_id) is True


@pytest.mark.parametrize(
    ("path", "summary", "operation_id"),
    [
        ("/v1/chat/completions", "Create chat completion", "createChatCompletion"),
        ("/v1/tokenize", "Count tokens", "count_tokens"),
        ("/v1/search", "Search signals", "searchDesigns"),
        ("/v1/embeddings", "Embed text, up to 8000 input tokens", "create_embedding"),
        ("/v1/items", "List items", "list_items"),
    ],
)
def test_ordinary_operations_are_not_flagged(path: str, summary: str, operation_id: str) -> None:
    assert grants_access(path, summary, operation_id) is False


async def test_generic_template_cannot_unlock_an_access_granting_operation(tmp_path: Path) -> None:
    manifest = _sample_manifest(
        operations=[
            _op("/v1/objects/{name}", operation_id="put_object"),
            _op("/v1/objects/presigned-url", operation_id="create_presigned_url"),
        ]
    )
    adapter = _call_adapter()
    with pytest.raises(ProviderCallError, match="create_presigned_url"):
        await _call(manifest, tmp_path, adapter, "/v1/objects/presigned-url")
    # Allowlisting the template is not consent to the access-granting operation.
    with pytest.raises(ProviderCallError, match="create_presigned_url"):
        await _call(
            manifest, tmp_path, adapter, "/v1/objects/presigned-url", allow_operations=frozenset({"put_object"})
        )
    assert adapter.sign_calls == []

    await _call(
        manifest, tmp_path, adapter, "/v1/objects/presigned-url", allow_operations=frozenset({"create_presigned_url"})
    )
    assert len(adapter.sign_calls) == 1


def _dual_host_manifest() -> ServiceManifest:
    """Spec operations on one host, OpenAI-compatible operations on another, each with its own Gamma target."""
    base = _sample_manifest()
    spec_target = base.gamma_requirements[0]
    llm_target = spec_target.model_copy(update={"service_hotkey": "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"})
    operations: list[ManifestOperation] = [
        _op("/users/me", operation_id="me").model_copy(update={"source": "openapi"}),
        _op("/chat/completions", operation_id="chat").model_copy(update={"source": "openai_standard"}),
    ]
    return base.model_copy(
        update={
            "endpoints": [
                ManifestEndpoint(url="https://api.chutes.example", kind="api", source="openapi", verified=True),
                ManifestEndpoint(
                    url="https://llm.chutes.example/v1", kind="openai_compatible", source="researched", verified=True
                ),
            ],
            "allowed_https_hosts": ["api.chutes.example", "llm.chutes.example"],
            "operations": operations,
            "access_methods": [
                ManifestAccessMethod(type="gamma", applies_to=["openapi"], gamma=spec_target),
                ManifestAccessMethod(type="gamma", applies_to=["openai_standard"], gamma=llm_target),
            ],
            "gamma_requirements": [spec_target, llm_target],
        }
    )


@pytest.mark.parametrize(
    ("path", "url", "receiver"),
    [
        ("/users/me", "https://api.chutes.example/users/me", "5CUu1QhvrfyMDBELUPJLt4c7uJFbi7TKqDHkS1Zz41oD4dyP"),
        (
            "/chat/completions",
            "https://llm.chutes.example/v1/chat/completions",
            "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
        ),
        (
            "/v1/chat/completions",
            "https://llm.chutes.example/v1/chat/completions",
            "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
        ),
    ],
)
async def test_operation_source_selects_host_and_gamma_target(
    tmp_path: Path, path: str, url: str, receiver: str
) -> None:
    adapter = _call_adapter()
    assert await _call(_dual_host_manifest(), tmp_path, adapter, path) == url
    assert [c["receiver_ss58"] for c in adapter.sign_calls] == [receiver]
