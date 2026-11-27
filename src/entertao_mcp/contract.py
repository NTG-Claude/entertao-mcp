"""Manifest contract rules, mirrored from ``packages/shared/src/schemas/manifest.ts``.

Pure functions without network access. The cross-runtime conformance fixtures keep them aligned with
the TypeScript definitions (``joinOperationUrl``, ``manifestOperationEndpoints``,
``manifestAccessForOperation``, ``grantsAccess``).
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from .models import ManifestAccessMethod, ManifestEndpoint

# "openapi" is not an endpoint kind of the contract; it is still accepted for older records.
# Every other kind (mcp, docs, unknown values) is never an API target.
API_ENDPOINT_KINDS = frozenset({"api", "openai_compatible", "openapi"})

_VERSION_SEGMENT_RE = re.compile(r"v[0-9]+")

# Same pattern as the shared grantsAccess(): operations that create signed URLs.
_SIGNED_URL_RE = re.compile(
    r"(?:^|[^a-z])pre[-_ ]?sign(?:ed|ing)?(?:[-_ ]?urls?)?(?=$|[^a-z])"
    r"|(?:^|[^a-z])sign(?:ed)?[-_ ]?urls?(?=$|[^a-z])",
    re.IGNORECASE,
)
# Stricter than the shared rule: access tokens, API keys, credentials and sessions. A bare "token(s)"
# stays allowed (LLM token counting); it only counts together with an issuing verb. Matched on lowercase words.
_CREDENTIAL_RE = re.compile(
    r"\b(?:api ?keys?|(?:access|refresh|session|auth|oauth2?|bearer|api|id) ?tokens?"
    r"|client ?secrets?|credentials?|sessions?)\b"
    r"|\b(?:create|issue|mint|generate|refresh|exchange|new) (?:an? )?(?:[a-z0-9]+ )?token\b"
)
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_ACRONYM_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")


def join_operation_url(base: str, path: str) -> str:
    """Join base URL and operation path without double slashes or a doubled path prefix or version segment."""
    b = base.rstrip("/")
    clean_path = "/" + path.lstrip("/")
    base_path = urlparse(b).path.rstrip("/")
    if base_path and (clean_path == base_path or clean_path.startswith(f"{base_path}/")):
        rest = clean_path[len(base_path) :]
        return b if rest in {"", "/"} else f"{b}{rest}"
    last = b.split("/")[-1]
    first = clean_path.split("/")[1]
    if last == first and _VERSION_SEGMENT_RE.fullmatch(last):
        return f"{b}{clean_path[len(first) + 1 :]}"
    return f"{b}{clean_path}"


def manifest_operation_endpoints(endpoints: list[ManifestEndpoint], source: str | None) -> list[ManifestEndpoint]:
    """Endpoints backed by the operation's source, with the researched fallback for specs without servers.

    ``source=None`` (no documented operation, or one without a source) keeps every API endpoint.
    """
    api = [ep for ep in endpoints if ep.kind in API_ENDPOINT_KINDS]
    if source is None:
        return api
    if source == "openai_standard":
        return [ep for ep in api if ep.kind == "openai_compatible"]
    researched = [ep for ep in api if ep.source == "researched"]
    if source == "openapi":
        from_spec = [ep for ep in api if ep.source == "openapi"]
        if from_spec:
            return from_spec
        designated = [ep for ep in api if ep.openapi_fallback is True]
        return designated or researched[:1]
    return api if not researched and len(api) == 1 else researched


def manifest_access_for_operation(access: list[ManifestAccessMethod], source: str | None) -> list[ManifestAccessMethod]:
    """Access entries applicable to an operation's source (entries without ``applies_to`` apply to all)."""
    if not source:
        return access
    return [entry for entry in access if not entry.applies_to or source in entry.applies_to]


def grants_access(path: str, summary: str | None, operation_id: str | None) -> bool:
    """True for operations that create credentials or grant access, whatever the manifest's safety class says."""
    fields = [path, summary or "", operation_id or ""]
    if _SIGNED_URL_RE.search(_CAMEL_RE.sub(r"\1 \2", " ".join(fields))):
        return True
    for field in fields:
        split = _ACRONYM_RE.sub(r"\1 \2", _CAMEL_RE.sub(r"\1 \2", field))
        if _CREDENTIAL_RE.search(re.sub(r"[^a-z0-9]+", " ", split.lower())):
            return True
    return False
