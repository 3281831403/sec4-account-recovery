"""Account recovery flow primitives.

The workflow is deliberately small and dependency free.  A store is a plain
mapping with the following shape::

    {
        "accounts": {
            "alice": {
                "credentials": [
                    {"id": "pw-1", "kind": "password", "active": True},
                    {"id": "sess-1", "kind": "session", "active": True},
                    {"id": "tok-1", "kind": "token", "active": True},
                ]
            }
        },
        "recovery_requests": {},
        "recovery_cooldowns": {},
        "audit": [],
        "seq": 0,
        "policy": {...},
    }

``start`` accepts a channel argument that may be one proof, an iterable of
proofs, a mapping of channel names to proofs, or a context mapping with
``channels``/``verified`` plus ``session`` and ``device``.  A proof may be a
channel name or a mapping with a ``channel`` (or ``type``/``kind``/``name``)
and a ``proof`` (or ``value``/``id``) value.  The request context is carried in
the same mapping so the flow can bind it to the original session and device.

The policy keys used by this module are ``min_channels``,
``cooldown_seconds``, ``require_channel_independence``, ``require_audit``,
``require_session_binding`` and ``require_device_binding``.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterable, Mapping

DEFAULT_MIN_CHANNELS = 2
_BINDING_KEYS = {
    "session",
    "session_id",
    "device",
    "device_id",
    "context",
    "channels",
    "verified",
}


def _as_int(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _text(value):
    if value is None:
        return ""
    return str(value).strip()


def _policy_int(policy, key, default):
    if not isinstance(policy, Mapping):
        return default
    return _as_int(policy.get(key, default), default)


def _channel_name(item):
    if isinstance(item, Mapping):
        for key in ("channel", "type", "kind", "name"):
            value = _text(item.get(key))
            if value:
                return value.casefold()
        return ""
    return _text(item).casefold()


def _channel_items(verified):
    """Yield raw channel proof items from the supported input shapes."""
    if isinstance(verified, Mapping):
        for key in ("verified", "channels"):
            if key in verified:
                yield from _channel_items(verified[key])
                return
        for name, proof in verified.items():
            if name in _BINDING_KEYS:
                continue
            if isinstance(proof, Mapping):
                item = dict(proof)
                item.setdefault("channel", name)
                yield item
            else:
                yield {"channel": name, "proof": proof}
        return

    if isinstance(verified, str):
        yield {"channel": verified, "proof": verified}
        return

    if isinstance(verified, Iterable):
        for item in verified:
            if isinstance(item, Mapping):
                yield item
            elif isinstance(item, str):
                yield {"channel": item, "proof": item}
            elif item is not None:
                value = _text(item)
                yield {"channel": value, "proof": value}


def _proof_items(verified):
    """Normalize channel evidence, preserving every supplied entry."""
    items = []
    for raw in _channel_items(verified):
        name = _channel_name(raw)
        if not name:
            continue
        proof = raw.get("proof", raw.get("value", raw.get("id", name)))
        if proof is None or not _text(proof):
            continue
        item = dict(raw)
        item["channel"] = name
        item["proof"] = _text(proof)
        items.append(item)
    return items


def _first_text(source, keys):
    if not isinstance(source, Mapping):
        return ""
    for key in keys:
        value = _text(source.get(key))
        if value:
            return value
    return ""


def _binding_context(channel, entropy):
    """Read the session and device carried by the channel context."""
    sources = []
    if isinstance(channel, Mapping):
        sources.append(channel)
        if isinstance(channel.get("context"), Mapping):
            sources.append(channel["context"])
    elif isinstance(channel, Iterable) and not isinstance(channel, str):
        for item in channel:
            if isinstance(item, Mapping):
                sources.append(item)
                if isinstance(item.get("context"), Mapping):
                    sources.append(item["context"])
    if isinstance(entropy, Mapping):
        sources.append(entropy)

    session = ""
    device = ""
    for source in sources:
        if not session:
            session = _first_text(source, ("session", "session_id"))
        if not device:
            device = _first_text(source, ("device", "device_id"))
    return session, device


def _public_request(record):
    copy = dict(record)
    copy["verified"] = [dict(item) for item in record.get("verified", [])]
    return copy


def check_channels(verified, policy) -> bool:
    """Return whether the verified evidence has enough independent channels."""
    proofs = _proof_items(verified)
    if not proofs:
        return False
    required = max(1, _policy_int(policy, "min_channels", DEFAULT_MIN_CHANNELS))
    if len(proofs) < required:
        return False
    if isinstance(policy, Mapping) and policy.get(
        "require_channel_independence", False
    ):
        distinct_channels = {item["channel"] for item in proofs}
        if len(distinct_channels) < required:
            return False
    return True


def check_cooldown(store, account, now, policy) -> bool:
    """Return whether account may start another recovery at this time."""
    last = store.get("recovery_cooldowns", {}).get(_text(account))
    if last is None:
        return True
    elapsed = max(0, now - last)
    window = max(0, _policy_int(policy, "cooldown_seconds", 0))
    return elapsed >= window


def check_binding(request, session, device) -> bool:
    """Return whether the request belongs to this session and device."""
    if not isinstance(request, Mapping):
        return False
    session = _text(session)
    device = _text(device)
    if not session or not device:
        return False
    bound_session = _text(request.get("bound_session"))
    bound_device = _text(request.get("bound_device"))
    if not bound_session or not bound_device:
        return False
    if not hmac.compare_digest(bound_session, session):
        return False
    return hmac.compare_digest(bound_device, device)


def validate_policy(policy) -> list[str]:
    """Return the problems found in a recovery policy."""
    if not isinstance(policy, Mapping):
        return ["policy"]

    issues = []
    if _policy_int(policy, "min_channels", DEFAULT_MIN_CHANNELS) < 2:
        issues.append("single_channel")
    if _policy_int(policy, "cooldown_seconds", 0) <= 0:
        issues.append("no_cooldown")
    if not bool(policy.get("require_audit", False)):
        issues.append("no_audit")
    return issues


def start(store, account, channel, entropy, now, policy) -> dict:
    """Open a recovery request and remember its session and device binding."""
    account = _text(account)
    if not isinstance(store, Mapping) or account not in store.get("accounts", {}):
        return {"ok": False, "error": "unknown_account", "account": account}

    if not check_cooldown(store, account, now, policy):
        return {"ok": False, "error": "cooldown", "account": account}

    proofs = _proof_items(channel)
    if not proofs:
        return {"ok": False, "error": "channels", "account": account}

    session, device = _binding_context(channel, entropy)
    if not session or not device:
        return {"ok": False, "error": "binding", "account": account}

    store["seq"] = _as_int(store.get("seq", 0), 0) + 1
    seed = repr(entropy)
    digest = hashlib.sha256(
        ("%s:%s:%s:%s" % (account, seed, now, store["seq"])).encode("utf-8")
    ).hexdigest()[:10]
    request_id = "rec-%06d-%s" % (store["seq"], digest)

    record = {
        "request_id": request_id,
        "account": account,
        "verified": [dict(item) for item in proofs],
        "bound_session": session,
        "bound_device": device,
        "session": session,
        "device": device,
        "created_at": now,
        "status": "pending",
    }
    store.setdefault("recovery_requests", {})[request_id] = record
    store.setdefault("recovery_cooldowns", {})[account] = now
    if isinstance(policy, Mapping):
        store["policy"] = dict(policy)
    return {
        "ok": True,
        "request_id": request_id,
        "account": account,
        "status": "pending",
        "request": _public_request(record),
    }


def invalidate_credentials(store, account, now) -> int:
    """Revoke every active credential on account and return the count."""
    if not isinstance(store, Mapping):
        return 0
    account_record = store.get("accounts", {}).get(_text(account))
    if not isinstance(account_record, Mapping):
        return 0

    credentials = account_record.get("credentials", [])
    if isinstance(credentials, Mapping):
        values = list(credentials.values())
    elif isinstance(credentials, Iterable) and not isinstance(credentials, str):
        values = list(credentials)
    else:
        values = []

    count = 0
    for credential in values:
        if not isinstance(credential, Mapping):
            continue
        if bool(credential.get("active", True)):
            credential["active"] = False
            credential["revoked_at"] = now
            count += 1
    account_record["credentials_revoked_at"] = now
    return count


def complete(store, request, now) -> dict:
    """Complete a pending recovery request."""
    if not isinstance(store, Mapping) or not isinstance(request, Mapping):
        return {"ok": False, "error": "request"}

    request_id = _text(request.get("request_id") or request.get("id"))
    if not request_id:
        return {"ok": False, "error": "request"}
    record = store.get("recovery_requests", {}).get(request_id)
    if not isinstance(record, Mapping):
        return {"ok": False, "error": "unknown_request"}

    account = _text(record.get("account"))
    claimed_account = _text(request.get("account"))
    if claimed_account and claimed_account != account:
        return {"ok": False, "error": "account", "request_id": request_id}
    if record.get("status") != "pending":
        return {"ok": False, "error": "state", "request_id": request_id}

    policy = store.get("policy", {})
    if not check_channels(record.get("verified"), policy):
        return {"ok": False, "error": "channels", "request_id": request_id}

    require_session = (
        isinstance(policy, Mapping)
        and bool(policy.get("require_session_binding", False))
    )
    require_device = (
        isinstance(policy, Mapping)
        and bool(policy.get("require_device_binding", False))
    )
    claimed_session = _first_text(request, ("session", "session_id"))
    claimed_device = _first_text(request, ("device", "device_id"))
    if require_session and (
        not claimed_session
        or not hmac.compare_digest(
            _text(record.get("bound_session")), claimed_session
        )
    ):
        return {"ok": False, "error": "binding", "request_id": request_id}
    if require_device and (
        not claimed_device
        or not hmac.compare_digest(
            _text(record.get("bound_device")), claimed_device
        )
    ):
        return {"ok": False, "error": "binding", "request_id": request_id}

    invalidated = invalidate_credentials(store, account, now)

    record["status"] = "completed"
    record["completed_at"] = now

    if isinstance(policy, Mapping) and policy.get("require_audit", False):
        store.setdefault("audit", []).append(
            {
                "event": "recovery.completed",
                "request_id": request_id,
                "account": account,
                "invalidated": invalidated,
                "at": now,
            }
        )

    return {
        "ok": True,
        "request_id": request_id,
        "account": account,
        "status": "completed",
        "invalidated": invalidated,
    }


def recovery_batch(requests, store, now) -> dict:
    """Process recovery requests as one batch.

    Every request is judged on its own: one request's outcome never affects
    the verdict of another, and a failure is captured as its own result rather
    than aborting the rest of the batch.
    """
    results = []
    for request in requests:
        try:
            result = complete(store, request, now)
        except Exception as exc:  # isolate per-request failures
            request_id = ""
            try:
                if isinstance(request, Mapping):
                    request_id = _text(
                        request.get("request_id") or request.get("id")
                    )
            except Exception:
                request_id = ""
            result = {
                "ok": False,
                "error": "exception",
                "detail": _text(exc),
                "request_id": request_id,
            }
        results.append(dict(result))
    return {"ok": all(item["ok"] for item in results), "results": results}