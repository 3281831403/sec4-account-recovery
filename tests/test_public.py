"""Public acceptance tests for the account recovery flow."""

from recovery2 import (
    check_channels,
    check_cooldown,
    complete,
    recovery_batch,
    start,
)

POLICY = {
    "min_channels": 2,
    "cooldown_seconds": 3600,
    "require_channel_independence": True,
    "require_audit": True,
    "require_session_binding": True,
    "require_device_binding": True,
}


def _store():
    def account(name):
        return {
            "credentials": [
                {"id": "pw-" + name, "kind": "password", "active": True},
                {"id": "sess-" + name, "kind": "session", "active": True},
                {"id": "tok-" + name, "kind": "token", "active": True},
            ]
        }

    return {
        "accounts": {"alice": account("alice"), "bob": account("bob")},
        "recovery_requests": {},
        "recovery_cooldowns": {},
        "audit": [],
        "seq": 0,
        "policy": dict(POLICY),
    }


def _evidence(account="alice", channels=None):
    if channels is None:
        channels = [
            {"channel": "email", "proof": "mail-" + account},
            {"channel": "otp", "proof": "otp-" + account},
        ]
    return {
        "channels": channels,
        "session": "sess-" + account,
        "device": "dev-" + account,
    }


def test_start_recovery_respects_cooldown():
    store = _store()

    first = start(store, "alice", _evidence(), "seed-one", 1000, POLICY)
    second = start(store, "alice", _evidence(), "seed-two", 1001, POLICY)

    assert first["ok"] is True
    assert first["status"] == "pending"
    assert second["ok"] is False
    assert second["error"] == "cooldown"
    assert len(store["recovery_requests"]) == 1


def test_channel_checks_require_distinct_channels():
    assert check_channels(["email", "otp"], POLICY) is True
    assert check_channels(["email"], POLICY) is False
    assert check_channels(
        [
            {"channel": "email", "proof": "first-mail"},
            {"channel": "email", "proof": "second-mail"},
        ],
        POLICY,
    ) is False


def test_cooldown_uses_configured_seconds():
    store = _store()
    started = start(store, "alice", _evidence(), "seed-three", 1000, POLICY)
    assert started["ok"] is True

    assert check_cooldown(store, "alice", 1000, POLICY) is False
    assert check_cooldown(
        store, "alice", 1000 + POLICY["cooldown_seconds"] - 1, POLICY
    ) is False
    assert check_cooldown(
        store, "alice", 1000 + POLICY["cooldown_seconds"], POLICY
    ) is True


def test_complete_revokes_credentials_and_audits():
    store = _store()
    started = start(store, "alice", _evidence(), "seed-four", 1000, POLICY)

    result = complete(store, started["request"], 1001)

    assert result["ok"] is True
    assert result["invalidated"] == 3
    assert all(
        not credential["active"]
        for credential in store["accounts"]["alice"]["credentials"]
    )
    assert store["audit"]
    assert store["audit"][-1]["event"] == "recovery.completed"
    assert store["audit"][-1]["account"] == "alice"


def test_batch_keeps_requests_independent():
    store = _store()
    first = start(store, "alice", _evidence("alice"), "seed-five", 1000, POLICY)
    second = start(
        store,
        "bob",
        _evidence("bob", [{"channel": "email", "proof": "mail-bob"}]),
        "seed-six",
        1000,
        POLICY,
    )

    results = recovery_batch(
        [first["request"], second["request"]], store, 1001
    )["results"]

    assert len(results) == 2
    assert results[0]["ok"] is True
    assert results[1]["ok"] is False
    assert results[1]["request_id"] == second["request_id"]
    assert results[1]["request_id"] != first["request_id"]