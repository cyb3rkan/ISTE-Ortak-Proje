"""
The strict split between the two administrator levels.

* manager (stored admin): user and analyst accounts, SOC requests, the
  announcement, and the audit records about those.
* system (env bootstrap admin): who is an administrator, the accounts of
  administrators, deletion of any account, and the system itself.
* Neither level analyses IOCs, nor stores or checks provider keys.

Every rule is tried with each caller and each kind of target, and again with
the role changing between the check and the write.
"""
from __future__ import annotations

import secrets
import time
from datetime import datetime, timezone

import pytest

from ioc_enricher.models.ioc import IOCType
from ioc_enricher.models.result import EnrichmentResult, RiskLevel, RiskScore, ScoreBreakdown
from ioc_enricher.web.api.deps import get_enrichment_service
from ioc_enricher.web.api.security.account_store import AuditEntry, UsernameTaken
from ioc_enricher.web.api.security.provider_key_vault import generate_key
from ioc_enricher.web.report_store import ReportStore
from ioc_enricher.web.service import EnrichmentService

from .test_admin_levels_api import (  # noqa: F401  (fixtures)
    _API, _API_KEY, _PASSWORD, _account, _actions, _as, _change_after_first_read, _enable_mfa,
    _err, _login, _snapshot, _sql, _together, build, env, hashes,
)

_CALLERS = (None, "member", "soc", "boss", "root")
_ROLES = ("user", "analyst", "admin")
_USERS = f"{_API}/admin/users"
_KEYS = f"{_API}/me/provider-keys"
_ENRICH = (f"{_API}/enrich", {"ioc": "8.8.8.8"})
_BATCH = (f"{_API}/enrich/batch", {"iocs": ["8.8.8.8", "1.1.1.1"]})

#: Operations on one account: name -> (path, body, success status).
_ACCOUNT_OPS = {
    "status": ("status", {"is_active": False}, 200),
    "sessions": ("sessions/revoke", None, 200),
    "password": ("password-reset", None, 202),
    "mfa": ("mfa/reset", None, 200),
}


def _op(env, name, headers, user_id):
    path, body, _ = _ACCOUNT_OPS[name]
    return env.client.post(f"{_USERS}/{user_id}/{path}", json=body, headers=headers)


def _set_role(env, headers, user_id, role):
    return env.client.post(f"{_USERS}/{user_id}/role", json={"role": role}, headers=headers)


def _request_soc(env, user_id):
    _sql(env, "UPDATE users SET requested_role = 'analyst' WHERE id = ?", user_id)


def _refusal(who, target_role):
    """The status and code of an operation this caller may not do there."""
    if who is None:
        return 401, "authentication-required"
    if who in ("member", "soc"):
        return 403, "authentication-forbidden"
    return 403, "admin-protected" if who == "boss" else "manager-admin-required"


# --- account operations: every caller, every kind of target ------------------------------

@pytest.mark.parametrize("target_role", _ROLES)
@pytest.mark.parametrize("name", list(_ACCOUNT_OPS))
def test_account_operations(env, name, target_role):
    target = env.ids["target"]
    env.store.set_role(target, target_role)
    _enable_mfa(env, target)
    headers = {who: _as(env, who) for who in _CALLERS}
    allowed = "root" if target_role == "admin" else "boss"
    before = _snapshot(env)
    for who in _CALLERS:
        if who != allowed:
            resp = _op(env, name, headers[who], target)
            assert (resp.status_code, _err(resp)) == _refusal(who, target_role), who
    assert _snapshot(env) == before and env.mailer.sent == []
    assert _op(env, name, headers[allowed], target).status_code == _ACCOUNT_OPS[name][2]
    assert len(_actions(env)) == 1


@pytest.mark.parametrize("new_role", _ROLES)
@pytest.mark.parametrize("target_role", _ROLES)
def test_role_changes(env, target_role, new_role):
    target = env.ids["target"]
    env.store.set_role(target, target_role)
    headers = {who: _as(env, who) for who in _CALLERS}
    # Anything to do with the admin role is the system admin's, the rest a manager's.
    allowed = "root" if "admin" in (target_role, new_role) else "boss"
    before = _snapshot(env)
    for who in _CALLERS:
        if who != allowed:
            resp = _set_role(env, headers[who], target, new_role)
            assert (resp.status_code, _err(resp)) == _refusal(who, target_role), who
    assert _snapshot(env) == before
    resp = _set_role(env, headers[allowed], target, new_role)
    assert resp.status_code == 200 and resp.json()["role"] == new_role


@pytest.mark.parametrize("decision, role", [("approve", "analyst"), ("reject", "user")])
def test_soc_requests_are_decided_by_managers_only(env, decision, role):
    target = env.ids["target"]
    _request_soc(env, target)
    headers = {who: _as(env, who) for who in _CALLERS}

    def decide(who):
        return env.client.post(
            f"{_USERS}/{target}/role-request", json={"decision": decision}, headers=headers[who])
    before = _snapshot(env)
    for who in (None, "member", "soc", "root"):
        resp = decide(who)
        assert (resp.status_code, _err(resp)) == _refusal(who, "user"), who
    assert _snapshot(env) == before
    assert env.store.get_by_id(target).requested_role == "analyst"
    resp = decide("boss")
    assert resp.status_code == 200
    assert (resp.json()["role"], resp.json()["requested_role"]) == (role, None)


@pytest.mark.parametrize("target_role", _ROLES)
def test_only_the_system_admin_deletes_and_any_account(env, target_role):
    target = env.ids["target"]
    env.store.set_role(target, target_role)
    headers = {who: _as(env, who) for who in _CALLERS}
    for who in (None, "member", "soc", "boss"):
        resp = env.client.delete(f"{_USERS}/{target}", headers=headers[who])
        assert resp.status_code == (401 if who is None else 403), who
        if who == "boss":
            assert _err(resp) == "system-admin-required"
    assert env.store.get_by_id(target) is not None
    assert env.client.delete(f"{_USERS}/{target}", headers=headers["root"]).status_code == 200
    (entry,) = env.store.list_audit()[0]
    assert entry.detail == f"username=target role={target_role}"


def test_both_levels_list_every_account(env):
    for who in ("boss", "root"):
        users = env.client.get(_USERS, headers=_as(env, who)).json()["users"]
        assert {u["username"] for u in users} == {"member", "soc", "boss", "boss2", "target"}


def test_making_an_admin_settles_the_pending_soc_request(env):
    target = env.ids["target"]
    _request_soc(env, target)
    resp = _set_role(env, _as(env, "root"), target, "admin")
    assert resp.status_code == 200
    assert (resp.json()["role"], resp.json()["requested_role"]) == ("admin", None)
    resp = _set_role(env, _as(env, "root"), target, "user")
    assert (resp.json()["role"], resp.json()["requested_role"]) == ("user", None)


# --- the role changes between the check and the write ------------------------------------

@pytest.mark.parametrize("name", [*_ACCOUNT_OPS, "role"])
def test_admin_demoted_during_a_system_operation(env, monkeypatch, name):
    """The system admin's write must not land on what is now a user."""
    other = env.ids["boss2"]
    _enable_mfa(env, other)
    root = _as(env, "root")
    _change_after_first_read(env, monkeypatch, other, lambda: env.store.set_role(other, "user"))
    resp = _set_role(env, root, other, "analyst") if name == "role" else _op(env, name, root, other)
    assert (resp.status_code, _err(resp)) == (403, "manager-admin-required")
    assert _actions(env) == [] and env.mailer.sent == []
    assert env.store.get_mfa(other) is not None
    record = env.store.get_by_id(other)
    assert (record.role, record.is_active, record.sessions_valid_after) == ("user", True, None)


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_target_promoted_during_a_soc_decision(env, monkeypatch, decision):
    target = env.ids["target"]
    _request_soc(env, target)
    boss = _as(env, "boss")
    _change_after_first_read(env, monkeypatch, target, lambda: _sql(
        env, "UPDATE users SET role = 'admin' WHERE id = ?", target))
    resp = env.client.post(
        f"{_USERS}/{target}/role-request", json={"decision": decision}, headers=boss)
    assert (resp.status_code, _err(resp)) == (403, "admin-protected")
    assert env.store.get_by_id(target).role == "admin" and _actions(env) == []


def test_target_promoted_during_a_manager_role_change(env, monkeypatch):
    target = env.ids["target"]
    boss = _as(env, "boss")
    _change_after_first_read(env, monkeypatch, target, lambda: env.store.set_role(target, "admin"))
    resp = _set_role(env, boss, target, "analyst")
    assert (resp.status_code, _err(resp)) == (403, "admin-protected")
    assert env.store.get_by_id(target).role == "admin"


def test_deletion_records_the_role_of_the_moment(env, monkeypatch):
    """What managers may see depends on it, so a stale role must not be kept."""
    target = env.ids["target"]
    root = _as(env, "root")
    _change_after_first_read(env, monkeypatch, target, lambda: env.store.set_role(target, "admin"))
    assert env.client.delete(f"{_USERS}/{target}", headers=root).status_code == 200
    assert env.store.list_audit()[0][0].detail == "username=target role=admin"


def test_simultaneous_promotion_and_manager_change(env):
    """In whatever order they land, the manager never changes an admin."""
    for _ in range(8):
        target = env.ids["target"]
        env.store.set_role(target, "user")
        calls = [
            lambda: env.store.set_role(target, "admin", audit=AuditEntry("root", None, "role", "user->admin")),
            lambda: env.store.set_role(
                target, "analyst", target_roles=("user", "analyst"), actor_id=env.ids["boss"],
                audit=AuditEntry("boss", env.ids["boss"], "role", "user->analyst")),
        ]
        _together(2, lambda: calls.pop()())
        assert env.store.get_by_id(target).role == "admin"


# --- announcement ----------------------------------------------------------------------------

def test_the_store_takes_announcements_from_stored_admins_only(env):
    entry = AuditEntry("root", None, "announcement-set")
    for actor in (None, env.ids["member"], env.ids["soc"]):
        assert env.store.set_announcement("x", "info", None, actor_id=actor, audit=entry) is None
    assert env.store.set_announcement("x", "info", None, actor_id=env.ids["boss"], audit=entry)
    for actor in (None, env.ids["member"], env.ids["soc"]):
        assert env.store.clear_announcement(actor_id=actor, audit=entry) is False
    assert env.store.get_announcement().message == "x"


# --- what a manager sees in the audit log ----------------------------------------------------

def _record(env, action, target=None, *, actor=None, detail=None):
    """Write a record; *actor* / *target* are account names (None: the env admin / none)."""
    actor_id = env.ids[actor] if actor else None
    env.store.record_audit(
        AuditEntry(actor or "root", actor_id, action, detail), env.ids[target] if target else None)
    return env.store.list_audit()[0][0].id


def _seen(env, who="boss", **params):
    resp = env.client.get(f"{_API}/admin/audit", headers=_as(env, who), params=params)
    assert resp.status_code == 200, resp.text
    page = resp.json()
    if "limit" not in params and "offset" not in params:
        assert page["total"] == len(page["entries"])
    return [e["id"] for e in page["entries"]]


_SELF = ("mfa-enable", "mfa-disable", "mfa-throttled", "provider-key-duplicate",
         "role-request-submitted")
_ON_ACCOUNT = ("role-request", "status", "sessions-revoke", "password-reset-email", "mfa-reset")


def test_manager_sees_user_operations_and_announcements_only(env):
    shown, hidden = [], []
    for action in _ON_ACCOUNT:
        for target in ("member", "soc"):
            shown.append(_record(env, action, target, actor="boss"))
            shown.append(_record(env, action, target))  # by the system admin, in the past
        hidden.append(_record(env, action, "boss2"))
        hidden.append(_record(env, action, "boss"))
        hidden.append(_record(env, action))  # no target: whose account it was is unknown
    shown.append(_record(env, "announcement-set", actor="boss"))
    shown.append(_record(env, "announcement-clear"))
    shown.append(_record(env, "announcement-delete", actor="boss"))
    for action in ("registration", "cache-clear", "audit-export", "something-new"):
        hidden.append(_record(env, action))
        hidden.append(_record(env, action, "member", actor="boss"))
    assert _seen(env) == sorted(shown, reverse=True)
    assert _seen(env, "root", limit=200) == sorted(shown + hidden, reverse=True)


@pytest.mark.parametrize("action", _SELF)
def test_self_service_records_are_judged_by_who_acted(env, action):
    shown = [
        _record(env, action, "member", actor="member"),
        _record(env, action, "soc", actor="soc"),
        _record(env, action, actor="member"),  # no target, but the actor is known
    ]
    _record(env, action, "boss", actor="boss")   # an admin's own
    _record(env, action, actor="boss2")          # the same, without a target
    _record(env, action)                         # the env admin's own
    _record(env, action, "member")               # nobody knows who
    env.ids["ghost"] = 9999
    _record(env, action, "ghost", actor="ghost")  # an account nothing is known about
    _record(env, action, actor="ghost")
    assert _seen(env) == sorted(shown, reverse=True)
    assert len(_seen(env, "root")) == 9


def test_real_self_service_events(env):
    """Through the real routes: a user's own deletion is shown."""
    resp = env.client.request("DELETE", f"{_API}/me", headers=_as(env, "member"),
                              json={"current_password": _PASSWORD})
    assert resp.status_code == 200, resp.text
    submitted = env.client.post(
        f"{_API}/me/role-request", headers=_as(env, "target"), json={"role": "analyst"})
    assert submitted.status_code == 200
    assert _actions(env) == ["role-request-submitted", "account-self-delete"]
    assert len(_seen(env)) == 2


def test_records_from_a_time_as_admin_stay_hidden(env):
    root, boss, target = _as(env, "root"), _as(env, "boss"), env.ids["target"]
    before = [_record(env, "status", "target", actor="boss"),
              _record(env, "mfa-enable", "target", actor="target")]
    assert _seen(env) == before[::-1]
    assert _set_role(env, root, target, "admin").status_code == 200
    # An administrator now: nothing about the account is shown.
    _record(env, "mfa-enable", "target", actor="target")
    _record(env, "status", "target")
    assert _seen(env) == []
    assert _set_role(env, root, target, "user").status_code == 200
    # The time before and after is shown again; the time as admin is not, nor
    # are the two changes themselves.
    after = [_record(env, "mfa-disable", "target", actor="target")]
    assert _set_role(env, boss, target, "analyst").status_code == 200
    after.append(env.store.list_audit()[0][0].id)
    assert _seen(env) == sorted(before + after, reverse=True)


def test_records_before_the_first_known_demotion_stay_hidden(env):
    """An account that was an admin before its role changes were recorded."""
    _record(env, "sessions-revoke", "boss2")
    assert _set_role(env, _as(env, "root"), env.ids["boss2"], "analyst").status_code == 200
    later = _record(env, "status", "boss2", actor="boss")
    assert _seen(env) == [later]


def test_deleted_accounts(env):
    root = _as(env, "root")
    shown = [_record(env, "status", "target", actor="boss"),
             _record(env, "mfa-enable", "target", actor="target")]
    _record(env, "mfa-enable", "boss2", actor="boss2")
    _record(env, "status", "boss2")
    for name in ("target", "boss2"):
        assert env.client.delete(
            f"{_USERS}/{env.ids[name]}?release_username=true", headers=root).status_code == 200
        if name == "target":
            shown.append(env.store.list_audit()[0][0].id)
    # An account gone without a record of its role: shown only when a stored
    # admin acted (they never could on an admin), not for the system admin.
    env.ids["ghost"] = 9999
    shown.append(_record(env, "status", "ghost", actor="boss"))
    _record(env, "status", "ghost")
    assert _seen(env) == sorted(shown, reverse=True)


def test_filters_reveal_nothing_hidden(env):
    ids = env.ids
    _record(env, "mfa-enable", "boss2", actor="boss2")
    _record(env, "status", "boss2")
    for action in ("registration", "cache-clear", "audit-export"):
        _record(env, action, actor="boss2")
    visible = _record(env, "status", "member", actor="boss2")
    member = _record(env, "mfa-enable", "member", actor="member")
    assert _seen(env, account_id=ids["boss2"]) == [visible]
    assert _seen(env, account_id=ids["member"]) == [member, visible]
    # The same answer as for an account that never existed.
    assert _seen(env, account_id=ids["boss"]) == _seen(env, account_id=99999) == []
    assert _seen(env, action=["registration", "cache-clear", "audit-export"]) == []
    assert _seen(env, action="mfa-enable") == [member]
    assert _seen(env, action="mfa-enable", account_id=ids["boss2"]) == []
    assert _seen(env, since="2020-01-01T00:00:00Z", account_id=ids["boss2"]) == [visible]
    page = env.client.get(f"{_API}/admin/audit", headers=_as(env, "boss"),
                          params={"limit": 1, "offset": 1}).json()
    assert (page["total"], [e["id"] for e in page["entries"]]) == (2, [visible])
    assert len(_seen(env, "root", account_id=ids["boss2"])) == 6


def test_the_manager_view_stays_fast_on_a_large_log(env):
    rows = [(i, "boss", env.ids["boss"], env.ids["member"], "status", "x") for i in range(30_000)]
    rows += [(i, "root", None, env.ids["target"], "role",
              "user->admin" if i % 2 else "admin->user") for i in range(200)]
    env.store._run(lambda conn: conn.executemany(
        "INSERT INTO admin_audit (at, actor, actor_account_id, target_id, action, detail) "
        "VALUES (?, ?, ?, ?, ?, ?)", rows))
    started = time.perf_counter()
    _, total = env.store.list_audit(manager_view=True)
    assert total == 30_000
    assert time.perf_counter() - started < 5


# --- administrators do not analyse ------------------------------------------------------------

@pytest.fixture()
def keyed(build):  # noqa: F811
    env = build(provider_key_encryption_key=generate_key(), auth_enabled=True, api_keys=[_API_KEY])
    env.checked = []
    env.app.state.provider_key_checker = lambda p, key: env.checked.append(p) or "verified"
    return env


def _save_key(env, headers, key="vt" + "0" * 40, provider="virustotal"):
    return env.client.post(f"{_KEYS}/{provider}", json={"api_key": key}, headers=headers)


@pytest.mark.parametrize("url, body", [_ENRICH, _BATCH])
def test_who_may_analyse(keyed, url, body):
    for who, name in (("member", "virustotal"), ("soc", "abuseipdb")):
        assert _save_key(keyed, _as(keyed, who), provider=name).status_code == 200
    for who in _CALLERS:
        resp = keyed.client.post(url, json=body, headers=_as(keyed, who))
        if who in ("member", "soc"):
            assert resp.status_code == 200, resp.text
        elif who is None:
            assert resp.status_code == 401
        else:
            assert (resp.status_code, _err(resp)) == (403, "admin-analysis-not-allowed")
            # Refused before anything else is looked at.
            invalid = keyed.client.post(url, json={}, headers=_as(keyed, who))
            assert _err(invalid) == "admin-analysis-not-allowed"
    # Two accounts got as far as the service, each in its own cache.
    spaces = {c["cache_namespace"] for c in keyed.service.enrich_contexts}
    assert len(spaces - {None}) == 2  # (the fake batch adds a None per IOC)
    # The server-to-server path is as before: the server keys.
    assert keyed.client.post(url, json=body, headers={"X-API-Key": _API_KEY}).status_code == 200
    assert keyed.service.enrich_contexts[-1]["credentials"] is None


def test_admins_neither_save_nor_check_keys(keyed):
    for who in ("boss", "root"):
        headers = _as(keyed, who)
        for resp in (_save_key(keyed, headers),
                     keyed.client.post(f"{_KEYS}/virustotal/check", headers=headers)):
            assert (resp.status_code, _err(resp)) == (403, "admin-analysis-not-allowed")
    assert keyed.checked == [] and _sql(keyed, "SELECT * FROM provider_keys") == []
    assert _save_key(keyed, {}).status_code == 401


def test_refused_analysis_costs_no_quota(build):  # noqa: F811
    env = build(provider_key_encryption_key=generate_key(), rate_limit_enabled=True,
                daily_ioc_quota=1)
    env.app.state.provider_key_checker = lambda p, key: "verified"
    member = _as(env, "member")
    assert _save_key(env, member).status_code == 200
    env.store.set_role(env.ids["member"], "admin")
    for _ in range(3):
        assert env.client.post(_ENRICH[0], json=_ENRICH[1], headers=member).status_code == 403
    env.store.set_role(env.ids["member"], "user")
    assert env.client.post(_ENRICH[0], json=_ENRICH[1], headers=member).status_code == 200


def test_keys_outlive_the_admin_role(keyed):
    member, root = _as(keyed, "member"), _as(keyed, "root")
    user_id = keyed.ids["member"]
    assert _save_key(keyed, member).status_code == 200
    assert _save_key(keyed, member, provider="otx").status_code == 200
    stored = _sql(keyed, "SELECT * FROM provider_keys ORDER BY provider")
    assert _set_role(keyed, root, user_id, "admin").status_code == 200
    assert _sql(keyed, "SELECT * FROM provider_keys ORDER BY provider") == stored
    assert _err(keyed.client.post(_ENRICH[0], json=_ENRICH[1], headers=member)) == \
        "admin-analysis-not-allowed"
    # Still listed, and their owner may delete them.
    listed = keyed.client.get(_KEYS, headers=member).json()["keys"]
    assert {k["provider"] for k in listed if k["status"] == "verified"} == {"virustotal", "otx"}
    assert keyed.client.delete(f"{_KEYS}/otx", headers=member).status_code == 200
    assert _set_role(keyed, root, user_id, "analyst").status_code == 200
    assert keyed.client.post(_ENRICH[0], json=_ENRICH[1], headers=member).status_code == 200
    assert set(keyed.service.enrich_contexts[-1]["credentials"]) == {"virustotal"}


@pytest.mark.parametrize("answer", ["verified", "invalid", "rate_limited"])
@pytest.mark.parametrize("route, stored", [("save", False), ("save", True), ("check", True)])
def test_promotion_while_a_key_is_tried(keyed, route, stored, answer):
    member, user_id = _as(keyed, "member"), keyed.ids["member"]
    if stored:
        assert _save_key(keyed, member, "old" + "1" * 40).status_code == 200
        _sql(keyed, "UPDATE provider_keys SET checked_at = 1")
    before = _sql(keyed, "SELECT * FROM provider_keys")

    def checker(provider, key):
        keyed.store.set_role(user_id, "admin")
        return answer
    keyed.app.state.provider_key_checker = checker
    resp = _save_key(keyed, member) if route == "save" else keyed.client.post(
        f"{_KEYS}/virustotal/check", headers=member)
    if route == "save" and answer != "verified":
        assert resp.status_code in (422, 503)  # the provider's refusal; nothing to store
    else:
        assert (resp.status_code, _err(resp)) == (403, "admin-analysis-not-allowed")
    assert _sql(keyed, "SELECT * FROM provider_keys") == before


def test_the_store_writes_no_key_result_for_an_admin(keyed):
    boss, store = keyed.ids["boss"], keyed.store
    assert not store.save_verified_provider_key(
        boss, "otx", b"n", b"c", last4=None, fingerprint="f", replaces=None)
    store.save_provider_key(boss, "otx", b"n", b"c", last4=None)
    (record,) = store.list_provider_keys(boss)
    assert not store.save_verified_provider_key(
        boss, "otx", b"n2", b"c2", last4=None, fingerprint="f", replaces=record)
    assert not store.set_provider_key_status(boss, "otx", "verified")
    assert store.list_provider_keys(boss) == [record]


def test_promotion_during_a_batch(keyed):
    """The batch that has begun may finish; a new request is refused."""
    member = _as(keyed, "member")
    assert _save_key(keyed, member).status_code == 200
    real = keyed.service.enrich_batch

    def promoted_meanwhile(*args, **kwargs):
        keyed.store.set_role(keyed.ids["member"], "admin")
        return real(*args, **kwargs)
    keyed.service.enrich_batch = promoted_meanwhile
    assert keyed.client.post(_BATCH[0], json=_BATCH[1], headers=member).status_code == 200
    for url, body in (_BATCH, _ENRICH):
        resp = keyed.client.post(url, json=body, headers=member)
        assert (resp.status_code, _err(resp)) == (403, "admin-analysis-not-allowed")


# --- deleting: the username, and a new account of the same name -------------------------------

@pytest.mark.parametrize("query, released", [
    ("", False), ("?release_username=false", False), ("?release_username=true", True)])
def test_release_username(env, query, released):
    root, target = _as(env, "root"), env.ids["target"]
    resp = env.client.delete(f"{_USERS}/{target}{query}", headers=root)
    assert resp.status_code == 200 and resp.json() == {"deleted": True, "id": target}
    (entry,) = env.store.list_audit()[0]
    assert entry.detail == "username=target role=user" + (
        " username_released=true" if released else "")
    if released:
        assert _account(env, "TARGET") != target
    else:
        with pytest.raises(UsernameTaken):
            _account(env, "target")


def test_release_username_is_a_boolean_and_the_system_admins(env):
    url = f"{_USERS}/{env.ids['target']}?release_username="
    assert env.client.delete(url + "belki", headers=_as(env, "root")).status_code == 422
    assert env.client.delete(url + "true", headers=_as(env, "boss")).status_code == 403
    assert env.store.get_by_id(env.ids["target"]) is not None


class _CachingEnricher:
    """Caches per namespace, like the real one; counts the full lookups."""

    def __init__(self):
        self.cache, self.lookups = set(), []

    def has_cached(self, ioc, namespace):
        return (namespace, ioc) in self.cache

    def enrich(self, raw_ioc, save_report=None, use_cache=True, credentials=None,
               cache_namespace=None, **_):
        if not self.has_cached(raw_ioc, cache_namespace):
            self.lookups.append(cache_namespace)
            self.cache.add((cache_namespace, raw_ioc))
        return EnrichmentResult(
            ioc=raw_ioc, ioc_type=IOCType.IPV4, provider_results={},
            risk_score=RiskScore(score=5, level=RiskLevel.LOW, breakdown=ScoreBreakdown(),
                                 reasons=[], active_data_points=[], detection_confidence=0.1),
            execution_time=0.1, timestamp=datetime(2026, 12, 1, tzinfo=timezone.utc))


def test_a_new_account_of_the_same_name_inherits_nothing(keyed, tmp_path):
    env, enricher, key = keyed, _CachingEnricher(), "vt" + secrets.token_hex(30)
    service = EnrichmentService(
        enricher=enricher, report_store=ReportStore(base_dir=tmp_path / "reports"))
    env.app.dependency_overrides[get_enrichment_service] = lambda: service
    body = {"ioc": "8.8.8.8", "save_report_format": "json"}

    login = env.client.post(f"{_API}/auth/login", json={"username": "target", "password": _PASSWORD})
    old = {"Authorization": f"Bearer {login.json()['access_token']}"}
    cookies = "; ".join(f"{k}={v}" for k, v in login.cookies.items())
    csrf = login.cookies["ioc_csrf_token"]
    env.client.cookies.clear()
    assert _save_key(env, old, key).status_code == 200
    for _ in range(2):  # the second one comes from the cache
        saved = env.client.post(_ENRICH[0], json=body, headers=old)
        assert saved.status_code == 200, saved.text
    assert len(enricher.lookups) == 1
    report = f"{_API}/reports/{saved.json()['report_id']}"
    assert env.client.get(report, headers=old).status_code == 200

    first = env.ids["target"]
    assert env.client.delete(
        f"{_USERS}/{first}?release_username=true", headers=_as(env, "root")).status_code == 200
    # The same name, e-mail, password and even the same stored hash.
    second = _account(env, "target")
    assert second != first and env.store.get_by_id(second).password_hash == env.hash

    # Old sessions: neither the access token nor the refresh cookie works.
    assert env.client.get(f"{_API}/auth/me", headers=old).status_code == 401
    refresh = env.client.post(f"{_API}/auth/refresh", headers={
        "Cookie": cookies, "X-CSRF-Token": csrf})
    assert refresh.status_code == 401
    # Old keys: none; nothing can be analysed with them.
    new = _as(env, "target")
    listed = env.client.get(_KEYS, headers=new).json()["keys"]
    assert {k["status"] for k in listed} == {"not_configured"}
    assert _err(env.client.post(_ENRICH[0], json=body, headers=new)) == "provider-key-required"
    # Old reports: not found. Old cache: not used, even with the same key.
    assert env.client.get(report, headers=new).status_code == 404
    assert _save_key(env, new, key).status_code == 200
    assert env.client.post(_ENRICH[0], json=body, headers=new).status_code == 200
    assert len(enricher.lookups) == 2 and len(set(enricher.lookups)) == 2
