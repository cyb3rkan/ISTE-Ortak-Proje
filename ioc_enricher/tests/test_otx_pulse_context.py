"""
OTX pulse context: ``tags``, ``malware_families`` and ``industries``.

The web allow-list has carried these three fields for a while, but the OTX
adapter never produced them. They are collected from the pulses of a
``general`` answer:

* deduplicated case-insensitively (first spelling kept), blanks dropped;
* capped per list and per item, so a pulse cannot inflate the payload;
* shape-tolerant: ``malware_families`` items are strings or records
  (``display_name`` / ``name`` / ``id``); anything else is ignored;
* absent when no pulse carries a value — never an invented empty verdict.

Every HTTP call is answered by a local fake: no network, no real key.
"""
from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest

from ioc_enricher.providers import OTXProvider
from ioc_enricher.web.mappers import safe_provider_summary

_KEY = "otx-context-fake-key-41c2"
_IP = "203.0.113.7"
_HASH = "a" * 64

_LOOKUPS = [
    pytest.param("lookup_ip", _IP, id="ipv4"),
    pytest.param("lookup_domain", "example.com", id="domain"),
    pytest.param("lookup_hash", _HASH, id="hash"),
    pytest.param("lookup_url", "https://example.com/x", id="url"),
]

_FIELDS = ("tags", "malware_families", "industries")


class _NoWait:
    def wait(self, provider, max_wait=None, *, credential=None) -> bool:
        return True

    def backoff(self, provider, delay=None, *, credential=None) -> float:
        return 60.0

    def quota_answered(self, provider, *, credential=None) -> None:
        pass


def _lookup(method: str, ioc: str, pulses):
    provider = OTXProvider(api_key=_KEY, timeout=5, rate_limiter=_NoWait())
    body = {"pulse_info": {"count": len(pulses), "pulses": pulses}, "reputation": 0}
    resp = MagicMock()
    resp.status_code = 200
    resp.json.return_value = body
    resp.text = json.dumps(body)
    provider._session.request = MagicMock(return_value=resp)
    return getattr(provider, method)(ioc)


_PULSES = [
    {"name": "Campaign A", "tags": ["cobalt strike", "C2", " c2 ", ""],
     "malware_families": [{"display_name": "Cobalt Strike", "id": "x1"}, "Emotet"],
     "industries": ["Finance", "finance"]},
    {"name": "Campaign B", "tags": ["Phishing", 7, None],
     "malware_families": [{"id": "QakBot"}, {"name": "IcedID"}, {"id": 5}, ["x"]],
     "industries": ["Healthcare"]},
]


@pytest.mark.parametrize("method, ioc", _LOOKUPS)
def test_context_lists_are_collected_from_every_pulse(method, ioc):
    data = _lookup(method, ioc, _PULSES).data
    assert data["tags"] == ["cobalt strike", "C2", "Phishing"]
    assert data["malware_families"] == ["Cobalt Strike", "Emotet", "QakBot", "IcedID"]
    assert data["industries"] == ["Finance", "Healthcare"]


@pytest.mark.parametrize("method, ioc", _LOOKUPS)
def test_no_context_means_no_key(method, ioc):
    data = _lookup(method, ioc, [{"name": "Campaign A"}]).data
    assert not set(_FIELDS) & set(data)


@pytest.mark.parametrize("value", ["cobalt", {"display_name": "x"}, 5, None])
def test_context_fields_that_are_not_lists_are_ignored(value):
    data = _lookup("lookup_ip", _IP, [
        {"name": "A", "tags": value, "malware_families": value, "industries": value},
    ]).data
    assert not set(_FIELDS) & set(data)


def test_context_lists_are_capped():
    pulses = [{"name": f"P{i}", "tags": [f"tag-{i}-{j}" for j in range(10)]} for i in range(10)]
    assert len(_lookup("lookup_ip", _IP, pulses).data["tags"]) == 15


def test_context_items_are_cut():
    data = _lookup("lookup_ip", _IP, [{"name": "A", "tags": ["x" * 500]}]).data
    assert data["tags"] == ["x" * 64]


def test_existing_pulse_fields_are_unchanged():
    data = _lookup("lookup_ip", _IP, _PULSES).data
    assert data["pulse_count"] == 2
    assert data["pulse_references"] == [
        {"name": "Campaign A", "author": None}, {"name": "Campaign B", "author": None},
    ]


def test_context_reaches_the_web_summary():
    data = _lookup("lookup_ip", _IP, _PULSES).data
    out = safe_provider_summary("AlienVault OTX", data)
    assert out["tags"] == ["cobalt strike", "C2", "Phishing"]
    assert out["malware_families"][0] == "Cobalt Strike"
    assert out["industries"] == ["Finance", "Healthcare"]
