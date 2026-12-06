"""Public smoke tests for the RPKI ROA validation pipeline."""

from __future__ import annotations

import hashlib

import pytest

from rpkiroa import (
    STAGES,
    build_vrps,
    canonical_payload,
    filter_roas,
    match_route,
    parse_payload,
    payload_digest,
    roa_profile,
    run_roa,
)

V4 = "203.0.113.0/24"


def roa(asn=64500, prefix=V4, max_length=24, tal="arin", expires=200):
    return {"asn": asn, "prefix": prefix, "max_length": max_length, "tal": tal,
            "expires": expires}


def payload(prefix=V4, origin=64500, roas=None, now=100, tals=None, afi="ipv4"):
    return {
        "afi": afi,
        "route": {"prefix": prefix, "origin": origin},
        "roas": [roa()] if roas is None else list(roas),
        "now": now,
        "tals": ["arin", "ripe"] if tals is None else list(tals),
    }


def prepared(raw):
    return match_route(build_vrps(filter_roas(parse_payload(raw))))


def test_profile_vocabulary_and_limits():
    front = roa_profile()
    assert front["afi"] == ["ipv4", "ipv6"]
    assert front["tals"] == ["afrinic", "apnic", "arin", "lacnic", "ripe"]
    assert front["min_origin"] == 1 and front["max_origin"] == 4294967295
    assert front["max_roas"] == 32
    assert front["max_bits"] == {"ipv4": 32, "ipv6": 128}
    assert front["stages"] == list(STAGES)


def test_payload_envelope_route_and_tals():
    assert parse_payload(payload())["afi"] == "ipv4"
    for bad in (
        dict(payload(), extra=1),
        payload(afi="ipvx"),
        payload(now=-1),
        payload(origin=0),
        payload(origin=4294967296),
        payload(prefix="203.0.113.5/24"),
        payload(tals=[]),
        payload(tals=["arin", "arin"]),
        payload(tals=["bogus"]),
        dict(payload(), roas=[roa()] * 33),
    ):
        with pytest.raises(ValueError):
            parse_payload(bad)
    assert parse_payload(payload(origin=4294967295))["route"]["origin"] == 4294967295


def test_filter_drops_expired_and_untrusted_roas():
    boundary = filter_roas(parse_payload(payload(roas=[roa(expires=100)])))
    assert boundary["kept"] == [] and boundary["stats"]["expired"] == 1
    future = filter_roas(parse_payload(payload(roas=[roa(expires=101)])))
    assert len(future["kept"]) == 1
    untrusted = filter_roas(parse_payload(payload(roas=[roa(tal="ripe")], tals=["arin"])))
    assert untrusted["kept"] == [] and untrusted["stats"]["untrusted"] == 1
    for bad in (
        [roa(max_length=23)],
        [roa(max_length=33)],
        [roa(tal="bogus")],
        [dict(roa(), extra=1)],
        [roa(asn=-1)],
    ):
        with pytest.raises(ValueError):
            filter_roas(parse_payload(payload(roas=bad)))


def test_vrps_dedupe_and_max_length_boundary():
    kept = filter_roas(parse_payload(payload(roas=[roa(max_length=24)])))
    assert len(kept["kept"]) == 1
    duplicate = [roa(tal="arin"), roa(tal="ripe")]
    built = build_vrps(filter_roas(parse_payload(payload(roas=duplicate))))
    assert len(built["vrps"]) == 1 and built["stats"]["duplicates"] == 1
    assert built["vrps"][0] == {
        "asn": 64500, "prefix": V4, "network": kept["kept"][0]["network"], "max_length": 24
    }
    wide = build_vrps(filter_roas(parse_payload(payload(
        prefix="203.0.113.0/24", roas=[roa(max_length=32)]
    ))))
    assert wide["vrps"][0]["max_length"] == 32


def test_match_valid_invalid_notfound_as0_and_digest():
    assert run_roa(payload())["result"] == "valid"
    assert run_roa(payload(origin=64501))["result"] == "invalid"
    specific = run_roa(payload(prefix="203.0.113.0/25"))
    assert specific["result"] == "invalid" and specific["reason"] == "origin_or_length"
    wider = run_roa(payload(prefix="203.0.0.0/16", roas=[roa()]))
    assert wider["result"] == "notfound"
    zero = run_roa(payload(roas=[roa(asn=0), roa(asn=64500)]))
    assert zero["result"] == "invalid" and zero["reason"] == "as0_no_announce"
    exact = run_roa(payload(roas=[roa(max_length=24)]))
    assert exact["result"] == "valid" and exact["matched"] == 1
    assert canonical_payload({"b": 1, "a": [2, 3]}) == b'{"a":[2,3],"b":1}'
    assert payload_digest(payload()) == hashlib.sha256(canonical_payload(payload())).hexdigest()
    assert prepared(payload())["stage"] == "match"