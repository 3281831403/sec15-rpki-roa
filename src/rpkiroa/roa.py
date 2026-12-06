"""RPKI ROA validation: payload filtering, VRP construction and route matching."""

from __future__ import annotations

import hashlib
import ipaddress
import json

ERROR = "invalid roa payload"
STAGES = ("payload", "filter", "vrp", "match", "verdict")
AFI = ("ipv4", "ipv6")
TALS = ("afrinic", "apnic", "arin", "lacnic", "ripe")
MAX_BITS = {"ipv4": 32, "ipv6": 128}
MAX_ASN = 4294967295
ORIGIN_MIN = 1
MAX_ROAS = 32
HEX = "0123456789abcdef"


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _integer(value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(ERROR)
    return value


def _network(value, afi):
    text = _text(value, 49)
    try:
        network = ipaddress.ip_network(text, strict=True)
    except ValueError:
        raise ValueError(ERROR)
    if network.version != (4 if afi == "ipv4" else 6):
        raise ValueError(ERROR)
    return network


def _origin(value):
    number = _integer(value)
    if not ORIGIN_MIN <= number <= MAX_ASN:
        raise ValueError(ERROR)
    return number


def canonical_payload(raw):
    """Serialize a payload into compact canonical bytes."""
    return json.dumps(raw, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode(
        "ascii"
    )


def payload_digest(raw):
    """Return the lowercase digest of the canonical payload."""
    return hashlib.sha256(canonical_payload(raw)).hexdigest()


def roa_profile():
    """Report the vocabulary, the limits and the stage list."""
    return {
        "afi": list(AFI),
        "tals": list(TALS),
        "stages": list(STAGES),
        "min_origin": ORIGIN_MIN,
        "max_origin": MAX_ASN,
        "max_roas": MAX_ROAS,
        "max_bits": dict(MAX_BITS),
    }


def parse_payload(raw):
    """Check the envelope, the trusted tals and the route under test."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) != {"afi", "route", "roas", "now", "tals"}:
        raise ValueError(ERROR)
    afi = _text(raw["afi"], 8)
    if afi not in AFI:
        raise ValueError(ERROR)
    now = _integer(raw["now"])
    if now < 0:
        raise ValueError(ERROR)
    tals = raw["tals"]
    if not isinstance(tals, list) or not tals:
        raise ValueError(ERROR)
    if len(set(tals)) != len(tals):
        raise ValueError(ERROR)
    for tal in tals:
        if _text(tal, 16) not in TALS:
            raise ValueError(ERROR)
    route = raw["route"]
    if not isinstance(route, dict) or set(route) != {"prefix", "origin"}:
        raise ValueError(ERROR)
    network = _network(route["prefix"], afi)
    roas = raw["roas"]
    if not isinstance(roas, list) or len(roas) > MAX_ROAS:
        raise ValueError(ERROR)
    return {
        "state": "payload",
        "stage": "payload",
        "stages": list(STAGES[:1]),
        "source": raw,
        "afi": afi,
        "now": now,
        "tals": list(tals),
        "roas": list(roas),
        "route": {
            "prefix": str(network),
            "origin": _origin(route["origin"]),
            "network": network,
        },
        "kept": [],
        "vrps": [],
        "stats": {},
    }


def filter_roas(state):
    """Validate every roa, then drop untrusted tals and expired entries."""
    if state.get("state") != "payload":
        return state
    bits = MAX_BITS[state["afi"]]
    kept = []
    expired = 0
    untrusted = 0
    for roa in state["roas"]:
        if not isinstance(roa, dict) or set(roa) != {
            "asn", "prefix", "max_length", "tal", "expires"
        }:
            raise ValueError(ERROR)
        asn = _integer(roa["asn"])
        if not 0 <= asn <= MAX_ASN:
            raise ValueError(ERROR)
        network = _network(roa["prefix"], state["afi"])
        max_length = _integer(roa["max_length"])
        if not network.prefixlen <= max_length <= bits:
            raise ValueError(ERROR)
        tal = _text(roa["tal"], 16)
        if tal not in TALS:
            raise ValueError(ERROR)
        expires = _integer(roa["expires"])
        if expires < 0:
            raise ValueError(ERROR)
        if tal not in state["tals"]:
            untrusted += 1
            continue
        if expires <= state["now"]:
            expired += 1
            continue
        kept.append(
            {
                "asn": asn,
                "prefix": str(network),
                "network": network,
                "max_length": max_length,
                "tal": tal,
                "expires": expires,
            }
        )
    out = dict(state)
    out["kept"] = kept
    out["stats"] = {"expired": expired, "untrusted": untrusted}
    out["state"] = "filtered"
    out["stage"] = "filter"
    out["stages"] = list(STAGES[:2])
    return out


def build_vrps(state):
    """Turn trusted roas into unique sorted valid roa payload entries."""
    if state.get("state") != "filtered":
        return state
    seen = set()
    duplicates = 0
    vrps = []
    for roa in state["kept"]:
        key = (roa["asn"], roa["prefix"], roa["max_length"])
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        vrps.append(
            {
                "asn": roa["asn"],
                "prefix": roa["prefix"],
                "network": roa["network"],
                "max_length": roa["max_length"],
            }
        )
    vrps.sort(key=lambda item: (item["asn"], item["network"].prefixlen, item["prefix"],
                                item["max_length"]))
    out = dict(state)
    out["vrps"] = vrps
    out["stats"] = dict(state["stats"], duplicates=duplicates)
    out["state"] = "vrped"
    out["stage"] = "vrp"
    out["stages"] = list(STAGES[:3])
    return out


def match_route(state):
    """Decide valid, invalid or notfound from the covering vrps."""
    if state.get("state") != "vrped":
        return state
    route = state["route"]
    network = route["network"]
    covered = [vrp for vrp in state["vrps"] if network.subnet_of(vrp["network"])]
    matched = [
        vrp for vrp in covered if network.prefixlen <= vrp["max_length"]
    ]
    zero = [vrp for vrp in matched if vrp["asn"] == 0]
    valid = [vrp for vrp in matched if vrp["asn"] == route["origin"]]
    if zero:
        result, reason = "invalid", "as0_no_announce"
    elif valid:
        result, reason = "valid", "origin_match"
    elif covered:
        result, reason = "invalid", "origin_or_length"
    else:
        result, reason = "notfound", "no_covering_roa"
    out = dict(state)
    out["result"] = result
    out["reason"] = reason
    out["covered"] = len(covered)
    out["matched"] = len(matched)
    out["state"] = "matched"
    out["stage"] = "match"
    out["stages"] = list(STAGES[:4])
    return out


def _reject(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: index + 1]),
        "prefix": "",
        "origin": 0,
        "result": "",
        "vrps": [],
        "digest": "",
    }


def run_roa(raw):
    """Walk payload, filter, vrp, match and verdict with rollback."""
    if not isinstance(raw, dict):
        return _reject("payload", "malformed_payload")
    try:
        parsed = parse_payload(raw)
    except ValueError:
        return _reject("payload", "malformed_payload")
    try:
        filtered = filter_roas(parsed)
    except ValueError:
        return _reject("filter", "roa_refused")
    try:
        vrped = build_vrps(filtered)
    except ValueError:
        return _reject("vrp", "vrp_refused")
    matched = match_route(vrped)
    return {
        "state": "published",
        "stage": "verdict",
        "reason": matched["reason"],
        "stages": list(STAGES),
        "prefix": matched["route"]["prefix"],
        "origin": matched["route"]["origin"],
        "result": matched["result"],
        "matched": matched["matched"],
        "covered": matched["covered"],
        "vrps": [
            {
                "asn": vrp["asn"],
                "prefix": vrp["prefix"],
                "max_length": vrp["max_length"],
            }
            for vrp in matched["vrps"]
        ],
        "stats": dict(matched["stats"]),
        "digest": payload_digest(raw),
    }