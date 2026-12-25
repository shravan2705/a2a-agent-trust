"""Signed agent cards (A2A 1.0, section 8.4).

A card tells you what an agent can do and where to send work. Without a signature, whoever can change the card can
redirect your work. The signature is a JWS over the card in canonical JSON (RFC 8785), without its `signatures` field.
"""
import json
from urllib.parse import urlsplit

import jwt
from jwt import api_jws
from jwt.utils import base64url_decode, base64url_encode

from .keys import ALGORITHM


class CardError(Exception):
    """The card can't be trusted, so don't send this agent anything."""


def _clean(value):
    """Drop empty values, which A2A leaves out before signing. False and 0 stay."""
    if isinstance(value, dict):
        value = {k: c for k, v in value.items() if (c := _clean(v)) is not None}
    elif isinstance(value, list):
        value = [c for v in value if (c := _clean(v)) is not None]
    elif isinstance(value, float):
        raise CardError("numbers with decimals are not supported in a signed card")
    return None if value in ("", [], {}) else value


def canonical(card):
    card = _clean({k: v for k, v in card.items() if k != "signatures"}) or {}

    def order(v):                             # RFC 8785 sorts keys by UTF-16 code units
        if isinstance(v, dict):
            return {k: order(v[k]) for k in sorted(v, key=lambda k: k.encode("utf-16-be"))}
        return [order(x) for x in v] if isinstance(v, list) else v
    return json.dumps(order(card), separators=(",", ":"), ensure_ascii=False).encode()


def sign_card(card, identity):
    """Return a copy of the card with this identity's signature added."""
    token = api_jws.encode(canonical(card), identity.key, algorithm=ALGORITHM, headers={"typ": "JOSE", "kid": identity.kid})
    protected, _, signature = token.split(".")
    return {**card, "signatures": [*card.get("signatures", []), {"protected": protected, "signature": signature}]}


def origin(url):
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}".lower()


def verify_card(card, trusted):
    """Return the trust-store entry that vouches for this card, or raise CardError.

    Three things must hold: a key we already trust signed it, the card names the agent that key belongs to, and every
    address in it is that agent's address. A `jku` link in the signature is ignored: it would let the signer pick the key.
    """
    if not isinstance(card, dict) or not isinstance(card.get("signatures"), list) or not card["signatures"]:
        raise CardError("the card is not signed")
    payload = base64url_encode(canonical(card)).decode()
    reason = "no signature from a key we trust"
    for s in card["signatures"]:
        try:
            header = json.loads(base64url_decode(s["protected"]))
            who = trusted.get(header.get("kid"))
            if who is None:
                continue
            api_jws.decode(f"{s['protected']}.{payload}.{s['signature']}", who.public, algorithms=[ALGORITHM])
        except (jwt.PyJWTError, ValueError, KeyError, TypeError, AttributeError):
            reason = "the card was changed after it was signed"
            continue
        if card.get("name") != who.name:
            raise CardError(f"{who.name} signed a card that claims to be {card.get('name')!r}")
        urls = [i.get("url", "") for i in card.get("supportedInterfaces", [])]
        if not urls or any(origin(u) != who.origin for u in urls):
            raise CardError(f"the card sends work to an address that isn't {who.name}'s")
        return who
    raise CardError(reason)
