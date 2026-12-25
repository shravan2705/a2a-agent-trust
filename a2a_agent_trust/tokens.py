"""Two kinds of signed token.

A grant says "this agent may do these things, until then". It is signed by whoever hands out the permission, and it can
be passed on, but each step can only keep or narrow it.

A request token goes with one request. It names the sender and the receiver, is tied to the exact bytes of the request,
works once, and expires within two minutes.
"""
import hashlib
import threading
import time
import uuid
from dataclasses import dataclass

import jwt

from .keys import ALGORITHM

GRANT, REQUEST = "a2a-grant+jwt", "a2a-request+jwt"       # so one kind can never be used as the other
MAX_LIFE, LEEWAY, MAX_CHAIN = 120, 5, 3


class AuthError(Exception):
    """We don't know who is asking, or the proof is no good (HTTP 401)."""


class ScopeError(AuthError):
    """We know who is asking, and they may not do this (HTTP 403)."""


def grant(giver, receiver, scopes, seconds=600):
    """`giver` (an Identity) lets the agent named `receiver` use these scopes."""
    claims = {"iss": giver.name, "sub": receiver, "scope": " ".join(sorted(scopes)), "exp": int(time.time()) + seconds}
    return jwt.encode(claims, giver.key, algorithm=ALGORITHM, headers={"typ": GRANT, "kid": giver.kid})


def request_token(sender, audience, body, grants, seconds=60):
    """Proof for one request: `sender` sends exactly `body` to the agent named `audience`."""
    now = int(time.time())
    claims = {"iss": sender.name, "aud": audience, "iat": now, "exp": now + seconds, "jti": uuid.uuid4().hex,
              "body_sha256": hashlib.sha256(body).hexdigest(), "grants": list(grants)}
    return jwt.encode(claims, sender.key, algorithm=ALGORITHM, headers={"typ": REQUEST, "kid": sender.kid})


@dataclass(frozen=True)
class Caller:
    name: str
    scopes: frozenset
    chain: tuple                                           # who passed the permission on, for the audit log


class Verifier:
    """Checks request tokens for one agent. `roots` are the names allowed to hand out permissions in the first place."""

    def __init__(self, name, trusted, roots):
        self.name, self.trusted, self.roots = name, trusted, frozenset(roots)
        self.used, self.lock = {}, threading.Lock()

    def _open(self, token, kind, **options):
        try:
            header = jwt.get_unverified_header(token)
            who = self.trusted.get(header.get("kid"))
            if who is None or header.get("typ") != kind:
                raise AuthError("signed by a key we don't trust" if who is None else "wrong kind of token")
            claims = jwt.decode(token, who.public, algorithms=[ALGORITHM], leeway=LEEWAY, **options)
        except jwt.ExpiredSignatureError:
            raise AuthError("the token has expired") from None
        except jwt.InvalidAudienceError:
            raise AuthError("the token was made for another agent") from None
        except (jwt.PyJWTError, TypeError, ValueError):
            raise AuthError("the token is not valid") from None
        if claims["iss"] != who.name:
            raise AuthError("the token names a different sender than its key")
        return claims

    def _scopes(self, sender, grants):
        """Follow the grants from a root to the sender. Every step must connect, and can only narrow what came before."""
        if not isinstance(grants, list) or not 1 <= len(grants) <= MAX_CHAIN:
            raise ScopeError(f"needs between 1 and {MAX_CHAIN} grants")
        holder, scopes, chain = None, None, []
        for token in grants:
            g = self._open(token, GRANT, options={"require": ["iss", "sub", "exp", "scope"]})
            given = frozenset(g["scope"].split()) if isinstance(g["scope"], str) else frozenset()
            if holder is None and g["iss"] not in self.roots:
                raise ScopeError(f"{g['iss']} can't hand out permissions")
            if holder is not None and g["iss"] != holder:
                raise ScopeError("the grants don't connect")
            if scopes is not None and not given <= scopes:
                raise ScopeError(f"{g['iss']} passed on more than it was given")
            holder, scopes = g["sub"], given
            chain.append(g["iss"])
        if holder != sender:
            raise ScopeError(f"the permission was given to {holder}, not {sender}")
        return scopes, (*chain, sender)

    def check(self, token, body):
        """Return the Caller, or raise AuthError."""
        if not token:
            raise AuthError("no token")
        claims = self._open(token, REQUEST, audience=self.name, options={"require": ["iss", "aud", "iat", "exp", "jti", "body_sha256"]})
        if claims["aud"] != self.name:
            raise AuthError("the token was made for more than one agent")
        if claims["exp"] - claims["iat"] > MAX_LIFE:
            raise AuthError(f"the token lives longer than {MAX_LIFE} seconds")
        if claims["body_sha256"] != hashlib.sha256(body).hexdigest():
            raise AuthError("the request was changed after it was signed")
        scopes, chain = self._scopes(claims["iss"], claims.get("grants"))
        now, key = time.time(), (claims["iss"], str(claims["jti"]))
        with self.lock:                                    # last, so a bad token can't use up a good one's id
            self.used = {k: exp for k, exp in self.used.items() if exp > now}
            if key in self.used:
                raise AuthError("the token was already used")
            self.used[key] = claims["exp"] + LEEWAY + 1
        return Caller(claims["iss"], scopes, chain)
