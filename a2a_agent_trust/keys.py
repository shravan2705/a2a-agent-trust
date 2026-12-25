"""Identities. Each agent has its own private key, and a trust store says whose public keys count."""
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

ALGORITHM = "ES256"                          # the only one accepted, so a token can't choose a weaker one


@dataclass
class Identity:
    name: str
    key: Any = field(default_factory=lambda: ec.generate_private_key(ec.SECP256R1()), repr=False)

    @property
    def kid(self):
        return f"{self.name}-key-1"

    @property
    def public(self):
        return self.key.public_key()


@dataclass(frozen=True)
class Trusted:
    """One entry in the trust store: this key belongs to this agent, which lives at this address."""
    name: str
    public: Any
    origin: str = ""                         # only needed for agents you call, e.g. "https://ops.example.com"


def trust(*entries):
    """Build a trust store, {kid: Trusted}. Pass identities, or (identity, origin) for agents you will call."""
    store = {}
    for e in entries:
        identity, origin = e if isinstance(e, tuple) else (e, "")
        store[identity.kid] = Trusted(identity.name, identity.public, origin)
    return store
