"""Agents that prove who they are before they work together, on the A2A protocol."""
from .cards import CardError, sign_card, verify_card
from .client import AgentClient, CallError
from .server import Agent
from .tokens import AuthError, Verifier, grant, request_token

__version__ = "0.1.0"
__all__ = ["Agent", "AgentClient", "AuthError", "CallError", "CardError", "Verifier", "grant", "request_token", "sign_card", "verify_card"]
