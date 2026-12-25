"""The calling side: check the card first, then send signed requests to the address the card proves."""
import json
import urllib.error
import urllib.request
import uuid
from urllib.parse import urlsplit

from .cards import CardError, verify_card
from .server import CARD_PATH
from .tokens import request_token


class CallError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):                     # a redirect would carry the token to another address
        return None


_http = urllib.request.build_opener(_NoRedirects, urllib.request.ProxyHandler({}))


def fetch(url, body=None, headers=None):
    parts = urlsplit(url)
    if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost", "::1")):
        raise CallError("use https for anything that isn't on this machine")
    request = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "A2A-Version": "1.0", **(headers or {})})
    try:
        with _http.open(request, timeout=10) as r:
            return r.status, json.loads(r.read(5_000_000))
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read(1_000_000))
        except ValueError:
            raise CallError(f"HTTP {e.code}", e.code) from None
    except (OSError, ValueError) as e:
        raise CallError(f"could not reach the agent: {e}") from None


class AgentClient:
    """trusted=None skips the card check. That is only here so the demo has something to compare with."""

    def __init__(self, identity, base_url, trusted, grants=()):
        self.identity, self.grants = identity, list(grants)
        self.card = fetch(base_url.rstrip("/") + CARD_PATH)[1]
        self.peer = verify_card(self.card, trusted).name if trusted is not None else self.card["name"]
        try:
            self.url = next(i["url"] for i in self.card["supportedInterfaces"] if i["protocolBinding"] == "JSONRPC" and i["protocolVersion"] == "1.0")
        except (StopIteration, KeyError, TypeError):
            raise CardError("the agent doesn't offer A2A 1.0 over JSON-RPC") from None

    def prepare(self, method, params):
        """The exact bytes and headers of one request."""
        body = json.dumps({"jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": method, "params": params}).encode()
        return body, {"Authorization": "Bearer " + request_token(self.identity, self.peer, body, self.grants)}

    def request(self, method, params):
        status, reply = fetch(self.url, *self.prepare(method, params))
        if "error" in reply:
            raise CallError(reply["error"].get("message", "error") if isinstance(reply["error"], dict) else str(reply["error"]), status)
        return reply["result"]

    @staticmethod
    def message(skill, arguments):
        return {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": [{"data": {"skill": skill, "arguments": arguments}}]}}

    def ask(self, skill, **arguments):
        """Run a skill and return the finished task."""
        return self.request("SendMessage", self.message(skill, arguments))["task"]

    def get_task(self, task_id):
        return self.request("GetTask", {"id": task_id})


def text_of(task):
    return "\n".join(p["text"] for a in task.get("artifacts", []) for p in a["parts"] if "text" in p)
