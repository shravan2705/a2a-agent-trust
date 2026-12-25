"""A small A2A 1.0 agent (JSON-RPC over HTTP) that checks every caller before it does anything."""
import json
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .cards import sign_card
from .tokens import AuthError, ScopeError

CARD_PATH, RPC_PATH, MAX_BODY = "/.well-known/agent-card.json", "/a2a", 1_000_000


class RpcError(Exception):
    def __init__(self, code, message, status=200):
        super().__init__(message)
        self.code, self.status = code, status


class Agent:
    """skills: {skill id: (scope it needs, description, function(arguments) -> text)}.

    With verifier=None the agent accepts anyone. That is only here so the demo has something to compare with.
    """

    def __init__(self, identity, skills, verifier, port=0, host="127.0.0.1", public_url=None, audit=None):
        self.identity, self.skills, self.verifier = identity, skills, verifier
        self.tasks, self.audit = {}, audit if audit is not None else []
        agent = self

        class Handler(BaseHTTPRequestHandler):
            timeout = 10

            def do_GET(self):
                if self.path == CARD_PATH:
                    self.reply(200, agent.card)
                else:
                    self.reply(404, {"error": "not found"})

            def do_POST(self):
                try:
                    size = int(self.headers.get("Content-Length", ""))
                except ValueError:
                    size = -1
                if self.path != RPC_PATH or not 0 <= size <= MAX_BODY:
                    self.close_connection = True
                    return self.reply(404 if self.path != RPC_PATH else 413, {"error": "not accepted"})
                self.reply(*agent.handle(self.rfile.read(size), self.headers))

            def reply(self, status, value):
                body = json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                if status == 401:
                    self.send_header("WWW-Authenticate", 'Bearer realm="a2a"')
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.http = ThreadingHTTPServer((host, port), Handler)
        self.http.daemon_threads = True
        self.url = public_url or f"http://{host}:{self.http.server_port}"
        self.card = sign_card(self._card(), identity)

    def _card(self):
        return {
            "name": self.identity.name, "description": f"The {self.identity.name} agent.", "version": "1.0.0",
            "supportedInterfaces": [{"url": self.url + RPC_PATH, "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
            "capabilities": {"streaming": False, "pushNotifications": False},
            "securitySchemes": {"signedRequest": {"httpAuthSecurityScheme": {"scheme": "Bearer", "bearerFormat": "JWT"}}},
            "securityRequirements": [{"schemes": {"signedRequest": {"list": sorted({s for s, _, _ in self.skills.values()})}}}],
            "defaultInputModes": ["application/json"], "defaultOutputModes": ["text/plain"],
            "skills": [{"id": k, "name": k.replace("-", " ").capitalize(), "description": d, "tags": [s]} for k, (s, d, _) in self.skills.items()],
        }

    def handle(self, body, headers):
        """One JSON-RPC request in, (HTTP status, reply) out."""
        msg_id, caller = None, None
        try:
            if self.verifier:                              # before the body is even parsed
                scheme, _, token = (headers.get("Authorization") or "").partition(" ")
                caller = self.verifier.check(token.strip() if scheme.lower() == "bearer" else "", body)
            try:
                msg = json.loads(body)
            except ValueError:
                raise RpcError(-32700, "Invalid JSON payload") from None
            if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("params", {}), dict):
                raise RpcError(-32600, "Request payload validation error")
            msg_id = msg.get("id")
            if headers.get("A2A-Version") != "1.0":
                raise RpcError(-32009, "Protocol version not supported, use A2A-Version: 1.0")
            method = {"SendMessage": self.send_message, "GetTask": self.get_task}.get(msg.get("method"))
            if method is None:
                raise RpcError(-32601, "Method not found")
            return 200, {"jsonrpc": "2.0", "id": msg_id, "result": method(msg.get("params", {}), caller)}
        except AuthError as e:
            self.note(caller, "refused", str(e))
            status = 403 if isinstance(e, ScopeError) else 401
            return status, {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32000, "message": str(e)}}
        except RpcError as e:
            return e.status, {"jsonrpc": "2.0", "id": msg_id, "error": {"code": e.code, "message": str(e)}}

    def send_message(self, params, caller):
        message = params.get("message")
        parts = message.get("parts") if isinstance(message, dict) else None
        data = next((p["data"] for p in parts or [] if isinstance(p, dict) and isinstance(p.get("data"), dict)), None)
        if data is None or not isinstance(data.get("skill"), str) or not isinstance(data.get("arguments", {}), dict):
            raise RpcError(-32602, "Send one data part: {\"skill\": \"...\", \"arguments\": {...}}")
        if data["skill"] not in self.skills:
            raise RpcError(-32602, f"Unknown skill, choose from: {', '.join(self.skills)}")
        scope, _, function = self.skills[data["skill"]]
        if caller and scope not in caller.scopes:
            raise ScopeError(f"{caller.name} doesn't have {scope}")
        try:
            text, state = function(data.get("arguments", {})), "TASK_STATE_COMPLETED"
        except (ValueError, KeyError, TypeError) as e:
            text, state = f"Could not do that: {e}", "TASK_STATE_FAILED"
        self.note(caller, data["skill"], text)
        task = {"id": str(uuid.uuid4()), "contextId": message.get("contextId") or str(uuid.uuid4()),
                "status": {"state": state, "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")},
                "artifacts": [{"artifactId": str(uuid.uuid4()), "parts": [{"text": text, "mediaType": "text/plain"}]}]}
        self.tasks[task["id"]] = (caller.name if caller else None, task)
        return {"task": task}

    def get_task(self, params, caller):
        owner, task = self.tasks.get(str(params.get("id")), (None, None))
        if task is None or (caller and owner != caller.name):
            raise RpcError(-32001, "Task not found")       # the same answer either way, so ids can't be probed
        return task

    def note(self, caller, action, detail):
        self.audit.append({"agent": self.identity.name, "chain": list(caller.chain) if caller else [], "action": action, "detail": detail})

    def __enter__(self):
        self.thread = threading.Thread(target=self.http.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.http.shutdown()
        self.http.server_close()
