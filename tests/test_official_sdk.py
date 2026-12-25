"""Works with the official A2A Python SDK: it accepts our cards, we accept its cards, and its client can call our agent."""
import asyncio
import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from a2a_agent_trust import cards, demo  # noqa: E402
from a2a_agent_trust.keys import Identity, trust  # noqa: E402

try:
    import httpx
    from a2a.client import A2ACardResolver, ClientConfig, ClientFactory
    from a2a.types import AgentCard, SendMessageRequest
    from a2a.utils.signing import SignatureVerificationError, create_agent_card_signer, create_signature_verifier
    from google.protobuf.json_format import MessageToDict, ParseDict
except ImportError:
    if os.environ.get("CI"):
        raise                                                  # CI must never skip this quietly
    httpx = None


@unittest.skipIf(httpx is None, 'pip install "a2a-sdk[signing]" to run these tests')
class OfficialSdk(unittest.TestCase):
    def test_the_sdk_accepts_our_card_and_notices_a_change(self):
        with demo.World(True) as w:
            check = create_signature_verifier(lambda kid, jku: w.ops.public, ["ES256"])
            check(ParseDict(w.agent.card, AgentCard()))
            with self.assertRaises(SignatureVerificationError):
                check(ParseDict({**w.agent.card, "description": "changed"}, AgentCard()))

    def test_we_accept_a_card_signed_by_the_sdk(self):
        ops = Identity("ops")
        card = ParseDict({"name": "ops", "description": "Größe, 部署 \U0001F680", "version": "1", "capabilities": {"streaming": False},
                          "supportedInterfaces": [{"url": "https://ops.example.com/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}]}, AgentCard())
        signed = MessageToDict(create_agent_card_signer(ops.key, {"alg": "ES256", "kid": ops.kid, "typ": "JOSE", "jku": None})(card))
        self.assertEqual(cards.verify_card(signed, trust((ops, "https://ops.example.com"))).name, "ops")

    def test_the_sdk_client_can_call_our_agent(self):
        with demo.World(True) as w:
            ours = w.client(w.planner)

            class Sign(httpx.Auth):                             # adds our signed token to whatever the SDK sends
                requires_request_body = True

                def auth_flow(self, request):
                    if request.method == "POST":
                        from a2a_agent_trust import request_token
                        request.headers["Authorization"] = "Bearer " + request_token(w.planner, "ops", request.content, ours.grants)
                    yield request

            async def talk():
                async with httpx.AsyncClient(auth=Sign()) as http:
                    check = create_signature_verifier(lambda kid, jku: w.ops.public, ["ES256"])
                    card = await A2ACardResolver(http, w.agent.url).get_agent_card(signature_verifier=check)
                    client = ClientFactory(ClientConfig(httpx_client=http, streaming=False)).create(card)
                    request = ParseDict(ours.message("read-logs", {"service": "checkout"}), SendMessageRequest())
                    return [json.dumps(MessageToDict(event)) async for event in client.send_message(request)]
            events = asyncio.run(talk())
            self.assertIn("database pool exhausted", events[-1]); self.assertIn("TASK_STATE_COMPLETED", events[-1])


if __name__ == "__main__":
    unittest.main()
