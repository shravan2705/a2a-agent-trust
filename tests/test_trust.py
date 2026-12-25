import json
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

import jwt

sys.path.insert(0, str(Path(__file__).parent.parent))
from a2a_agent_trust import cards, client, demo, tokens  # noqa: E402
from a2a_agent_trust.cards import CardError, canonical, sign_card, verify_card  # noqa: E402
from a2a_agent_trust.keys import Identity, trust  # noqa: E402
from a2a_agent_trust.tokens import AuthError, ScopeError, Verifier, grant, request_token  # noqa: E402

ROOT, PLANNER, TRIAGE, OPS, EVE = map(Identity, ("on-call", "planner", "triage", "ops", "eve"))
STORE = trust(ROOT, PLANNER, TRIAGE, OPS)
BODY = b'{"x":1}'
CARD = {"name": "ops", "description": "d", "version": "1", "supportedInterfaces": [{"url": "https://ops.example.com/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
        "capabilities": {"streaming": False, "extensions": []}, "skills": []}


class Cards(unittest.TestCase):
    store = trust((OPS, "https://ops.example.com"), (PLANNER, "https://planner.example.com"))

    def refuse(self, card, words):
        with self.assertRaisesRegex(CardError, words):
            verify_card(card, self.store)

    def test_canonical_form_matches_the_example_in_the_spec(self):
        card = {"name": "Example Agent", "description": "An example agent that echoes messages.", "signatures": [{}],
                "supportedInterfaces": [{"url": "https://example.com/a2a/v1", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}], "version": "1.0.0",
                "capabilities": {"streaming": False, "pushNotifications": False, "extensions": []}, "defaultInputModes": ["text/plain"], "defaultOutputModes": ["text/plain"],
                "skills": [{"id": "echo", "name": "Echo", "description": "Echoes the input.", "tags": ["echo"]}]}
        self.assertEqual(canonical(card).decode(), '{"capabilities":{"pushNotifications":false,"streaming":false},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],'
                         '"description":"An example agent that echoes messages.","name":"Example Agent","skills":[{"description":"Echoes the input.","id":"echo","name":"Echo","tags":["echo"]}],'
                         '"supportedInterfaces":[{"protocolBinding":"JSONRPC","protocolVersion":"1.0","url":"https://example.com/a2a/v1"}],"version":"1.0.0"}')

    def test_good_card(self):
        self.assertEqual(verify_card(sign_card(CARD, OPS), self.store).name, "ops")
        both = sign_card(sign_card(CARD, EVE), OPS)          # key rotation: one trusted signature is enough
        self.assertEqual(verify_card(both, self.store).name, "ops")

    def test_bad_cards(self):
        signed = sign_card(CARD, OPS)
        self.refuse(CARD, "not signed")
        self.refuse({**signed, "description": "changed"}, "changed after")
        self.refuse(sign_card(CARD, EVE), "no signature from a key we trust")
        self.refuse(sign_card(CARD, PLANNER), "claims to be 'ops'")
        elsewhere = {**CARD, "supportedInterfaces": [*CARD["supportedInterfaces"], {"url": "https://ops.example.com.evil.example/a2a"}]}
        self.refuse(sign_card(elsewhere, OPS), "address that isn't")
        for junk in ([], {"signatures": "x"}, {"signatures": [{}]}, {"signatures": [None]}, {"signatures": [{"protected": "e30", "signature": ""}]}):
            with self.assertRaises(CardError):
                verify_card(junk, self.store)

    def test_a_key_link_in_the_signature_is_never_followed(self):
        payload = canonical(CARD)
        p, _, s = jwt.api_jws.encode(payload, EVE.key, algorithm="ES256", headers={"kid": OPS.kid, "jku": "https://eve.example/jwks.json"}).split(".")
        with mock.patch("urllib.request.OpenerDirector.open", side_effect=AssertionError("network used")):
            self.refuse({**CARD, "signatures": [{"protected": p, "signature": s}]}, "changed after")


class Tokens(unittest.TestCase):
    def setUp(self):
        self.v = Verifier("ops", STORE, roots={"on-call"})
        self.g = grant(ROOT, "planner", {"read", "restart"})

    def refuse(self, words, token, body=BODY, kind=AuthError):
        with self.assertRaisesRegex(kind, words):
            self.v.check(token, body)

    def test_good_request_and_delegation(self):
        self.assertEqual(self.v.check(request_token(PLANNER, "ops", BODY, [self.g]), BODY).scopes, {"read", "restart"})
        caller = self.v.check(request_token(TRIAGE, "ops", BODY, [self.g, grant(PLANNER, "triage", {"read"})]), BODY)
        self.assertEqual((caller.name, caller.scopes, caller.chain), ("triage", {"read"}, ("on-call", "planner", "triage")))

    def test_each_refusal_has_its_own_reason(self):
        good = request_token(PLANNER, "ops", BODY, [self.g])
        self.refuse("changed after it was signed", good, b"other")
        self.v.check(good, BODY)
        self.refuse("already used", good)
        self.refuse("no token", "")
        self.refuse("not valid", "junk")
        self.refuse("another agent", request_token(PLANNER, "billing", BODY, [self.g]))
        self.refuse("more than one agent", request_token(PLANNER, ["ops", "billing"], BODY, [self.g]))
        self.refuse("key we don't trust", request_token(EVE, "ops", BODY, [self.g]))
        self.refuse("expired", request_token(PLANNER, "ops", BODY, [self.g], seconds=-10))
        self.refuse("lives longer", request_token(PLANNER, "ops", BODY, [self.g], seconds=3600))
        self.refuse("wrong kind", self.g)

    def test_a_refused_request_does_not_use_up_the_token(self):
        good = request_token(PLANNER, "ops", BODY, [self.g])
        self.refuse("changed after", good, b"other")
        self.assertEqual(self.v.check(good, BODY).name, "planner")

    def test_one_agent_cannot_sign_as_another(self):
        claims = {"iss": "on-call", "sub": "triage", "scope": "restart", "exp": time.time() + 60}
        forged = jwt.encode(claims, TRIAGE.key, algorithm="ES256", headers={"typ": tokens.GRANT, "kid": TRIAGE.kid})
        self.refuse("different sender than its key", request_token(TRIAGE, "ops", BODY, [forged]))

    def test_unsigned_and_wrong_algorithm_tokens(self):
        claims = jwt.decode(request_token(PLANNER, "ops", BODY, [self.g]), options={"verify_signature": False})
        head = {"typ": tokens.REQUEST, "kid": PLANNER.kid}
        self.refuse("not valid", jwt.encode(claims, None, algorithm="none", headers=head))
        self.refuse("not valid", jwt.encode(claims, "x" * 32, algorithm="HS256", headers=head))

    def test_permissions_can_only_shrink(self):
        def ask(who, *grants):
            return request_token(who, "ops", BODY, grants)
        read = grant(ROOT, "planner", {"read"})
        for words, token in (("passed on more", ask(TRIAGE, read, grant(PLANNER, "triage", {"read", "restart"}))),
                             ("can't hand out", ask(PLANNER, grant(PLANNER, "planner", {"restart"}))),
                             ("don't connect", ask(TRIAGE, read, grant(OPS, "triage", {"read"}))),
                             ("given to planner, not triage", ask(TRIAGE, read)),
                             ("between 1 and 3", ask(PLANNER)), ("between 1 and 3", ask(PLANNER, *[read] * 4))):
            self.refuse(words, token, kind=ScopeError)
        self.refuse("expired", ask(TRIAGE, grant(ROOT, "planner", {"read"}, seconds=-10), grant(PLANNER, "triage", {"read"})))


class EndToEnd(unittest.TestCase):
    def test_demo_refuses_every_attack_and_breaks_nothing(self):
        attacks, normal = demo.results()
        for name, _, bad, still_bad in attacks:
            self.assertTrue(bad, name); self.assertFalse(still_bad, name)
        for name, a, b in normal:
            self.assertTrue(a and b, name)

    def test_http_status_codes_and_protocol_errors(self):
        with demo.World(True) as w:
            c = w.client(w.planner)

            def post(method, params, **headers):
                body, auth = c.prepare(method, params)
                status, reply = client.fetch(c.url, body, {**auth, **headers})
                return status, reply.get("error", {}).get("code")
            self.assertEqual(client.fetch(c.url, b"{}")[0], 401)
            with self.assertRaises(client.CallError) as e:
                w.client(w.triage).ask("restart", service="checkout")
            self.assertEqual(e.exception.status, 403)
            self.assertEqual(post("Nope", {}), (200, -32601))
            self.assertEqual(post("GetTask", {"id": "x"}), (200, -32001))
            self.assertEqual(post("SendMessage", {"message": {"parts": "x"}}), (200, -32602))
            self.assertEqual(post("GetTask", {}, **{"A2A-Version": "0.3"}), (200, -32009))
            self.assertEqual(c.ask("read-logs", service="nope")["status"]["state"], "TASK_STATE_FAILED")
            self.assertEqual(w.restarted, [])
            self.assertNotIn("eyJ", json.dumps(w.audit))       # tokens never reach the log

    def test_client_never_sends_a_token_over_plain_http(self):
        with self.assertRaisesRegex(client.CallError, "use https"):
            client.fetch("http://ops.example.com/a2a", b"{}")


if __name__ == "__main__":
    unittest.main()
