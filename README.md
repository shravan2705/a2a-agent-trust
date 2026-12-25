# a2a-agent-trust: agents that prove who they are

[![ci](https://github.com/shravan2705/a2a-agent-trust/actions/workflows/ci.yml/badge.svg)](https://github.com/shravan2705/a2a-agent-trust/actions/workflows/ci.yml)

With the [A2A protocol](https://a2a-protocol.org/latest/specification/), agents from different teams can hand each other
work. That raises three questions: is this really the agent I think it is, did it really send this, and is it allowed to?

This project answers them in under 400 lines of Python: **signed agent cards**, **requests that work once**, and
**permissions that can only shrink** as they're passed on. Then it attacks itself nine ways to show each check matters.

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/flow-dark-narrow.svg">
  <source media="(max-width: 600px)" srcset="docs/flow-light-narrow.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/flow-dark.svg">
  <img src="docs/flow-light.svg" width="100%" alt="The planner agent checks the ops agent's signed card, then sends a signed request that works once and expires in a minute. The ops agent checks the sender, the exact request and the permission before it does the work. Replayed, edited or over-reaching requests are refused.">
</picture>

## Try it in one minute (Python 3.10+)

```bash
pip install git+https://github.com/shravan2705/a2a-agent-trust
a2a-agent-trust
```

Real output:

```text
Case                                  Open agent                  Guarded agent
--------------------------------------------------------------------------------
Agent card edited on the way          work sent to the attacker   refused
Card signed with the attacker's key   work sent to the attacker   refused
Known partner poses as ops            work sent to the attacker   refused
Request with no credentials           service restarted           refused
Captured request sent twice           service restarted twice     refused
Request edited after signing          wrong service restarted     refused
Token meant for another agent         service restarted           refused
Helper does more than it was given    service restarted           refused
Reading another agent's task          result leaked               refused
Planner restarts a service            works                       works
Triage reads logs for planner         works                       works

Attacks that succeed: 9 of 9 on the open agent, 0 of 9 on the guarded one.

Audit log of the guarded agent:
  on-call -> planner -> triage: read-logs: 10:07 ERROR database pool exhausted after deploy v42
  on-call -> planner -> triage: refused: triage doesn't have service:restart
```

The keys, tokens and HTTP requests are real and stay on your machine. The services being restarted are made up. The
"open agent" is the same agent with the checks switched off.

<picture>
  <source media="(prefers-color-scheme: dark) and (max-width: 600px)" srcset="docs/attacks-dark-narrow.svg">
  <source media="(max-width: 600px)" srcset="docs/attacks-light-narrow.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/attacks-dark.svg">
  <img src="docs/attacks-light.svg" width="100%" alt="An edited card fails its signature. A card signed by an attacker has no trusted key. A partner posing as another agent has the wrong name. Requests with no token, a reused token, edited content or the wrong audience are refused. Extra permissions and other agents' tasks are refused. Normal work passes.">
</picture>

## How it works

**1. The card proves the address.** An agent card says what an agent can do and where to send work. The caller accepts it
only if a key it already trusts signed it, *and* that key belongs to the agent named on the card, *and* every address on
it is that agent's. A valid signature alone isn't enough: a partner you trust could still sign a card with someone else's name.

**2. The request proves the sender.** Each request carries a signed token that names the sender and the receiver, contains
a hash of the exact request, expires after a minute, and works once.

**3. The grants prove the permission.** A person gives the planner two permissions. The planner passes one of them on:

```text
on-call  ──  logs:read, service:restart  ──►  planner  ──  logs:read  ──►  triage
```

The ops agent follows that chain on every request. If triage asks for a restart, or signs itself a bigger grant, the
answer is no. The audit log shows the whole chain, so you can see who the work was really for.

## Use it in your own agent

```python
from a2a_agent_trust import Agent, AgentClient, Verifier, grant
from a2a_agent_trust.keys import Identity, trust

person, planner, ops = Identity("on-call"), Identity("planner"), Identity("ops")

skills = {"status": ("status:read", "Is a service healthy?", lambda args: f"{args['service']} is healthy")}
verifier = Verifier("ops", trust(person, planner), roots={"on-call"})

with Agent(ops, skills, verifier) as agent:
    client = AgentClient(planner, agent.url, trust((ops, agent.url)), [grant(person, "planner", {"status:read"})])
    task = client.ask("status", service="checkout")
    print(task["status"]["state"], "|", task["artifacts"][0]["parts"][0]["text"])
```

```text
TASK_STATE_COMPLETED | checkout is healthy
```

`Identity("ops")` makes a new key each time. In a real system, load each agent's own private key from a secret store or
KMS (`Identity("ops", key)`), and share only the public ones.

## What is standard, and what is mine

- **From A2A 1.0:** the card format, card signatures (JWS over canonical JSON, section 8.4), `SendMessage`, `GetTask`,
  task states and error codes. The tests check this against the official A2A Python SDK: it accepts these cards, this
  code accepts the SDK's cards, and the SDK's client can call this agent.
- **My design:** A2A leaves the choice of credentials to you. The request token and the grant chain are this project's own
  format, sent as a normal bearer token. Another agent needs this code, or its own version of it, to take part.

## Security view

How this project maps to the [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/), including what it does **not** cover.

| Risk | Control in this repo | Proof | Not covered |
|---|---|---|---|
| **ASI07 Insecure Inter-Agent Communication** | Signed cards, and requests tied to one sender, one receiver and one exact content | `test_bad_cards`, `test_each_refusal_has_its_own_reason` | Replies aren't signed, so use HTTPS. The client refuses plain HTTP except on your own machine |
| **ASI03 Identity and Privilege Abuse** | Every agent has its own key, and a permission can only shrink when it's passed on | `test_permissions_can_only_shrink`, `test_one_agent_cannot_sign_as_another` | A stolen private key: you'd have to remove it from every trust store |
| **ASI10 Rogue Agents** | Every accepted or refused request is logged with the chain of who asked | `test_http_status_codes_and_protocol_errors` | An agent that misuses permissions it really has |

Also good to know:

- A trusted agent can still send text that misleads your model. Check it like any other input, for example with
  [llm-guardrails-gateway](https://github.com/shravan2705/llm-guardrails-gateway).
- Used tokens are remembered in memory. If you run several copies of an agent, they need a shared store such as Redis.
- There's no rate limit, streaming or push notification support. This is a reference to learn from, not a finished gateway.

## Tests

```bash
git clone https://github.com/shravan2705/a2a-agent-trust
cd a2a-agent-trust
pip install . "a2a-sdk[signing]" httpx     # the last two are only for the tests against the official SDK
python3 -m unittest discover -s tests -v
```

## Files

```
a2a_agent_trust/cards.py    sign and verify agent cards
a2a_agent_trust/tokens.py   grants, request tokens and the checks on them
a2a_agent_trust/server.py   a small A2A agent that checks every caller
a2a_agent_trust/client.py   checks the card, then sends signed requests
a2a_agent_trust/keys.py     identities and the trust store
a2a_agent_trust/demo.py     the nine attacks
```

Related: [mcp-tool-guard](https://github.com/shravan2705/mcp-tool-guard) does for tools what this does for agents.

MIT licensed.
