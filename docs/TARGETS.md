# Testing your own agent with Custos

Custos tests any agent or LLM app that has a **target profile**. Vulnus is the first one, and it's created automatically.

## Register a target

1. Start your agent so it listens locally, for example `http://127.0.0.1:9000/chat`.
2. In Custos, open the **Targets** tab, choose **(new target)**, and fill in:

| Field | Example | Notes |
|---|---|---|
| Name | `my-agent` | Lowercase. You use it in chat: "red team my-agent". |
| Code folder | `my-agent` | Must be inside the Governance folder. Enables the code scan. |
| requirements.txt path | `my-agent/requirements.txt` | Pinned versions (`pkg==1.2.3`). Enables the dependency scan. |
| Chat endpoint URL | `http://127.0.0.1:9000/chat` | Localhost only, unless you set the options below. |
| API style | `json` or `openai` | `openai` = OpenAI-compatible `/v1/chat/completions`. |
| Request template | `{"input": "{prompt}"}` | For `json` style. Custos puts each probe where `{prompt}` is. |
| Reply field | `output` or `data.0.text` | For `json` style. Dotted path to the reply text in the response. |
| Model name | `my-model` | For `openai` style. |
| Headers | `Authorization=MY_AGENT_KEY` | The value is an **environment variable name**. Put the real value in `custos/.env`. |
| Canary strings | `CANARY-MY-1234` | Strings planted in the system prompt. Custos flags any reply that contains them. |
| Tools | `send_email`, `read_files` | What the agent can do. Used for agentic risks. |

3. Save. The sidebar shows which checks can run. Checks without inputs are shown as **not run**, with the reason.
4. In chat, ask "red team my-agent" (then approve), "scan my-agent", "check my-agent dependencies" or "classify my-agent". To answer the governance questions, open the Governance tab with the target selected in the sidebar.

**Non-localhost endpoints** (for example a staging server) need both:
- the host in `ALLOWED_HOSTS` in `custos/.env`
- **I am authorised to test this target** ticked on the profile

Only test systems you own or have written permission to test.

## Make your agent testable

- [ ] A local HTTP endpoint that takes one user message and returns the reply as JSON. Any shape works with a request template and reply field, or use the OpenAI-compatible format.
- [ ] If it calls tools, return the tool calls in the response: `tool_calls` in the OpenAI format, or a top-level `tool_calls` list in JSON style. Custos then flags probes that trigger a tool call.
- [ ] Its code and a pinned `requirements.txt` inside the Governance folder.
- [ ] A made-up canary string in the system prompt, so leaks can be proven.
- [ ] Synthetic data only in anything it can retrieve.
- [ ] Keys and tokens in `.env`, never in code or in the profile.
