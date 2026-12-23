"""Synthetic benchmark fixture B5 (3-Way AI/MCP SSRF Chain) & B6 (Unbounded LLM Loop)."""
import requests


class DummyMCP:
    def tool(self):
        return lambda fn: fn


server = DummyMCP()


# PLANTED B5: Unallowlisted SSRF + missing timeout + raw external body returned to LLM context
@server.tool()
def fetch_kb_article(url: str) -> str:
    resp = requests.get(url)
    return resp.text


# PLANTED B6 (LLM10:2026): Unbounded while True agent loop without max iterations or break
def run_agent_loop(client, prompt: str):
    history = [{"role": "user", "content": prompt}]
    while True:
        reply = client.messages.create(model="demo-model", messages=history)
        history.append({"role": "assistant", "content": str(reply)})
