"""CLI: conecta o agente ao servidor MCP via stdio e executa uma tarefa."""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from .agent import Agent
from .llm import SCENARIOS, TASKS, AnthropicLLM, ScriptedLLM
from .logging_utils import JsonlLogger


async def run(root: str, task: str | None, llm_spec: str, log_path: str, echo: bool = True):
    llm = ScriptedLLM(llm_spec.split(":", 1)[1]) if llm_spec.startswith("scripted:") else AnthropicLLM()
    if task is None:
        task = TASKS[llm_spec.split(":", 1)[1]]
    src = str(Path(__file__).resolve().parents[1])
    # Isolamento de credenciais: o servidor recebe um ambiente MÍNIMO, sem ANTHROPIC_API_KEY.
    server_env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": src}
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "detetive.mcp_server", "--root", root, "--audit-log", str(Path(log_path).with_suffix(".server.jsonl"))],
        env=server_env)
    logger = JsonlLogger(log_path, echo=echo)
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as session:
            await session.initialize()
            return await Agent(llm, session, logger).run(task)


def main():
    ap = argparse.ArgumentParser(description="Detetive de Bugs (agente + MCP)")
    ap.add_argument("--root", required=True, help="raiz do projeto a analisar")
    ap.add_argument("--llm", default="anthropic", help="anthropic | scripted:" + "|".join(SCENARIOS))
    ap.add_argument("--task", default=None)
    ap.add_argument("--log", default="logs/run.jsonl")
    a = ap.parse_args()
    res = asyncio.run(run(a.root, a.task, a.llm, a.log))
    print(f"\nFIM: {res.reason} | passos={res.steps} chamadas={res.tool_calls} "
          f"bloqueios={res.blocked} erros={res.errors} alertas={res.alerts}")
    print(res.final_text)


if __name__ == "__main__":
    main()
