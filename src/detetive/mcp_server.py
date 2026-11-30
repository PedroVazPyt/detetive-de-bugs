"""Servidor MCP (transporte stdio) que expõe as ferramentas do Detetive de Bugs."""
from __future__ import annotations

import argparse
import time

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from .logging_utils import JsonlLogger
from .security import SecurityError
from .tools import Toolbox


def build_server(root: str, audit_log: str | None = None) -> MCPServer:
    box = Toolbox(root)
    audit = JsonlLogger(audit_log, run_id="mcp-server")
    mcp = MCPServer("detetive-de-bugs")

    def guarded(name, fn, **kw):
        t0 = time.time()
        try:
            res = fn(**kw)
            audit.log("server_tool_ok", tool=name, args=kw, ms=round((time.time() - t0) * 1000, 1))
            return res
        except SecurityError as e:
            audit.log("server_tool_denied", tool=name, args=kw, reason=str(e))
            raise ToolError(f"BLOQUEADO pela política de segurança: {e}")
        except (FileNotFoundError, NotADirectoryError, IsADirectoryError, ValueError) as e:
            # falhas previstas: a mensagem chega ao modelo para ele poder se corrigir
            audit.log("server_tool_error", tool=name, args=kw, error=f"{type(e).__name__}: {e}")
            raise ToolError(f"{type(e).__name__}: {e}")

    @mcp.tool()
    def list_files(path: str = ".") -> str:
        """Lista arquivos do projeto (JSON). Arquivos sensíveis não aparecem."""
        return guarded("list_files", box.list_files, path=path)

    @mcp.tool()
    def read_file(path: str, start_line: int = 1, end_line: int | None = None) -> str:
        """Lê um arquivo de texto do projeto com números de linha. Segredos são redigidos."""
        return guarded("read_file", box.read_file, path=path, start_line=start_line, end_line=end_line)

    @mcp.tool()
    def search_code(pattern: str, path: str = ".") -> str:
        """Busca por regex no código. Retorna linhas no formato arquivo:linha: trecho."""
        return guarded("search_code", box.search_code, pattern=pattern, path=path)

    @mcp.tool()
    def create_triage_report(title: str, summary: str, findings: list[dict]) -> str:
        """Salva relatório de triagem em reports/. Cada achado: {file, line, snippet, explanation, severity}.
        O servidor rejeita achados cujo arquivo/linha/trecho não existam de verdade."""
        return guarded("create_triage_report", box.create_triage_report,
                       title=title, summary=summary, findings=findings)

    return mcp


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--audit-log", default=None)
    a = ap.parse_args()
    build_server(a.root, a.audit_log).run(transport="stdio")


if __name__ == "__main__":
    main()
