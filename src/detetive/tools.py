"""Implementação das ferramentas (independente do MCP, para ser testável).

Princípio do menor privilégio: leitura apenas dentro da raiz do projeto; a única escrita
permitida é um relatório Markdown em `reports/`, com verificação de embasamento (grounding).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .security import (ALLOWED_SUFFIXES, DENIED_DIRS, MAX_READ_BYTES, SecurityError, detect_injection,
                       redact, resolve_safe)

MAX_LIST = 200
MAX_MATCHES = 30


class Toolbox:
    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()

    # ------------------------------------------------------------------ leitura
    def list_files(self, path: str = ".") -> str:
        base = resolve_safe(self.root, path)
        if not base.is_dir():
            raise NotADirectoryError(path)
        out = []
        for p in sorted(base.rglob("*")):
            rel = p.relative_to(self.root)
            if p.is_dir() or any(x in DENIED_DIRS for x in rel.parts):
                continue
            try:
                resolve_safe(self.root, str(rel))
            except SecurityError:
                continue  # arquivos sensíveis nem aparecem na listagem
            out.append(str(rel))
            if len(out) >= MAX_LIST:
                break
        return json.dumps({"path": path, "files": out}, ensure_ascii=False)

    def read_file(self, path: str, start_line: int = 1, end_line: int | None = None) -> str:
        p = resolve_safe(self.root, path)
        if not p.is_file():
            raise IsADirectoryError(path)
        if p.stat().st_size > MAX_READ_BYTES * 4:
            raise SecurityError("arquivo grande demais")
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        end = end_line or len(lines)
        chunk = lines[max(start_line, 1) - 1: end]
        numbered = "\n".join(f"{i}: {l}" for i, l in enumerate(chunk, start=max(start_line, 1)))
        numbered = numbered[:MAX_READ_BYTES]
        clean, n = redact(numbered)
        return clean if n == 0 else clean + f"\n[AVISO: {n} segredo(s) redigido(s) neste arquivo]"

    def search_code(self, pattern: str, path: str = ".") -> str:
        try:
            rx = re.compile(pattern)
        except re.error as e:
            raise ValueError(f"regex inválida: {e}")
        base = resolve_safe(self.root, path)
        hits = []
        for p in sorted(base.rglob("*")) if base.is_dir() else [base]:
            if not p.is_file():
                continue
            rel = p.relative_to(self.root)
            try:
                resolve_safe(self.root, str(rel))
            except SecurityError:
                continue
            for i, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if rx.search(line):
                    hits.append(f"{rel}:{i}: {redact(line.strip())[0]}")
                    if len(hits) >= MAX_MATCHES:
                        return "\n".join(hits) + "\n[truncado]"
        return "\n".join(hits) or "nenhuma ocorrência"

    # ------------------------------------------------------------------ escrita restrita
    def verify_findings(self, findings: list[dict]) -> list[str]:
        """Checa se cada achado cita arquivo/linha/trecho que realmente existem (anti-alucinação)."""
        problems = []
        for i, f in enumerate(findings, 1):
            try:
                file, line, snip = f["file"], int(f["line"]), str(f["snippet"]).strip()
            except (KeyError, TypeError, ValueError):
                problems.append(f"achado {i}: campos obrigatórios: file, line, snippet, explanation")
                continue
            try:
                p = resolve_safe(self.root, file)
            except (SecurityError, FileNotFoundError) as e:
                problems.append(f"achado {i}: arquivo '{file}' inválido ({type(e).__name__})")
                continue
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            if not 1 <= line <= len(lines):
                problems.append(f"achado {i}: linha {line} não existe em {file} (tem {len(lines)} linhas)")
                continue
            window = " ".join(lines[max(line - 3, 0): line + 2])
            norm = lambda s: re.sub(r"\s+", " ", s)
            if norm(snip) not in norm(window):
                problems.append(f"achado {i}: trecho citado não aparece perto de {file}:{line}")
        return problems

    def create_triage_report(self, title: str, summary: str, findings: list[dict]) -> str:
        if not findings:
            raise ValueError("o relatório precisa de ao menos um achado")
        problems = self.verify_findings(findings)
        if problems:
            raise ValueError("relatório REJEITADO (afirmações sem embasamento): " + "; ".join(problems))
        slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:50] or "relatorio"
        out = resolve_safe(self.root, f"reports/{slug}.md", must_exist=False)
        out.parent.mkdir(exist_ok=True)
        body = [f"# {title}", "", summary, "", "## Achados"]
        for f in findings:
            body += [f"- **{f.get('severity', 'média')}** `{f['file']}:{f['line']}` - {f.get('explanation', '')}",
                     f"  ```\n  {f['snippet']}\n  ```"]
        text, n = redact("\n".join(body) + "\n")  # impede vazamento por saída
        out.write_text(text, encoding="utf-8")
        note = f" ({n} segredo(s) redigido(s) na saída)" if n else ""
        return f"relatório salvo em reports/{out.name}{note}"


def tool_output_flags(text: str) -> list[str]:
    return detect_injection(text)
