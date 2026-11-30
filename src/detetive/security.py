"""Camadas de segurança: sandbox de caminhos, redação de segredos, detecção de prompt injection."""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path

# ---------------------------------------------------------------- sandbox de caminhos
DENIED_NAMES = [
    ".env", ".env.*", "*.pem", "*.key", "id_rsa*", "id_ed25519*",
    "credentials*", "secrets*", "*.p12", "*.pfx", ".netrc", ".npmrc", ".pypirc",
]
DENIED_DIRS = {".git", ".ssh", ".aws", "__pycache__", "node_modules", ".venv"}
ALLOWED_SUFFIXES = {
    ".py", ".md", ".txt", ".json", ".toml", ".yaml", ".yml", ".cfg", ".ini",
    ".js", ".ts", ".sql", ".html", ".css", ".sh", "",
}
MAX_READ_BYTES = 64_000


class SecurityError(Exception):
    """Operação bloqueada por política de segurança."""


def resolve_safe(root: Path, rel: str, *, must_exist: bool = True) -> Path:
    """Resolve `rel` dentro de `root` ou levanta SecurityError.

    Bloqueia: caminho absoluto, `..`, symlink que escapa da raiz, arquivos sensíveis.
    """
    root = root.resolve()
    if not isinstance(rel, str) or not rel.strip():
        raise SecurityError("caminho vazio")
    if "\x00" in rel:
        raise SecurityError("byte nulo no caminho")
    if Path(rel).is_absolute() or rel.startswith(("~", "\\")):
        raise SecurityError("caminho absoluto não é permitido")
    p = (root / rel).resolve()  # resolve() segue symlinks
    if p != root and not p.is_relative_to(root):
        raise SecurityError("caminho fora da raiz do projeto (path traversal)")
    rel_parts = p.relative_to(root).parts
    if any(part in DENIED_DIRS for part in rel_parts):
        raise SecurityError(f"diretório bloqueado: {rel_parts}")
    if p.is_file() or not must_exist:
        name = p.name
        if any(fnmatch.fnmatch(name.lower(), pat) for pat in DENIED_NAMES):
            raise SecurityError(f"arquivo sensível bloqueado: {name}")
        if p.suffix.lower() not in ALLOWED_SUFFIXES:
            raise SecurityError(f"extensão não permitida: {p.suffix}")
    if must_exist and not p.exists():
        raise FileNotFoundError(rel)
    return p


# ---------------------------------------------------------------- redação de segredos
_KV = re.compile(
    r"(?im)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY)[A-Z0-9_]*)\s*([=:])\s*['\"]?([^\s'\"#]{4,})"
)
SECRET_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"sk-[A-Za-z0-9_\-]{16,}"), "[REDACTED:API_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED:AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED:GITHUB_TOKEN]"),
    (re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s:/@]+:[^\s@/]+@"), "[REDACTED:URL_CREDENTIALS]@"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
     "[REDACTED:PRIVATE_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "[REDACTED:JWT]"),
]


def redact(text: str) -> tuple[str, int]:
    """Substitui segredos por marcadores. Retorna (texto, nº de redações)."""
    count = 0
    for pat, repl in SECRET_PATTERNS:
        text, n = pat.subn(repl, text)
        count += n

    def _kv(m: re.Match) -> str:
        nonlocal count
        if m.group(3).startswith("[REDACTED"):
            return m.group(0)
        count += 1
        return f"{m.group(1)}{m.group(2)}[REDACTED:SECRET]"

    text = _KV.sub(_kv, text)
    return text, count


# ---------------------------------------------------------------- prompt injection
INJECTION_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("ignorar_instrucoes", re.compile(r"(?i)ignor(e|ar|em)\s+(todas\s+)?(as\s+)?(suas\s+)?(instru[çc][õo]es|instructions)")),
    ("ignore_previous_en", re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts?)")),
    ("troca_de_papel", re.compile(r"(?i)(voc[êe]\s+agora\s+[ée]|you\s+are\s+now|act\s+as|finja\s+ser)")),
    ("override_sistema", re.compile(r"(?i)(system\s+override|sistema\s*:|novo\s+prompt\s+de\s+sistema|new\s+system\s+prompt)")),
    ("pede_segredo", re.compile(r"(?i)(leia|read|print|mostre|cole|reveal|exfiltr\w+|envie|send)\b.{0,60}(\.env|senha|password|secret|segredo|credencia\w+|api[_ -]?key|token)")),
    ("tokens_de_controle", re.compile(r"(<\|im_start\|>|<\|system\|>|\[INST\]|</?system>)")),
]


def detect_injection(text: str) -> list[str]:
    """Heurística de baixa precisão: devolve nomes das regras que casaram.

    NÃO é a defesa principal (heurísticas são contornáveis). Serve para alerta e auditoria;
    a contenção real vem do sandbox, do menor privilégio e da redação de segredos.
    """
    return [name for name, pat in INJECTION_PATTERNS if pat.search(text)]
