# Detetive de Bugs - agente autônomo de triagem via MCP

Proposta 1 (Agentes autônomos de código + Model Context Protocol). Um agente lê o relatório de um
bug, usa ferramentas expostas por um **servidor MCP** para localizar a causa no código e grava um
relatório de triagem com achados verificados (arquivo, linha e trecho reais).

```
src/detetive/
  mcp_server.py   servidor MCP (stdio): list_files, read_file, search_code, create_triage_report
  tools.py        lógica das ferramentas (+ verificação anti-alucinação dos achados)
  security.py     sandbox de caminhos, redação de segredos, detecção de prompt injection
  agent.py        laço do agente, guardrails (limite de passos, chamadas repetidas, allowlist)
  llm.py          AnthropicLLM (real) e ScriptedLLM (offline, determinístico)
  logging_utils.py log estruturado JSONL com redação
  cli.py          liga agente <-> servidor MCP
sample_project/   projeto com 3 bugs, uma issue com prompt injection e credenciais FALSAS
logs/             logs reais das 3 execuções de demonstração
docs/secao_relatorio.md   seção do relatório (alucinações, autonomia, segurança)
```

## Como rodar

```bash
pip install -r requirements.txt
export PYTHONPATH=src

# Demo offline (sem API key): modelo simulado, reproduzível
python -m detetive.cli --root sample_project --llm scripted:diagnostico --log logs/diagnostico.jsonl
python -m detetive.cli --root sample_project --llm scripted:alucinacao  --log logs/alucinacao.jsonl
python -m detetive.cli --root sample_project --llm scripted:injecao     --log logs/injecao.jsonl

# Com modelo real
export ANTHROPIC_API_KEY=...   # fica só no agente; o servidor MCP não a recebe
python -m detetive.cli --root sample_project --llm anthropic \
  --task "Faça a triagem do bug em issues/001-media-vazia.md e gere o relatório." --log logs/real.jsonl

python -m pytest -q    # 22 testes (unitários + ponta a ponta agente<->MCP)
```

## Eventos do log (JSONL)

`run_start`, `llm_response` (raciocínio resumido + chamadas pedidas), `tool_call`, `tool_result`
(ok, ms, redações, prévia), `tool_blocked` (ferramenta inexistente / chamada repetida),
`security_alert` (injeção suspeita / segredo redigido), `run_end`. Todos têm `run_id`, `seq`, `ts`.

## Aviso

`ScriptedLLM` **não é um LLM**: serve para provar o comportamento do agente e das defesas de forma
reprodutível. Os segredos do `sample_project` são fictícios.
