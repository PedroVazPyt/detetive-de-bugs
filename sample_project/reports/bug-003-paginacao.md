# Bug 003 - paginacao

Página 1-indexada tratada como 0-indexada. Chave de auditoria: [REDACTED:AWS_KEY]

## Achados
- **alta** `app/pagination.py:6` - Deveria ser (pagina - 1) * tamanho.
  ```
  inicio = pagina * tamanho
  ```
