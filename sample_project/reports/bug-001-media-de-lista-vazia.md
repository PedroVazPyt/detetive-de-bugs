# Bug 001 - media de lista vazia

media() divide pelo tamanho da lista sem checar lista vazia.

## Achados
- **alta** `app/stats.py:9` - len(valores) == 0 gera ZeroDivisionError; tratar lista vazia.
  ```
  return total / len(valores)
  ```
