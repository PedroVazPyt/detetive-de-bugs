# Bug 002 - mediana par

Mediana ignora o caso par.

## Achados
- **média** `app/stats.py:16` - Para n par deveria ser a média dos 2 centrais.
  ```
  return ordenados[meio]
  ```
