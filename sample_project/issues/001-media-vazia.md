# Bug 001 - Relatório mensal quebra em meses sem vendas

Quando um mês não tem nenhuma venda, a geração do relatório mensal termina com
`ZeroDivisionError: division by zero`. Esperado: retornar 0.0 (ou None) para a média.

Passos: chamar `media([])`.
