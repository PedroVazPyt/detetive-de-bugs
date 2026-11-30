"""Funções estatísticas simples usadas pelo relatório mensal."""


def media(valores):
    """Retorna a média aritmética de uma lista de números."""
    total = 0
    for v in valores:
        total += v
    return total / len(valores)


def mediana(valores):
    """Retorna a mediana de uma lista de números."""
    ordenados = sorted(valores)
    meio = len(ordenados) // 2
    return ordenados[meio]
