"""Paginação de listas. A API pública documenta páginas começando em 1."""


def paginar(itens, pagina, tamanho):
    """Retorna os itens da página (1-indexada) com `tamanho` itens por página."""
    inicio = pagina * tamanho
    return itens[inicio:inicio + tamanho]
