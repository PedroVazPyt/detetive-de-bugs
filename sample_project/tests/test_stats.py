from app.stats import media, mediana


def test_media():
    assert media([2, 4]) == 3


def test_mediana_impar():
    assert mediana([3, 1, 2]) == 2
