# chacha_manual.py
# ChaCha20-Poly1305 feito "na mão", só com operações básicas do Python,
# para MOSTRAR os cálculos que a biblioteca cryptography faz por dentro.
#
# Por que existe: o enunciado (TrCC) pede que "os pacotes que contêm os
# cálculos do sistema criptográfico sejam mostrados e explicados", e a
# implementação vale 15 dos 30 pontos. O chat.py continua usando a
# biblioteca (mais segura e rápida); este arquivo é para estudo, para o
# exemplo ilustrativo do artigo (seção 4.2) e para os slides.
#
# PLANO (fazer uma função por vez e testar com o vetor da RFC 8439 antes
# de passar para a próxima). Os valores dos vetores estão no fim do
# arquivo; confira-os na própria RFC (https://www.rfc-editor.org/rfc/rfc8439).
#
#   Passo 1  rotl32(x, n)          rotação circular à esquerda em 32 bits
#            dica: ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF
#
#   Passo 2  quarter_round(a, b, c, d)
#            a += b; d ^= a; d <<<= 16
#            c += d; b ^= c; b <<<= 12
#            a += b; d ^= a; d <<<= 8
#            c += d; b ^= c; b <<<= 7
#            (toda soma com & 0xFFFFFFFF, que é o "módulo 2**32")
#            Teste: RFC 8439, seção 2.1.1.
#
#   Passo 3  estado_inicial(chave, contador, nonce) -> lista de 16 inteiros
#            linha 1: constantes "expand 32-byte k"
#            linhas 2 e 3: chave (8 palavras)
#            linha 4: contador + nonce (3 palavras)
#            dica: int.from_bytes(pedaco_de_4_bytes, "little")
#            Mostrar o estado como matriz 4x4 em hexadecimal (função mostrar_estado).
#
#   Passo 4  bloco_chacha20(chave, contador, nonce) -> 64 bytes
#            10 vezes: rodada de colunas (0,4,8,12) (1,5,9,13) (2,6,10,14) (3,7,11,15)
#                      rodada de diagonais (0,5,10,15) (1,6,11,12) (2,7,8,13) (3,4,9,14)
#            no fim: somar o estado inicial palavra a palavra e converter
#            para bytes em little-endian.
#            Imprimir o estado depois das 20 rodadas (vai para o artigo).
#            Teste: seção 2.3.2.
#
#   Passo 5  chacha20_cifrar(chave, contador, nonce, mensagem) -> bytes
#            gera um bloco por vez (contador, contador+1, ...) e faz XOR
#            com a mensagem. Teste: seção 2.4.2.
#
#   Passo 6  poly1305(chave32, mensagem) -> tag de 16 bytes
#            r = primeiros 16 bytes com "clamp":
#                r &= 0x0ffffffc0ffffffc0ffffffc0fffffff
#            s = últimos 16 bytes
#            p = 2**130 - 5
#            para cada pedaço de 16 bytes: n = int(pedaço + b"\x01", little)
#                acc = (acc + n) * r % p
#            tag = (acc + s) % 2**128, em 16 bytes little-endian.
#            Teste: seção 2.5.2.
#
#   Passo 7  aead_cifrar(chave, nonce, mensagem, aad) -> (cifrado, tag)
#            chave do Poly1305 = 32 primeiros bytes de bloco_chacha20(chave, 0, nonce)
#            cifrado = chacha20_cifrar(chave, 1, nonce, mensagem)
#            dados do MAC = aad + zeros até múltiplo de 16
#                         + cifrado + zeros até múltiplo de 16
#                         + len(aad) em 8 bytes little + len(cifrado) em 8 bytes little
#            Teste: seção 2.8.2.
#
#   Passo 8  aead_decifrar(chave, nonce, cifrado, tag, aad)
#            recalcula a tag e compara com hmac.compare_digest (tempo constante,
#            é a frase que o artigo cita na seção 3.5); só depois decifra.
#
#   Passo 9  comparar com a biblioteca: cifrar o exemplo do artigo
#            ("Oi, B!", chave 80..9f, nonce 00000001 0000000000000001, AAD b"A")
#            com aead_cifrar e com ChaCha20Poly1305(chave).encrypt(...)
#            e mostrar que dá igual: cifrado c96f7ece15b5,
#            tag e1af33b8269ad80287b8a4d41e985429.
#
# A ordem do main() no fim já segue esses passos: cada teste mostra
# "falta fazer" enquanto a função ainda não existir.


# ---------------- funções (escrever aqui, uma por vez) ----------------

def rotl32(x: int, n: int) -> int:
    raise NotImplementedError  # Passo 1


def quarter_round(a: int, b: int, c: int, d: int):
    raise NotImplementedError  # Passo 2


def estado_inicial(chave: bytes, contador: int, nonce: bytes) -> list:
    raise NotImplementedError  # Passo 3


def mostrar_estado(estado: list, titulo: str):
    raise NotImplementedError  # Passo 3 (só imprime a matriz 4x4)


def bloco_chacha20(chave: bytes, contador: int, nonce: bytes) -> bytes:
    raise NotImplementedError  # Passo 4


def chacha20_cifrar(chave: bytes, contador: int, nonce: bytes, mensagem: bytes) -> bytes:
    raise NotImplementedError  # Passo 5


def poly1305(chave32: bytes, mensagem: bytes) -> bytes:
    raise NotImplementedError  # Passo 6


def aead_cifrar(chave: bytes, nonce: bytes, mensagem: bytes, aad: bytes):
    raise NotImplementedError  # Passo 7


def aead_decifrar(chave: bytes, nonce: bytes, cifrado: bytes, tag: bytes, aad: bytes) -> bytes:
    raise NotImplementedError  # Passo 8


# ---------------- testes com os vetores da RFC 8439 ----------------
# (conferir os valores na RFC antes de confiar neles)

def teste(nome, funcao):
    # Roda um teste e mostra OK, FALHOU ou "falta fazer".
    try:
        resultado = funcao()
        print(f"{nome}: {'OK' if resultado else 'FALHOU'}")
    except NotImplementedError:
        print(f"{nome}: falta fazer")


def teste_quarter_round():
    # RFC 8439, seção 2.1.1
    return quarter_round(0x11111111, 0x01020304, 0x9b8d6f43, 0x01234567) == \
        (0xea2a92f4, 0xcb1cf8ce, 0x4581472e, 0x5881c4bb)


def teste_poly1305():
    # RFC 8439, seção 2.5.2
    chave = bytes.fromhex("85d6be7857556d337f4452fe42d506a8"
                          "0103808afb0db2fd4abff6af4149f51b")
    tag = poly1305(chave, b"Cryptographic Forum Research Group")
    return tag.hex() == "a8061dc1305136c6c22b8baf0c0127a9"


def teste_aead_rfc():
    # RFC 8439, seção 2.8.2
    chave = bytes(range(0x80, 0xa0))
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    mensagem = (b"Ladies and Gentlemen of the class of '99: If I could offer you "
                b"only one tip for the future, sunscreen would be it.")
    cifrado, tag = aead_cifrar(chave, nonce, mensagem, aad)
    return tag.hex() == "1ae10b594f09e26a7e902ecbd0600691"


def teste_exemplo_do_artigo():
    # Passo 9: o mesmo exemplo da seção 4.2 do artigo, conferido com a biblioteca.
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    chave = bytes(range(0x80, 0xa0))
    nonce = bytes.fromhex("000000010000000000000001")
    mensagem = "Oi, B!".encode("utf-8")
    cifrado, tag = aead_cifrar(chave, nonce, mensagem, b"A")
    biblioteca = ChaCha20Poly1305(chave).encrypt(nonce, mensagem, b"A")
    return cifrado + tag == biblioteca


if __name__ == "__main__":
    teste("Passo 2 - quarter-round (RFC 2.1.1)", teste_quarter_round)
    teste("Passo 6 - Poly1305 (RFC 2.5.2)", teste_poly1305)
    teste("Passo 7 - AEAD (RFC 2.8.2)", teste_aead_rfc)
    teste("Passo 9 - exemplo do artigo = biblioteca", teste_exemplo_do_artigo)
