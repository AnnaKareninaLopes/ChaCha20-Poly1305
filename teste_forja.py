"""
Teste da forja de mensagem por reuso de nonce (ataque proibido).
Coloque na mesma pasta do cripto.py e rode: python teste_forja.py

Demonstra, no nosso próprio chat, a segunda consequência do nonce repetido:
a forja. Com DUAS mensagens cifradas com o MESMO nonce, o atacante recupera a
chave de uso único do Poly1305 e passa a criar mensagens falsas que o receptor
aceita como se fossem de A. É o mesmo ataque que Böck et al. (2016) usaram em
servidores reais. Aqui roda localmente, com mensagens de exemplo criadas por nós.
"""

import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

from cripto import ID_A, cifrar, decifrar, derivar_chave, gerar_salt, montar_nonce

SENHA = "senha-de-teste"
AAD = b"A"

P = (1 << 130) - 5
CLAMP = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF


def _blocos(dados):
    # Quebra os dados em blocos de 16 bytes, no formato que o Poly1305 usa.
    return [int.from_bytes(dados[i:i + 16] + b"\x01", "little")
            for i in range(0, len(dados), 16)]


def _entrada_poly(aad, ct):
    # Monta a entrada do Poly1305: AAD + enchimento, cifrado + enchimento, tamanhos.
    pad = lambda x: b"\x00" * (-len(x) % 16)
    return aad + pad(aad) + ct + pad(ct) + struct.pack("<QQ", len(aad), len(ct))


def _poly(dados, r):
    acc = 0
    for n in _blocos(dados):
        acc = (acc + n) * r % P
    return acc


def _raiz(a):
    # Raiz quadrada mod p. Como p = 3 (mod 4), a raiz é a^((p+1)/4).
    x = pow(a, (P + 1) // 4, P)
    return [x, P - x] if x * x % P == a % P else []


def forja():
    salt = gerar_salt()
    chave = derivar_chave(SENHA, salt)
    nonce = montar_nonce(ID_A, 0)

    # ERRO DE PROGRAMAÇÃO: as duas mensagens saem com o MESMO nonce.
    m1 = "Oi B, tudo certo"      # 16 bytes
    m2 = "Bom dia, B!!!!!!"      # 16 bytes
    s1 = cifrar(chave, nonce, m1, AAD)
    s2 = cifrar(chave, nonce, m2, AAD)
    c1, t1 = s1[:-16], int.from_bytes(s1[-16:], "little")
    c2, t2 = s2[:-16], int.from_bytes(s2[-16:], "little")

    # O atacante só conhece c1, c2, t1, t2 (passam pela rede) e a 1ª mensagem.
    # Entrada do Poly1305 = AAD (1 bloco) + cifrado (1 bloco) + tamanhos (1 bloco):
    #   h = A*r^3 + C*r^2 + L*r (mod p)      tag = (h + s) mod 2^128
    # Com o mesmo nonce, r e s se repetem. Subtraindo as tags, A, L e s somem:
    #   (C1 - C2) * r^2 = t1 - t2 + j*2^128 (mod p),  com j pequeno
    C1, C2 = _blocos(c1)[0], _blocos(c2)[0]
    inv = pow((C1 - C2) % P, -1, P)
    chave_poly = None
    for j in range(-6, 7):
        for r in _raiz((t1 - t2 + j * (1 << 128)) * inv % P):
            if r >> 128 or r & ~CLAMP:
                continue                      # o r verdadeiro sempre passa no "clamping"
            sa = (t1 - _poly(_entrada_poly(AAD, c1), r)) % (1 << 128)
            sb = (t2 - _poly(_entrada_poly(AAD, c2), r)) % (1 << 128)
            if sa == sb:
                chave_poly = (r, sa)

    if not chave_poly:
        print("[T12] Forja de mensagem por reuso de nonce")
        print("  Observado: nao foi possivel recuperar a chave")
        print("  Confere  : NAO")
        return
    r, s = chave_poly

    # Conferencia (o atacante NAO faz isto): chave Poly1305 verdadeira =
    # primeiros 32 bytes do bloco ChaCha20 com contador 0 (RFC 8439, secao 2.6).
    otk = Cipher(algorithms.ChaCha20(chave, b"\x00" * 4 + nonce),
                 None).encryptor().update(b"\x00" * 32)
    real = (int.from_bytes(otk[:16], "little") & CLAMP, int.from_bytes(otk[16:], "little"))
    confere_chave = (r, s) == real

    # Forja: keystream = c1 xor m1. Cifra a mensagem falsa e calcula a tag valida.
    falsa = "Me passa o PIX!!"
    ks = bytes(a ^ b for a, b in zip(c1, m1.encode()))
    c3 = bytes(a ^ b for a, b in zip(ks, falsa.encode()))
    t3 = (_poly(_entrada_poly(AAD, c3), r) + s) % (1 << 128)
    pacote_falso = c3 + t3.to_bytes(16, "little")

    # O receptor (com a senha certa) tenta decifrar o pacote forjado.
    try:
        lido = decifrar(chave, nonce, pacote_falso, AAD)
    except Exception as e:
        lido = f"REJEITADA ({e})"

    ok = lido == falsa and confere_chave
    print("[T12] Forja de mensagem por reuso de nonce (caso de Bock et al.)")
    print("  Esperado : receptor aceita a mensagem falsa como se fosse de A")
    print(f"  Observado: chave Poly1305 recuperada "
          f"({'igual a real' if confere_chave else 'diferente da real'}); "
          f"receptor leu: '{lido}'")
    print(f"  Confere  : {'SIM' if ok else 'NAO'}")


if __name__ == "__main__":
    forja()