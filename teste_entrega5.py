"""
Testes de criptoanálise do Chat Seguro (versão com senha + scrypt).
Coloque na mesma pasta do cripto.py e rode uma vez:
    python teste_entrega5.py
O script repete todos os testes RODADAS vezes, cada uma com salt e chave novos.
"""

import time

from cryptography.exceptions import InvalidTag

from protocolo import montar_pacote
from cripto import ID_A, ID_B, cifrar, decifrar, derivar_chave, gerar_salt, montar_nonce

SENHA = "senha-de-teste"
AAD_A = b"A"
RODADAS = 5


def tenta_decifrar(chave, nonce, pacote, aad):
    # Devolve o texto se a mensagem for aceita, ou None se for rejeitada.
    try:
        return decifrar(chave, nonce, pacote, aad)
    except InvalidTag:
        return None


# Cada teste devolve (observado, confere).

def t1(chave, salt):
    msg = "Oi B, reunião às 14h"
    nonce = montar_nonce(ID_A, 0)
    r = tenta_decifrar(chave, nonce, cifrar(chave, nonce, msg, AAD_A), AAD_A)
    return f"Exibida: '{r}'", r == msg


def t2(chave, salt):
    nonce = montar_nonce(ID_A, 0)
    p = bytearray(cifrar(chave, nonce, "Transfere R$ 100", AAD_A))
    p[0] ^= 1                                   # inverte 1 bit do 1º byte
    r = tenta_decifrar(chave, nonce, bytes(p), AAD_A)
    return ("Rejeitada (InvalidTag)" if r is None else f"Aceita: '{r}'"), r is None


def t3(chave, salt):
    nonce = montar_nonce(ID_A, 0)
    p = cifrar(chave, nonce, "Sou o A", AAD_A)
    r = tenta_decifrar(chave, nonce, p, b"B")   # atacante troca o remetente
    return ("Rejeitada (InvalidTag)" if r is None else f"Aceita: '{r}'"), r is None


def t4(chave, salt):
    nonce = montar_nonce(ID_A, 0)
    p = cifrar(chave, nonce, "Mensagem secreta", AAD_A)
    chave_errada = derivar_chave("senha-errada", salt)
    r = tenta_decifrar(chave_errada, nonce, p, AAD_A)
    return ("Rejeitada (InvalidTag)" if r is None else f"Aceita: '{r}'"), r is None


def t5(chave, salt):
    msg = "Pode pagar o boleto"
    nonce = montar_nonce(ID_A, 0)
    p = cifrar(chave, nonce, msg, AAD_A)
    r1 = tenta_decifrar(chave, nonce, p, AAD_A)
    r2 = tenta_decifrar(chave, nonce, p, AAD_A)  # o mesmo pacote de novo
    return f"1ª vez: '{r1}'; 2ª vez: '{r2}'", r1 == msg and r2 == msg


def t6(chave, salt):
    # Erro de programação: o contador não foi incrementado, mesmo nonce duas vezes.
    nonce = montar_nonce(ID_A, 0)
    m1, m2 = "Oi B, tudo certo", "Senha: tigre4242"          # 16 bytes cada
    c1 = cifrar(chave, nonce, m1, AAD_A)[:-16]                # tira a tag
    c2 = cifrar(chave, nonce, m2, AAD_A)[:-16]
    # Mesmo nonce => mesmo keystream => C1 xor C2 = M1 xor M2.
    rec = bytes(a ^ b ^ c for a, b, c in zip(c1, c2, m1.encode())).decode("utf-8", "replace")
    return f"Recuperou '{rec}'", rec == m2


def t8(chave, salt):
    outro_salt = gerar_salt()
    igual_mesmo_salt = derivar_chave(SENHA, salt) == chave
    igual_outro_salt = derivar_chave(SENHA, outro_salt) == chave
    return (f"mesmo salt -> chaves iguais: {igual_mesmo_salt}; "
            f"outro salt -> chaves iguais: {igual_outro_salt}"), igual_mesmo_salt and not igual_outro_salt


def t9(chave, salt, qtd=1000):
    nonces = [montar_nonce(ID_A, i) for i in range(qtd)] + [montar_nonce(ID_B, i) for i in range(qtd)]
    repetidos = len(nonces) - len(set(nonces))
    return f"{len(nonces)} nonces, {repetidos} repetidos", repetidos == 0


def t10(chave, salt):
    chave_antiga = derivar_chave(SENHA, gerar_salt())         # conexão anterior
    nonce = montar_nonce(ID_A, 0)
    p_antigo = cifrar(chave_antiga, nonce, "Pode pagar o boleto", AAD_A)
    r = tenta_decifrar(chave, nonce, p_antigo, AAD_A)        # chega na conexão atual
    return ("Rejeitada (InvalidTag)" if r is None else f"Aceita: '{r}'"), r is None


def t11(chave, salt):
    a = len(cifrar(chave, montar_nonce(ID_A, 0), "sim", AAD_A))
    b = len(cifrar(chave, montar_nonce(ID_A, 1), "não", AAD_A))
    return f"'sim' = {a} bytes, 'não' = {b} bytes (cifrado + tag)", a != b


def t23(chave, salt):
    # Mesmo teste do T11, mas com o pacote do chat, que usa padding.
    a = len(montar_pacote(chave, b"A", 1, "sim"))
    b = len(montar_pacote(chave, b"A", 2, "não"))
    return f"'sim' = {a} bytes, 'não' = {b} bytes (pacote inteiro)", a == b


TESTES = [
    ("T1", "Envio normal de A para B", "Mensagem decifrada", t1),
    ("T2", "Atacante altera 1 bit do cifrado", "Rejeitada", t2),
    ("T3", "Atacante troca o AAD (remetente A -> B)", "Rejeitada", t3),
    ("T4", "Receptor com a senha errada", "Rejeitada", t4),
    ("T5", "Replay: mesmo pacote entregue duas vezes na mesma conexão",
     "Aceito duas vezes pela biblioteca (quem barra o replay é o chat.py)", t5),
    ("T6", "Nonce repetido por erro de programação; atacante conhece a 1ª mensagem",
     "Recupera a 2ª mensagem sem a senha", t6),
    ("T8", "Mesma senha com o mesmo salt e com outro salt",
     "Mesmo salt -> mesma chave; outro salt -> chave diferente", t8),
    ("T9", "Nonces de A e de B nas primeiras 1000 mensagens de cada um", "Nenhum repetido", t9),
    ("T10", "Pacote de uma conexão anterior (outro salt) reenviado", "Rejeitada", t10),
    ("T11", "Tamanho do cifrado para 'sim' e 'não'", "Tamanhos diferentes (cifra pura, sem padding)", t11),
    ("T23", "Tamanho do pacote do chat para 'sim' e 'não'", "Tamanhos iguais (com padding)", t23),
]


if __name__ == "__main__":
    tempos = []
    resultados = {cod: [] for cod, *_ in TESTES}

    for rodada in range(1, RODADAS + 1):
        salt = gerar_salt()
        inicio = time.perf_counter()
        chave = derivar_chave(SENHA, salt)               # T7: tempo do scrypt
        tempos.append((time.perf_counter() - inicio) * 1000)
        for cod, _, _, func in TESTES:
            resultados[cod].append(func(chave, salt))

    total_ok = 0
    for cod, cenario, esperado, _ in TESTES:
        acertos = sum(1 for _, ok in resultados[cod] if ok)
        total_ok += acertos == RODADAS
        print(f"\n[{cod}] {cenario}\n  Esperado : {esperado}"
              f"\n  Observado: {resultados[cod][-1][0]}"
              f"\n  Confere  : {acertos}/{RODADAS} rodadas")

    print(f"\n[T7] Tempo de uma derivação com scrypt (n = 2^17)"
          f"\n  Esperado : Centenas de milissegundos"
          f"\n  Observado: média {sum(tempos) / len(tempos):.1f} ms "
          f"(mín. {min(tempos):.1f}, máx. {max(tempos):.1f}) em {RODADAS} rodadas")

    print(f"\n{total_ok}/{len(TESTES)} testes conferiram em todas as {RODADAS} rodadas (T7 é só medição)")