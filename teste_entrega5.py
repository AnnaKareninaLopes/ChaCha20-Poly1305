"""
Testes T1 a T11 da Tabela 1 (entrega parcial, 25/11/2026).

Os testes chamam as funções do cripto.py direto, sem usar a rede. Em cada
um fazemos o papel de quem envia, de quem recebe ou de um atacante que
mexe nos dados no caminho. Cada rodada sorteia um salt novo, então a chave
também muda de uma rodada para outra.
"""

import time
# Usado no T7 para medir quanto tempo o scrypt leva.

from cryptography.exceptions import InvalidTag
# Erro da biblioteca quando a tag não confere. Nos testes, é assim que a
# gente sabe que a mensagem foi recusada.

from cripto import (ID_A, ID_B, cifrar, decifrar, derivar_chave, gerar_salt,
                    montar_nonce)
# Funções do nosso cripto.py. Os parênteses servem só para poder quebrar a
# linha, já que a lista ficou comprida.

RODADAS = 5                    # quantas vezes os testes T1 a T11 são repetidos
SENHA = "senha-do-chat"        # a senha que A e B combinaram antes
SENHA_ERRADA = "senha-errada"  # usada no T4, como se o receptor errasse a senha


def rejeitada(chave, nonce, cifrado, aad) -> bool:
    # Tenta decifrar e devolve True se a mensagem foi recusada.
    # Como o T2, o T3, o T4 e o T10 fazem essa mesma checagem, ela virou
    # uma função.
    try:
        decifrar(chave, nonce, cifrado, aad)
        return False
        # Se chegou nesta linha, a tag conferiu e a mensagem foi aceita.
    except InvalidTag:
        return True
        # A tag não conferiu e a biblioteca recusou a mensagem.


def xor(a: bytes, b: bytes) -> bytes:
    # Faz o XOR de a com b, um byte de cada vez.
    return bytes(x ^ y for x, y in zip(a, b))
    # zip(a, b) anda pelos dois ao mesmo tempo e vai formando pares
    # (a[0], b[0]), (a[1], b[1]) e assim por diante. Ele para quando o
    # menor dos dois acaba.
    # x ^ y faz o XOR de cada par. Cada byte é um número de 0 a 255.
    # bytes(...) junta os resultados de novo em um valor do tipo bytes.


# ---------------------------------------------------------------- testes
# Cada teste recebe a chave e o salt da rodada e devolve dois valores.
# O primeiro é True ou False, dizendo se deu o resultado esperado na
# Tabela 1. O segundo é um texto com o que aconteceu, para mostrar na tela.
# Cada teste usa um contador diferente no nonce, para não repetir nonce com
# a mesma chave. Só o T6 repete, porque é isso que ele quer testar.

def t1(chave, salt):
    # T1 é o envio normal de A para B. Esperamos que B consiga decifrar.
    msg = "Oi B, reunião às 14h"
    nonce = montar_nonce(ID_A, 0)                 # nonce de A com contador 0
    cifrado = cifrar(chave, nonce, msg, b"A")     # A cifra, com o remetente no AAD
    lida = decifrar(chave, nonce, cifrado, b"A")  # B decifra com a mesma chave
    return lida == msg, f'Decifrada: "{lida}"'
    # lida == msg só dá True se B leu exatamente o que A mandou.
    # O f antes das aspas cria uma f-string. O que estiver entre chaves é
    # trocado pelo valor da variável.


def t2(chave, salt):
    # No T2 o atacante muda 1 bit do cifrado. A mensagem tem que ser recusada.
    nonce = montar_nonce(ID_A, 1)
    cifrado = bytearray(cifrar(chave, nonce, "Oi B, reunião às 14h", b"A"))
    # bytes não pode ser alterado, então fazemos uma cópia em bytearray.
    cifrado[0] ^= 1
    # Inverte o último bit do primeiro byte. Escrever a ^= 1 é o mesmo que
    # escrever a = a ^ 1.
    ok = rejeitada(chave, nonce, bytes(cifrado), b"A")
    return ok, "Rejeitada (InvalidTag)" if ok else "ACEITA"
    # Se ok for True, devolve o primeiro texto. Se for False, devolve "ACEITA".


def t3(chave, salt):
    # No T3 o atacante troca o AAD e faz o pacote parecer que veio de B.
    # Como o AAD entra no cálculo da tag, a mensagem tem que ser recusada.
    nonce = montar_nonce(ID_A, 2)
    cifrado = cifrar(chave, nonce, "Oi B, reunião às 14h", b"A")
    ok = rejeitada(chave, nonce, cifrado, b"B")  # AAD trocado de A para B
    return ok, "Rejeitada (InvalidTag)" if ok else "ACEITA"


def t4(chave, salt):
    # No T4 o receptor usa a senha errada. A mensagem tem que ser recusada.
    nonce = montar_nonce(ID_A, 3)
    cifrado = cifrar(chave, nonce, "Oi B, reunião às 14h", b"A")
    chave_errada = derivar_chave(SENHA_ERRADA, salt)
    # O salt é o mesmo, mas com outra senha o scrypt gera outra chave.
    ok = rejeitada(chave_errada, nonce, cifrado, b"A")
    return ok, "Rejeitada (InvalidTag)" if ok else "ACEITA"


def t5(chave, salt):
    # No T5 o mesmo pacote chega duas vezes na mesma conexão (replay).
    # Esperamos que ele seja aceito nas duas, porque o receptor ainda não
    # olha o contador. O pacote não foi alterado, então a tag continua válida.
    msg = "Pode pagar o boleto"
    nonce = montar_nonce(ID_A, 4)
    pacote = cifrar(chave, nonce, msg, b"A")
    primeira = decifrar(chave, nonce, pacote, b"A")  # entrega normal
    segunda = decifrar(chave, nonce, pacote, b"A")   # o atacante manda o mesmo pacote de novo
    ok = primeira == segunda == msg
    # Em Python, a == b == c quer dizer (a == b) and (b == c).
    return ok, f'Aceito duas vezes: "{segunda}"'


def t6(chave, salt):
    # O T6 simula o erro que Böck et al. encontraram, o nonce repetido.
    # É como se o programa tivesse esquecido de aumentar o contador, e as
    # duas mensagens acabam usando o mesmo nonce e o mesmo keystream.
    # Esperamos que o atacante consiga ler a segunda mensagem sem a senha.
    m1 = "Oi B, tudo certo?"   # mensagem que o atacante já conhece ou adivinha
    m2 = "Senha: tigre4242"    # mensagem secreta
    # Para recuperar m2 inteira, m1 precisa ser do mesmo tamanho ou maior.
    nonce = montar_nonce(ID_A, 5)
    c1 = cifrar(chave, nonce, m1, b"A")[:-16]
    c2 = cifrar(chave, nonce, m2, b"A")[:-16]  # aqui está o erro, o mesmo nonce
    # [:-16] corta os 16 últimos bytes, que são a tag, e sobra só o cifrado.

    # Daqui em diante fazemos o papel do atacante, que só tem c1, c2 e m1.
    # C1 xor C2 = (M1 xor K) xor (M2 xor K) = M1 xor M2, porque o K se anula.
    # Fazendo mais um XOR com M1, sobra M2.
    recuperada = xor(xor(c1, c2), m1.encode("utf-8")).decode("utf-8")
    return recuperada == m2, f'Recuperou "{recuperada}"'


def t7(chave, salt):
    # O T7 mede quanto tempo leva uma derivação de chave com o scrypt
    # (n = 2^14). Aqui não tem certo ou errado, é só uma medição. A gente
    # espera algo na casa das dezenas de milissegundos.
    inicio = time.perf_counter()
    # perf_counter() é um relógio bem preciso, em segundos. O valor sozinho
    # não quer dizer nada, o que importa é a diferença entre duas leituras.
    derivar_chave(SENHA, gerar_salt())
    ms = (time.perf_counter() - inicio) * 1000  # passa de segundos para milissegundos
    return True, ms
    # Diferente dos outros testes, aqui devolvemos o número e não um texto,
    # porque o main usa esse valor para calcular a média, o mínimo e o máximo.


def t8(chave, salt):
    # O T8 deriva a chave com a mesma senha duas vezes, uma com o mesmo salt
    # e outra com um salt novo. Com o mesmo salt a chave tem que sair igual,
    # e com outro salt tem que sair diferente.
    mesma = derivar_chave(SENHA, salt)          # repete a derivação da rodada
    outra = derivar_chave(SENHA, gerar_salt())  # mesma senha com um salt novo
    ok = mesma == chave and outra != chave
    return ok, ("Mesmo salt: chaves iguais; outro salt: chaves diferentes"
                if ok else "FALHOU")


def t9(chave, salt):
    # O T9 gera os nonces das primeiras 1.000 mensagens de A e de B.
    # Nenhum pode se repetir, e quem garante isso é o id no começo do nonce.
    nonces = [montar_nonce(ID_A, i) for i in range(1000)]
    nonces += [montar_nonce(ID_B, i) for i in range(1000)]
    # A primeira linha monta uma lista com 1.000 nonces de A, com o contador
    # indo de 0 a 999. A segunda faz o mesmo para B e junta no fim da lista.
    repetidos = len(nonces) - len(set(nonces))
    # Um set guarda cada valor uma vez só. Se tivesse algum nonce repetido,
    # o set ficaria menor que a lista.
    return repetidos == 0, f"{len(nonces)} nonces, {repetidos} repetidos"


def t10(chave, salt):
    # No T10 o atacante reenvia um pacote que capturou em uma conexão
    # anterior. Aquela conexão usou outro salt e, por isso, outra chave.
    # A mensagem tem que ser recusada.
    chave_antiga = derivar_chave(SENHA, gerar_salt())
    nonce = montar_nonce(ID_A, 0)
    # O contador começa em 0 nas duas conexões, então o nonce é igual e só
    # a chave muda.
    antigo = cifrar(chave_antiga, nonce, "Pode pagar o boleto", b"A")
    ok = rejeitada(chave, nonce, antigo, b"A")  # o receptor usa a chave da conexão atual
    return ok, "Rejeitada (InvalidTag)" if ok else "ACEITA"


def t11(chave, salt):
    # O T11 compara o tamanho do cifrado (com a tag) de "sim" e de "não".
    # O cifrado tem o mesmo tamanho do texto original, mais 16 bytes de tag.
    # Como não usamos padding, os tamanhos têm que sair diferentes.
    sim = len(cifrar(chave, montar_nonce(ID_A, 6), "sim", b"A"))
    nao = len(cifrar(chave, montar_nonce(ID_A, 7), "não", b"A"))
    # "sim" tem 3 bytes e "não" tem 4, porque o "ã" ocupa 2 bytes em UTF-8.
    ok = sim == 19 and nao == 20  # 3 + 16 e 4 + 16
    return ok, f'"sim" = {sim} bytes, "não" = {nao} bytes'


TESTES = [
    ("T1", "Envio normal de A para B", t1),
    ("T2", "Atacante altera 1 bit do texto cifrado", t2),
    ("T3", "Atacante troca o AAD (A por B)", t3),
    ("T4", "Receptor usa a senha errada", t4),
    ("T5", "Replay na mesma conexão", t5),
    ("T6", "Nonce repetido; atacante conhece a 1ª msg", t6),
    ("T7", "Tempo de uma derivação scrypt (n = 2^14)", t7),
    ("T8", "Mesma senha com mesmo salt e com outro salt", t8),
    ("T9", "Nonces de A e B nas primeiras 1.000 msgs", t9),
    ("T10", "Pacote de conexão anterior reenviado", t10),
    ("T11", 'Tamanho cifrado + tag de "sim" e "não"', t11),
]
# Cada item tem o número do teste, o cenário e a função. As funções entram
# sem parênteses porque aqui só guardamos a função, ela é chamada depois no
# main.


def main():
    sucessos = {nome: 0 for nome, _, _ in TESTES}
    # Cria o dicionário {"T1": 0, "T2": 0, ...} para contar em quantas
    # rodadas cada teste deu certo. O _ é para os campos que não usamos.
    observado = {}  # guarda o último resultado de cada teste para o resumo
    tempos = []     # guarda os 5 tempos do T7

    for rodada in range(1, RODADAS + 1):
        # range(1, 6) vai de 1 até 5, o último número fica de fora.
        salt = gerar_salt()
        chave = derivar_chave(SENHA, salt)
        # Cada rodada funciona como uma conexão nova, com salt e chave novos.
        print(f"\n=== Rodada {rodada}/{RODADAS} | salt {salt.hex()} ===")

        for nome, cenario, funcao in TESTES:
            passou, resultado = funcao(chave, salt)
            # Aqui funcao é o t1, o t2 etc., e é nesta linha que ela roda.
            if nome == "T7":
                tempos.append(resultado)
                resultado = f"{resultado:.1f} ms"
                # O :.1f mostra o número com uma casa decimal.
            sucessos[nome] += passou
            # True vale 1 e False vale 0, então essa soma conta os acertos.
            observado[nome] = resultado
            print(f"  {nome:<4} {'OK   ' if passou else 'FALHA'} {resultado}")
            # O :<4 ocupa 4 espaços alinhando à esquerda, para as colunas
            # ficarem retas na tela.

    print("\n" + "=" * 78)
    # "=" * 78 repete o sinal de igual 78 vezes e forma uma linha.
    print("RESUMO (Tabela 1)")
    print("=" * 78)
    for nome, cenario, _ in TESTES:
        if nome == "T7":
            media = sum(tempos) / len(tempos)
            res = (f"Média de {media:.1f} ms "
                   f"(mín. {min(tempos):.1f}; máx. {max(tempos):.1f})")
        else:
            res = f"{observado[nome]} ({sucessos[nome]}/{RODADAS})"
            # Fica, por exemplo, "Rejeitada (InvalidTag) (5/5)", igual à Tabela 1.
        print(f"{nome:<4} {cenario:<45} {res}")


if __name__ == "__main__":
    main()
# Os testes só rodam quando o arquivo é executado direto
# (python teste_entrega5.py), e não quando outro arquivo importa este.
