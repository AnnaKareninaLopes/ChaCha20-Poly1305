import socket
import sys
import threading
from getpass import getpass
# getpass: igual ao input(), mas NÃO mostra na tela o que é digitado.

from cryptography.exceptions import InvalidTag

from cripto import gerar_salt, derivar_chave, TAMANHO_SALT
from protocolo import montar_pacote, desmontar_pacote

PORTA = 5000
TAMANHO_MAXIMO = 65536
# Maior corpo de pacote que aceitamos (64 KB). Sem esse limite, um atacante
# poderia mandar um tamanho falso enorme (até 4 GB) e travar o programa.
PROMPT = "Você: "
# Aparece no começo da linha para mostrar que dá para digitar.
CONFIRMACAO = "CHAT-OK"
FIM = "\x00FIM"
# Mensagem de controle enviada (cifrada) quando alguém digita "sair".
# Começa com o caractere nulo, que nunca vem de uma mensagem digitada
# (o laço de envio tira os "\x00"), então ninguém consegue mandar sem querer.
SENHA_MINIMA = 8
# Menor senha aceita, em caracteres. Não impede senha fraca ("12345678"
# passa), mas tira as muito curtas, que caem em segundos.
encerrando = threading.Event()
# Event é uma "bandeira" que as threads conseguem ver. Ela é levantada
# quando NÓS saímos, para a thread não avisar "a conexão caiu".
# Texto fixo que cada lado envia cifrado logo no início, para conferir a senha.


def meu_ip() -> str:
    # Descobre o IP deste computador na rede (o que o B tem que digitar).
    # Truque: "conectar" um socket UDP a um endereço da internet. UDP não
    # envia nada no connect; só faz o Windows escolher qual placa de rede
    # usaria. Aí o getsockname() diz o IP dessa placa.
    teste = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # SOCK_DGRAM = UDP (sem conexão, diferente do TCP do chat)
    try:
        teste.connect(("8.8.8.8", 80))
        return teste.getsockname()[0]
    except OSError:
        return "127.0.0.1"  # sem rede: só dá para testar no mesmo computador
    finally:
        teste.close()
        # finally: roda sempre, dando certo ou errado


def iniciar_servidor() -> socket.socket:
    # Papel do A: abre uma porta e espera o B conectar.
    servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # AF_INET: endereços IPv4 (tipo 192.168.0.10)
    # SOCK_STREAM: TCP, entrega os bytes na ordem e sem perder nada
    servidor.bind(("0.0.0.0", PORTA))
    # bind: "reserva" a porta 5000 neste computador.
    # "0.0.0.0" = aceita conexão vinda de qualquer placa de rede (wi-fi, cabo...)
    servidor.listen(1)
    # listen: começa a esperar. O 1 = no máximo 1 conexão na fila.
    print("Esperando B conectar na porta", PORTA, "...")
    print("No B, digite o IP:", meu_ip(), "(ou 127.0.0.1 se for neste mesmo computador)")
    conexao, endereco = servidor.accept()
    # accept: o programa PARA aqui até alguém conectar.
    # Devolve um socket NOVO (conexao), só para conversar com o B,
    # e o endereço (IP, porta) de quem conectou.
    servidor.close()
    # O socket "servidor" só servia para atender. Como o chat é só entre
    # dois, depois que B entrou não precisamos mais dele.
    print("B conectou:", endereco)
    return conexao


def iniciar_cliente(ip: str, porta: int = PORTA) -> socket.socket:
    # porta = PORTA: se ninguém disser a porta, usa a 5000.
    # Papel do B: conecta no IP do A.
    conexao = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    conexao.connect((ip, porta))
    # connect: liga no A. Se o A ainda não estiver esperando, dá erro.
    print("Conectado ao A")
    return conexao


def receber_exato(conexao: socket.socket, n: int) -> bytes:
    # Recebe EXATAMENTE n bytes.
    # O recv(n) devolve ATÉ n bytes: o TCP pode entregar os dados em pedaços.
    # Então repetimos o recv até juntar tudo.
    dados = b""
    while len(dados) < n:
        pedaco = conexao.recv(n - len(dados))  # pede só o que ainda falta
        if pedaco == b"":
            # recv devolve vazio quando o outro lado fechou a conexão
            raise ConnectionError("o outro lado desconectou")
        dados = dados + pedaco
    return dados


def receber_pacote(conexao: socket.socket, chave: bytes) -> tuple:
    # O TCP é um fluxo de bytes: ele não marca onde uma mensagem acaba.
    # Por isso o pacote começa com 4 bytes dizendo o tamanho do resto.
    # Lemos em duas partes: primeiro o tamanho, depois o corpo.
    tamanho_bytes = receber_exato(conexao, 4)
    tamanho = int.from_bytes(tamanho_bytes, "big")
    # int.from_bytes: o contrário do to_bytes do montar_pacote (4 bytes -> número)
    if tamanho > TAMANHO_MAXIMO:
        # O campo tamanho NÃO é protegido pela tag (ele vem antes do corpo).
        # Se veio um valor absurdo, não dá mais para saber onde começa o
        # próximo pacote, então o jeito é encerrar a conexão.
        raise ConnectionError("pacote grande demais (tamanho adulterado?)")
    corpo = receber_exato(conexao, tamanho)
    # Agora lemos exatamente o tamanho que o outro lado avisou.
    return desmontar_pacote(chave, corpo)
    # desmontar_pacote separa os campos e decifra.
    # Devolve (remetente, contador, mensagem), ou dá InvalidTag se algo estiver errado.


def mostrar(texto: str):
    # Usada pela thread para mostrar o que chegou SEM bagunçar a linha do "Você: ".
    # "\r" volta o cursor para o começo da linha, então o texto escreve POR CIMA
    # do "Você: " que estava esperando. O ljust completa com espaços para apagar
    # o que sobrar dele. Depois mostramos o "Você: " de novo, na linha de baixo.
    print("\r" + texto.ljust(len(PROMPT)))
    print(PROMPT, end="", flush=True)
    # end="": não pula linha (o cursor fica logo depois do "Você: ")
    # flush=True: mostra na hora (sem isso o Python pode segurar o texto)


def receber_mensagens(conexao: socket.socket, chave: bytes, eu: bytes):
    # Esta função roda numa THREAD, ou seja, "em paralelo" com o resto do programa.
    # Problema: o input() trava o programa esperando você digitar, e o
    # receber_pacote() também trava esperando chegar mensagem.
    # Se ficassem no mesmo lugar, um bloquearia o outro. Com a thread,
    # o programa principal cuida do input e esta função cuida de receber.
    ultimo = 0
    # Último contador aceito. Começa em 0 porque o contador 0 de cada lado
    # já foi usado na mensagem de confirmação (confirmar_senha).
    while True:
        try:
            remetente, contador, mensagem = receber_pacote(conexao, chave)
        except (InvalidTag, ValueError):
            # InvalidTag: a tag não conferiu -> o pacote foi alterado no caminho.
            # ValueError: o pacote veio tão estragado que nem dá para separar
            # os campos (ex.: corpo curto demais, nonce sem 12 bytes).
            # Nos dois casos a mensagem é descartada SEM ser mostrada, e o chat
            # continua (o receber_pacote já leu o pacote inteiro, então o
            # próximo começa no lugar certo).
            mostrar("[mensagem rejeitada: foi alterada no caminho]")
            continue
        except OSError:
            # OSError pega os dois casos de conexão fechada:
            # - ConnectionError (que é um tipo de OSError): o outro lado saiu;
            # - erro do próprio socket: nós mesmos fechamos ao digitar "sair".
            if encerrando.is_set():
                break  # fomos nós que saímos: não tem o que avisar
            # Se chegou aqui, a conexão caiu SEM a mensagem de fim (FIM).
            # Pode ter sido um problema de rede ou um atacante que derrubou a
            # conexão para esconder que apagou as últimas mensagens.
            mostrar("[a conexão caiu sem o aviso de fim: mensagens podem ter se perdido. Digite sair para fechar]")
            break

        # A tag já garantiu que o pacote não foi alterado. Mas um atacante pode
        # pegar um pacote VERDADEIRO e reenviar sem mudar nada. A tag continua
        # válida, então precisamos de mais duas conferências:

        if remetente == eu:
            # Reflexão: alguém devolveu para mim uma mensagem que EU enviei.
            mostrar("[mensagem rejeitada: veio com o meu próprio remetente (reflexão)]")
            continue
            # continue: pula o resto do laço e volta a esperar a próxima mensagem

        if contador <= ultimo:
            # Replay: o contador só sobe, então um número repetido ou menor
            # só pode ser uma mensagem antiga reenviada.
            mostrar("[mensagem rejeitada: contador " + str(contador) + " já foi usado (replay)]")
            continue

        if contador > ultimo + 1:
            # Pulo: o TCP entrega tudo em ordem, então se pulou um número,
            # alguém no meio do caminho apagou mensagens.
            faltando = contador - ultimo - 1
            mostrar("[atenção: " + str(faltando) + " mensagem(ns) do outro lado não chegaram]")
            # Aqui a mensagem é mostrada mesmo assim: ela é verdadeira (a tag
            # conferiu), só que outras se perderam antes dela.

        ultimo = contador

        if mensagem == FIM:
            # O outro lado saiu do jeito certo. Como o FIM vem cifrado e passa
            # pelas mesmas conferências (tag e contador), um atacante não
            # consegue fabricar um falso nem deixar faltar mensagem antes dele
            # sem que a gente perceba.
            mostrar("[o outro lado encerrou a conversa. Digite sair para fechar]")
            break

        mostrar(remetente.decode() + ": " + mensagem)


def confirmar_senha(conexao: socket.socket, chave: bytes, eu: bytes) -> bool:
    # Sem isto, se as senhas forem diferentes, ninguém percebe: cada lado fica
    # com uma chave diferente e TODAS as mensagens dão InvalidTag.
    # Então, antes de conversar, cada lado manda um texto fixo cifrado
    # (contador 0) e tenta decifrar o do outro.
    conexao.sendall(montar_pacote(chave, eu, 0, CONFIRMACAO))
    # Os dois lados enviam primeiro e só depois recebem. Não trava, porque o
    # pacote é pequeno e o sendall não espera o outro lado ler.
    try:
        remetente, contador, mensagem = receber_pacote(conexao, chave)
    except (InvalidTag, ValueError):
        return False
        # A tag não conferiu: a chave do outro lado é diferente -> senha diferente.
    return remetente != eu and contador == 0 and mensagem == CONFIRMACAO
    # Confere também se veio do OUTRO lado, com contador 0 e o texto certo.
    # A senha nunca é enviada: só provamos que os dois têm a mesma chave.


if __name__ == '__main__':
    papel = ""
    while papel not in ("A", "B"):
        papel = input("Você é A (servidor) ou B (cliente)? ").strip().upper()
        # strip() tira espaços e Enter; upper() deixa maiúsculo ("a" vira "A")
        # O laço repete a pergunta até a pessoa digitar A ou B.

    try:
        if papel == "A":
            conexao = iniciar_servidor()
            salt = gerar_salt()
            conexao.sendall(salt)
            # O salt já é bytes, então não precisa de encode.
            # Ele vai em claro: não é segredo, só precisa ser novo a cada conexão.
        else:
            ip = input("IP do A: ").strip()
            porta = PORTA
            if ":" in ip:
                # Aceita também "IP:porta" (ex.: 127.0.0.1:5001). Serve para a
                # demonstração do atacante.py, que fica no meio, na porta 5001.
                ip, porta_texto = ip.split(":")
                porta = int(porta_texto)
            conexao = iniciar_cliente(ip, porta)
            salt = receber_exato(conexao, TAMANHO_SALT)
            # As duas pontas terminam com uma variável "salt" com o mesmo valor,
            # por isso o resto do código serve para os dois lados.
    except ConnectionRefusedError:
        print("Não foi possível conectar: o A ainda não está esperando.")
        print("Abra o chat como A primeiro e tente de novo.")
        sys.exit(1)
        # sys.exit(1): encerra o programa. O 1 indica que terminou com erro.
    except OSError as erro:
        # Outros problemas de rede: IP digitado errado, porta 5000 já em uso,
        # o outro lado caiu antes de mandar o salt...
        print("Erro de conexão:", erro)
        sys.exit(1)

    print("salt:", salt.hex())

    while True:
        senha = getpass("Senha combinada (mínimo " + str(SENHA_MINIMA) + " caracteres): ")
        # A senha não aparece enquanto é digitada: quem olha a tela não vê.
        # Atenção: no console "Run" do PyCharm isso não funciona (ele avisa e
        # mostra a senha). Rode pelo terminal: python chat.py
        if len(senha) >= SENHA_MINIMA:
            break
        print("Senha curta demais. Use pelo menos", SENHA_MINIMA, "caracteres (uma frase é melhor).")
    print("Calculando a chave...")
    # O scrypt demora ~0,4 s de propósito (ver cripto.py).
    chave = derivar_chave(senha, salt)
    # Cada lado calcula a chave sozinho. A chave NUNCA passa pela rede.

    if papel == "A":
        eu = b"A"
    else:
        eu = b"B"
    # "eu" vai no pacote como remetente (AAD) e escolhe o id do nonce.

    try:
        senha_ok = confirmar_senha(conexao, chave, eu)
    except OSError:
        senha_ok = False
        # O outro lado fechou durante a confirmação (provavelmente porque
        # ELE descobriu primeiro que a senha não confere).
    if not senha_ok:
        print("As senhas não conferem. Combinem a senha de novo e reiniciem o chat.")
        conexao.close()
        sys.exit(1)

    receptor = threading.Thread(target=receber_mensagens, args=(conexao, chave, eu), daemon=True)
    # target: a função que a thread vai rodar; args: os parâmetros dela.
    # daemon=True: quando o programa principal terminar, a thread termina junto
    # (senão o programa ficaria preso esperando o recv dela).
    receptor.start()
    # start: começa a rodar a função em paralelo. A partir daqui, as mensagens
    # que chegam aparecem na tela enquanto você digita.

    print("Conversa iniciada. Digite as mensagens e Enter. 'sair' encerra.")
    contador = 1
    # Cada lado tem o seu contador, que sobe a cada mensagem enviada.
    # Começa em 1 porque o 0 já foi usado na confirmação: repetir o 0
    # repetiria o nonce, e isso NUNCA pode acontecer (ver o T12).
    # Junto com o id (A=1, B=2), isso garante que o nonce nunca se repete.

    fins_seguidos = 0
    # Conta quantos "fim da entrada" (EOFError) vieram um atrás do outro.

    while True:
        try:
            texto = input(PROMPT)
        except KeyboardInterrupt:
            # Ctrl+C: encerra o chat direitinho, como se fosse "sair".
            print()
            break
        except EOFError:
            # EOFError: o input recebeu "fim da entrada" em vez de uma linha.
            # Alguns terminais do Windows mandam um caractere nulo (aparece
            # como ^@) quando se digita letra maiúscula com acento (ex.: É),
            # e o Python entende isso como fim da entrada.
            # Por isso não fechamos na primeira vez: avisamos e deixamos
            # digitar de novo. Mas se vier 3 vezes seguidas, a entrada
            # realmente fechou (senão o laço ficaria rodando sem parar).
            fins_seguidos = fins_seguidos + 1
            if fins_seguidos >= 3:
                print()
                break
            print()
            print("[o terminal não entendeu o que foi digitado. Digite de novo]")
            continue
        fins_seguidos = 0
        texto = texto.replace("\x00", "")
        # "\x00" é o caractere nulo (o ^@). Se ele vier no meio do texto,
        # tiramos, para não ir junto na mensagem.
        if texto.strip().lower() == "sair":
            break
        if texto == "":
            continue  # Enter sem nada: não envia
        try:
            pacote = montar_pacote(chave, eu, contador, texto)
        except UnicodeEncodeError:
            # Alguns terminais entregam um caractere "estragado" (ex.: com Shift
            # ou acento), que não pode virar bytes em UTF-8. Em vez de fechar o
            # programa, avisa e deixa digitar de novo. O contador não sobe,
            # porque nada foi enviado.
            print("[mensagem com caractere inválido, não enviada. Digite de novo]")
            continue
        try:
            conexao.sendall(pacote)
        except OSError:
            # o outro lado já saiu e a conexão caiu
            print("[não foi possível enviar: conexão encerrada]")
            break
        contador = contador + 1
        # Sobe DEPOIS de enviar: a próxima mensagem usa um nonce novo.

    encerrando.set()
    # Levanta a bandeira: daqui em diante, a conexão fechar é esperado.
    try:
        conexao.sendall(montar_pacote(chave, eu, contador, FIM))
        # Avisa o outro lado que a saída foi de propósito. Sem isso, ele não
        # saberia diferenciar "a pessoa saiu" de "um atacante derrubou a
        # conexão depois de apagar as últimas mensagens".
    except OSError:
        pass  # a conexão já tinha caído; não tem como avisar
    try:
        conexao.shutdown(socket.SHUT_RDWR)
        # shutdown avisa o outro lado que acabou (o recv dele recebe vazio)
    except OSError:
        pass  # a conexão já tinha caído; não tem o que avisar
    conexao.close()
    print("Chat encerrado.")
