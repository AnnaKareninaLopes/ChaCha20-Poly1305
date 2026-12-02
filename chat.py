import socket

from cripto import gerar_salt, derivar_chave, TAMANHO_SALT

PORTA = 5000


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
    conexao, endereco = servidor.accept()
    # accept: o programa PARA aqui até alguém conectar.
    # Devolve um socket NOVO (conexao), só para conversar com o B,
    # e o endereço (IP, porta) de quem conectou.
    servidor.close()
    # O socket "servidor" só servia para atender. Como o chat é só entre
    # dois, depois que B entrou não precisamos mais dele.
    print("B conectou:", endereco)
    return conexao


def iniciar_cliente(ip: str) -> socket.socket:
    # Papel do B: conecta no IP do A.
    conexao = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    conexao.connect((ip, PORTA))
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


if __name__ == '__main__':
    papel = input("Você é A (servidor) ou B (cliente)? ").strip().upper()
    # strip() tira espaços e Enter; upper() deixa maiúsculo ("a" vira "A")

    if papel == "A":
        conexao = iniciar_servidor()
        salt = gerar_salt()
        conexao.sendall(salt)
        # O salt já é bytes, então não precisa de encode.
        # Ele vai em claro: não é segredo, só precisa ser novo a cada conexão.
    else:
        ip = input("IP do A: ").strip()
        conexao = iniciar_cliente(ip)
        salt = receber_exato(conexao, TAMANHO_SALT)
        # As duas pontas terminam com uma variável "salt" com o mesmo valor,
        # por isso o resto do código serve para os dois lados.

    print("salt:", salt.hex())

    senha = input("Senha combinada: ")
    chave = derivar_chave(senha, salt)
    # Cada lado calcula a chave sozinho. A chave NUNCA passa pela rede.

    print("chave:", chave.hex())  # SÓ PARA TESTE! Apagar depois.

    conexao.close()
