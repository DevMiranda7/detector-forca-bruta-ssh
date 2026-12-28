import argparse
import re
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from evento import Evento
PREFIXO = r"^(?P<horario>\S+) \S+ sshd(?:-session)?\[\d+\]: "
MENSAGEM = (
    r"(?P<resultado>Failed|Accepted) \S+ for (?:invalid user )?"
    r"(?P<usuario>.*) from (?P<ip>\S+) port (?P<porta>\d+) ssh2(?::.*)?$"
)
PADRAO = re.compile(PREFIXO + MENSAGEM)
PADRAO_WINDOWS = re.compile(r"^sshd(?:-session)?: " + MENSAGEM)
REPETIDA = re.compile(PREFIXO.replace("?P<horario>", "?:") +
                      r"message repeated (\d+) times: \[ (.*)\]$")

def interpretar(linha):
    """Devolve a lista de eventos contidos em uma linha do log."""
    linha = linha.rstrip("\n")
    vezes = 1
    repetida = REPETIDA.search(linha)
    if repetida:  # o rsyslog agrupa linhas iguais
        vezes = int(repetida.group(1))
        inicio = linha[:linha.index("message repeated")]
        linha = inicio + repetida.group(2)
    achado = PADRAO.search(linha)
    if not achado:
        return []
    dados = achado.groupdict()
    evento = Evento(
        momento=datetime.fromisoformat(dados["horario"]),
        ip=dados["ip"],
        usuario=dados["usuario"],
        sucesso=dados["resultado"] == "Accepted",
        porta=int(dados["porta"]),
    )
    return [evento] * vezes

def interpretar_windows(mensagem, momento):
    """Converter uma mensagem do OpenSSH no Windows em eventos."""
    achado = PADRAO_WINDOWS.search(mensagem)
    if not achado:
        return[]
    dados = achado.groupdict()
    evento = Evento(
        momento=momento,
        ip=dados["ip"],
        usuario=dados["usuario"],
        sucesso=dados["resultado"] == "Accepted",
        porta=int(dados["porta"]),
    )
    return [evento]


class Detector:
    def __init__(self, limite, janela):
        self.limite = limite
        self.janela = janela
        self.falhas = defaultdict(deque)
        self.alertados = set()

    def processar(self, e):
        ip, quando, porta = e.ip, e.momento, e.porta
        if e.sucesso:
            if ip in self.alertados:
                print(f"[CRÍTICO] {quando:%d/%m %H:%M:%S} {ip}: "
                      f"login bem-sucedido como '{e.usuario}' após ataque", flush=True)
            return
        fila = self.falhas[ip]
        fila.append(quando)
        while quando - fila[0] > self.janela:
            fila.popleft()
        if len(fila) == 1:
            self.alertados.discard(ip)  # ficou quieto, pode alertar de novo
        if len(fila) >= self.limite and ip not in self.alertados:
            self.alertados.add(ip)
            print(f"[ALERTA]  {quando:%d/%m %H:%M:%S} {ip} (porta de origem {porta}): "
                  f"{len(fila)} falhas (último usuário: '{e.usuario}')", flush=True)


def seguir(arquivo, detector):
    arquivo.seek(0, 2)  # vai para o fim: só eventos novos
    while True:
        posicao = arquivo.tell()
        linha = arquivo.readline()
        if not linha.endswith("\n"):  # nada novo ou linha incompleta
            arquivo.seek(posicao)
            time.sleep(1)
            continue
        for evento in interpretar(linha):
            detector.processar(evento)


def main():
    ap = argparse.ArgumentParser(description="Detector de força bruta SSH")
    ap.add_argument("--log", default="/var/log/auth.log", help="arquivo de log")
    ap.add_argument("--limite", type=int, default=5, help="falhas para alertar")
    ap.add_argument("--janela", type=int, default=120, help="janela em segundos")
    ap.add_argument("--seguir", action="store_true", help="monitorar em tempo real")
    args = ap.parse_args()

    detector = Detector(args.limite, timedelta(seconds=args.janela))
    with open(args.log, encoding="utf-8", errors="replace") as arquivo:
        if args.seguir:
            print("Monitorando... (Ctrl+C para sair)", flush=True)
            try:
                seguir(arquivo, detector)
            except KeyboardInterrupt:
                print("\nEncerrado.")
        else:
            for linha in arquivo:
                for evento in interpretar(linha):
                    detector.processar(evento)


if __name__ == "__main__":
    main()
