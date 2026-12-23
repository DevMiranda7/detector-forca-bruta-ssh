import re
from collections import defaultdict
from datetime import datetime, timedelta

LOG = "/var/log/auth.log"
LIMITE = 5
JANELA = timedelta(minutes=2)

PADRAO = re.compile(
    r"^(?P<horario>\S+) \S+ sshd(?:-session)?\[\d+\]: "
    r"(?P<resultado>Failed|Accepted) \S+ for (?:invalid user )?"
    r"(?P<usuario>.*) from (?P<ip>\S+) port \d+ ssh2(?::.*)?$"
)


def ler_eventos(caminho):
    eventos = []
    with open(caminho, encoding="utf-8", errors="replace") as arquivo:
        for linha in arquivo:
            achado = PADRAO.search(linha.rstrip("\n"))
            if achado:
                evento = achado.groupdict()
                evento["horario"] = datetime.fromisoformat(evento["horario"])
                eventos.append(evento)
    return eventos


def detectar(eventos):
    por_ip = defaultdict(list)
    for evento in eventos:
        por_ip[evento["ip"]].append(evento)

    alertas = []
    for ip, lista in por_ip.items():
        lista.sort(key=lambda e: e["horario"])
        falhas = [e for e in lista if e["resultado"] == "Failed"]
        inicio, pico, disparo = 0, 0, None

        for fim, falha in enumerate(falhas):
            while falha["horario"] - falhas[inicio]["horario"] > JANELA:
                inicio += 1
            quantidade = fim - inicio + 1
            pico = max(pico, quantidade)
            if quantidade >= LIMITE and disparo is None:
                disparo = falha["horario"]

        if disparo:
            alertas.append({
                "ip": ip,
                "pico": pico,
                "disparo": disparo,
                "usuarios": sorted({e["usuario"] for e in falhas}),
                "sucesso": any(e["resultado"] == "Accepted" and e["horario"] >= disparo
                               for e in lista),
            })
    return alertas


if __name__ == "__main__":
    alertas = detectar(ler_eventos(LOG))
    if not alertas:
        print("Nenhum ataque detectado.")
    for a in alertas:
        print(f"[ALERTA] {a['ip']}: {a['pico']} falhas em até 2 min "
              f"(disparo em {a['disparo']:%d/%m %H:%M:%S})")
        print(f"  Usuários tentados: {', '.join(a['usuarios'])}")
        print(f"  Login bem-sucedido depois: {'SIM' if a['sucesso'] else 'NÃO'}")
