import time
import argparse
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta

from detector import Detector, interpretar_windows

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def converter_xml(xml):
    """Transforma o XML do wevtutil em uma lista de Eventos."""
    raiz = ET.fromstring(f"<Eventos>{xml}</Eventos>")
    eventos = []
    for item in raiz.findall("e:Event",NS):
        horario = item.find("e:System/e:TimeCreated", NS).get("SystemTime")
        momento = datetime.fromisoformat(horario).astimezone()
        campos = {d.get("Name"): d.text for d in item.findall("e:EventData/e:Data", NS)}
        mensagem = f"{campos.get('process')}: {campos.get('payload')}"
        eventos.extend(interpretar_windows(mensagem, momento))
    return eventos

def ler_log(quantidade=1000, depois_de=0):
    """Pede ao Windows os eventos mais recentes do OpenSSH, em XML."""
    ordem = "false" if depois_de else "true"
    comando = ["wevtutil", "qe", "OpenSSH/Operational",
               f"/q:*[System[EventRecordID>{depois_de}]]",               
               f"/c:{quantidade}", f"/rd:{ordem}", "/f:xml"]
    resultado = subprocess.run(comando, capture_output=True, text=True,
                               errors="replace", check=True)
    return resultado.stdout

def maior_id(xml,atual):
    """Devolve o maior EventRecordID do XML, ou o atual se vier vazio."""
    raiz = ET.fromstring(f"<Eventos>{xml}</Eventos>")
    ids = [int(e.text)
        for e in raiz.findall("e:Event/e:System/e:EventRecordID", NS)]
    return max(ids, default=atual)

def seguir(detector, intervalo=5):
    ultimo = maior_id(ler_log(quantidade=1),0)
    while True:
        time.sleep(intervalo)
        xml = ler_log(depois_de=ultimo)
        for evento in sorted(converter_xml(xml), key=lambda e: e.momento):
            detector.processar(evento)
        ultimo = maior_id(xml,ultimo)

def main():
    ap = argparse.ArgumentParser(description="Detector de força bruta SSH (Windows)")
    ap.add_argument("--limite", type=int, default=5, help="falhas para alertar")
    ap.add_argument("--janela", type=int, default=120, help="janela em segundos")
    ap.add_argument("--seguir", action="store_true", help="monitorar em tempo real")

    args = ap.parse_args()

    detector = Detector(args.limite, timedelta(seconds=args.janela))
    if args.seguir:
        print("Monitorando... (Ctrl+C para sair)", flush=True)
        try:
            seguir(detector)
        except KeyboardInterrupt:
            print("\nEncerrando.")
    else:
        eventos = converter_xml(ler_log())
        for evento in sorted(eventos, key=lambda e: e.momento):
            detector.processar(evento)

if __name__ == "__main__":
    main()



