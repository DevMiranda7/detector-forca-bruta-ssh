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

def ler_log(quantidade=1000):
    """Pede ao Windows os eventos mais recentes do OpenSSH, em XML."""
    comando = ["wevtutil", "qe", "OpenSSH/Operational",
               f"/c:{quantidade}", "/rd:true", "/f:xml"]
    resultado = subprocess.run(comando, capture_output=True, text=True,
                               errors="replace", check=True)
    return resultado.stdout


def main():
    ap = argparse.ArgumentParser(description="Detector de força bruta SSH (Windows)")
    ap.add_argument("--limite", type=int, default=5, help="falhas para alertar")
    ap.add_argument("--janela", type=int, default=120, help="janela em segundos")
    args = ap.parse_args()

    detector = Detector(args.limite, timedelta(seconds=args.janela))
    eventos = converter_xml(ler_log())
    for evento in sorted(eventos, key=lambda e: e.momento):
        detector.processar(evento)



if __name__ == "__main__":
    main()



