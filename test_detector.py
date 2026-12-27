import io
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
 
from detector import Detector, interpretar, interpretar_windows

FALHA = "Failed password for invalid user teste from 10.0.0.5 port 4000 ssh2"
SUCESSO = "Accepted password for luan from 10.0.0.5 port 4001 ssh2"


def linha(segundo, mensagem):
    quando = datetime(2026, 12, 22, 10, tzinfo=timezone.utc) + timedelta(seconds=segundo)
    return f"{quando.isoformat()} host sshd-session[1]: {mensagem}\n"


def rodar(linhas):
    detector = Detector(5, timedelta(seconds=120))
    with redirect_stdout(io.StringIO()) as saida:
        for texto in linhas:
            for evento in interpretar(texto):
                detector.processar(evento)
    return saida.getvalue()


class TestDetector(unittest.TestCase):
    def test_abaixo_do_limite(self):
        self.assertEqual(rodar([linha(s, FALHA) for s in range(4)]), "")

    def test_ataque(self):
        self.assertIn("[ALERTA]", rodar([linha(s, FALHA) for s in range(5)]))

    def test_falhas_espalhadas(self):
        self.assertEqual(rodar([linha(s * 60, FALHA) for s in range(5)]), "")

    def test_sucesso_apos_ataque(self):
        linhas = [linha(s, FALHA) for s in range(5)] + [linha(10, SUCESSO)]
        self.assertIn("[CRÍTICO]", rodar(linhas))

    def test_login_normal(self):
        self.assertEqual(rodar([linha(0, SUCESSO)]), "")

    def test_linha_repetida(self):
        repetida = f"message repeated 4 times: [ {FALHA}]"
        self.assertIn("[ALERTA]", rodar([linha(0, FALHA), linha(1, repetida)]))

    def test_ip_forjado_no_usuario(self):
        falsa = FALHA.replace("user teste", "user x from 8.8.8.8 port 22 ssh2")
        self.assertEqual(interpretar(linha(0, falsa))[0].ip, "10.0.0.5")

    def test_falha_no_windows(self):
        momento = datetime(2026, 12, 27, 10, 43, 1)
        mensagem = "sshd: Failed password for invalid user teste from ::1 port 61351 ssh2"
        evento = interpretar_windows(mensagem, momento) [0]
        self.assertEqual(evento.ip, "::1")
        self.assertEqual(evento.usuario, "teste")
        self.assertFalse(evento.sucesso)
 


if __name__ == "__main__":
    unittest.main()
