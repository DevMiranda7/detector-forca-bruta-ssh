import unittest
from datetime import datetime, timezone

from leitor_windows import converter_xml

XML = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
<System><TimeCreated SystemTime='2026-12-27T13:35:43.8451208Z'/></System>
<EventData>
<Data Name='process'>sshd</Data>
<Data Name='payload'>Failed password for invalid user teste from ::1 port 61351 ssh2</Data>
</EventData></Event>"""

class TestLeitorWindows(unittest.TestCase):
    def test_converte_evento(self):
        eventos = converter_xml(XML)
        self.assertEqual(len(eventos),1)
        self.assertEqual(eventos[0].ip, "::1")
        esperado = datetime(2026, 12, 27, 13, 35, 43, tzinfo=timezone.utc)
        self.assertEqual(eventos[0].momento.replace(microsecond=0), esperado)


if __name__ == "__main__":
    unittest.main()