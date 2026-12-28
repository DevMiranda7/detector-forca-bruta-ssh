from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class Evento:
    momento: datetime
    ip: str
    usuario: str
    sucesso: bool
    porta: int