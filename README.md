# Detector de força bruta SSH

Script em Python (apenas biblioteca padrão) que analisa logs do SSH no Linux
(`auth.log`) e no Windows (`OpenSSH/Operational`) e alerta sobre tentativas de
força bruta (MITRE ATT&CK T1110).

## Funcionalidades
- Alerta quando um IP passa do limite de falhas dentro de uma janela de tempo
- Sinaliza login bem-sucedido após um ataque
- Análise do log completo ou monitoramento em tempo real

## Uso

### Linux
Requer OpenSSH e rsyslog, e permissão de leitura no log (grupo `adm`).

```bash
python3 detector.py                       # analisa o log
python3 detector.py --seguir              # tempo real
python3 detector.py --limite 3 --janela 60
```

### Windows
Requer o OpenSSH Server e permissão para ler o log `OpenSSH/Operational`.

```powershell
python leitor_windows.py                  # analisa os últimos 1000 eventos
python leitor_windows.py --seguir         # tempo real
python leitor_windows.py --limite 3 --janela 60
```

### Testes
```bash
python -m unittest -v
```

## Como foi testado
Em laboratório próprio (Ubuntu 26.04), com falhas de login geradas localmente,
além de testes automatizados com logs simulados.

No Windows, com falhas de login geradas em `localhost` e lidas do log real.
O login bem-sucedido após ataque não foi testado com dados reais no Windows.

## Limitações
- Não detecta ataques lentos (*low and slow*) abaixo do limite
- Não correlaciona ataques distribuídos entre vários IPs
- No modo `--seguir`, não acompanha a rotação do arquivo de log
- Apenas detecta, não bloqueia
- No Windows, o `--seguir` consulta o log a cada 5 segundos e não analisa o que ocorreu com o programa fechado
- No Windows, analisa apenas os últimos 1000 eventos do log
