# Detector de força bruta SSH

Script em Python (apenas biblioteca padrão) que analisa o `auth.log` e alerta
sobre tentativas de força bruta no SSH (MITRE ATT&CK T1110).

## Funcionalidades
- Alerta quando um IP passa do limite de falhas dentro de uma janela de tempo
- Sinaliza login bem-sucedido após um ataque
- Análise do log completo ou monitoramento em tempo real

## Uso
Requer Linux com OpenSSH e rsyslog, e permissão de leitura no log (grupo `adm`).

```bash
python3 detector.py                       # analisa o log
python3 detector.py --seguir              # tempo real
python3 detector.py --limite 3 --janela 60
python3 -m unittest -v                    # testes
```

## Como foi testado
Em laboratório próprio (Ubuntu 26.04), com falhas de login geradas localmente,
além de testes automatizados com logs simulados.

## Limitações
- Não detecta ataques lentos (*low and slow*) abaixo do limite
- Não correlaciona ataques distribuídos entre vários IPs
- No modo `--seguir`, não acompanha a rotação do arquivo de log
- Apenas detecta, não bloqueia
