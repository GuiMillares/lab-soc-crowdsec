#!/usr/bin/env python3
# Carrega UMA VEZ no Loki o histórico que o Alloy não lê (auth.log.1 e
# fail2ban.log.1), com a hora certa de cada linha. Rodar na VPS:
#   sudo python3 /opt/lab/observabilidade/scripts/backfill.py
# Cada arquivo vira uma série separada (rótulo filename), para não misturar
# com o que o Alloy está mandando agora.
import json, re, sys, urllib.request
from datetime import datetime
from zoneinfo import ZoneInfo

LOKI = "http://127.0.0.1:3100/loki/api/v1/push"
DESDE = datetime(2026, 10, 1, tzinfo=ZoneInfo("America/Sao_Paulo"))
SP = ZoneInfo("America/Sao_Paulo")

def hora_auth(linha):
    return datetime.fromisoformat(linha.split(" ", 1)[0])

def hora_fail2ban(linha):
    m = re.match(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),(\d{3})", linha)
    if not m:
        return None
    return datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(microsecond=int(m.group(2)) * 1000, tzinfo=SP)

FONTES = [
    ("/var/log/auth.log.1", "auth", hora_auth),
    ("/var/log/fail2ban.log.1", "fail2ban", hora_fail2ban),
]

def enviar(rotulos, valores):
    corpo = json.dumps({"streams": [{"stream": rotulos, "values": valores}]}).encode()
    pedido = urllib.request.Request(LOKI, data=corpo, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(pedido, timeout=30) as r:
        return r.status

for caminho, job, hora in FONTES:
    try:
        linhas = open(caminho, encoding="utf-8", errors="replace").read().splitlines()
    except FileNotFoundError:
        print(f"{caminho}: não existe, pulei")
        continue
    valores = []
    for l in linhas:
        try:
            t = hora(l)
        except ValueError:
            t = None
        if not t or t < DESDE:
            continue
        valores.append([str(int(t.timestamp() * 1e9)), l])
    valores.sort(key=lambda v: int(v[0]))
    rotulos = {"job": job, "host": "vps", "filename": caminho}
    enviados = 0
    for i in range(0, len(valores), 1000):
        enviar(rotulos, valores[i:i + 1000])
        enviados += len(valores[i:i + 1000])
    print(f"{caminho}: {enviados} linhas enviadas")
