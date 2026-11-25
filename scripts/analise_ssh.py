#!/usr/bin/env python3
# Analisa as tentativas de acesso ao SSH da VPS a partir de uma data (só leitura).
# Uso: sudo python3 /opt/lab/seguranca/analise_ssh.py 2026-11-24 > resultado.json
# Sem data, começa em 19/11/2026. A faixa da administração vem de ADMIN_CIDR
# (padrão: 203.0.113.0/24, faixa reservada para documentação).
import glob, gzip, json, re, sys
from collections import Counter, defaultdict

INICIO = sys.argv[1] if len(sys.argv) > 1 else "2026-11-19"

def rodados(base):
    """Todos os arquivos do log, do mais antigo ao mais novo: base.N.gz ... base.1, base.
    O logrotate gira toda semana, então uma contagem de mais de 7 dias precisa dos .gz."""
    def ordem(c):
        m = re.search(r"\.(\d+)(?:\.gz)?$", c)
        return -int(m.group(1)) if m else 0
    return sorted(glob.glob(base) + glob.glob(base + ".*"), key=ordem)

arquivos = rodados("/var/log/auth.log")
F2B = rodados("/var/log/fail2ban.log")

ts_re = re.compile(r"^(\d{4}-\d{2}-\d{2})T(\d{2}):")
pad = {
    "usuario_invalido": re.compile(r"sshd(?:-session)?\[\d+\]: Invalid user (\S*) from (\S+) port"),
    "fechado_invalido": re.compile(r"sshd(?:-session)?\[\d+\]: Connection closed by invalid user (\S*) (\S+) port \d+ \[preauth\]"),
    "usuario_existente": re.compile(r"sshd(?:-session)?\[\d+\]: (?:Connection closed|Disconnected) (?:by|from) authenticating user (\S+) (\S+) port \d+ \[preauth\]"),
    "senha_errada": re.compile(r"sshd(?:-session)?\[\d+\]: Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+) port"),
    "varredura": re.compile(r"sshd(?:-session)?\[\d+\]: (?:banner exchange: Connection from|error: kex_exchange_identification.*|Connection closed by|Connection reset by) (\d+\.\d+\.\d+\.\d+) port \d+"),
    "aceito": re.compile(r"sshd(?:-session)?\[\d+\]: Accepted (\S+) for (\S+) from (\S+) port"),
}

def linhas(caminhos):
    for c in caminhos:
        try:
            abre = gzip.open if c.endswith(".gz") else open
            with abre(c, "rt", errors="replace") as f:
                yield from f
        except FileNotFoundError:
            pass

por_dia = defaultdict(lambda: Counter())
ips = Counter()
usuarios = Counter()
usuarios_por_ip = defaultdict(Counter)
usuarios_existentes = Counter()
varredura_ips = Counter()
aceitos = Counter()
horas = Counter()
eventos_ip = defaultdict(set)

for l in linhas(arquivos):
    m = ts_re.match(l)
    # Só linhas do próprio sshd: "<data> <máquina> sshd-session[pid]: ...". Assim um
    # comando do sudo que cite uma linha de ataque não entra na conta.
    if not m or m.group(1) < INICIO or not re.match(r"^\S+ \S+ sshd(?:-session)?\[", l):
        continue
    dia, hora = m.group(1), int(m.group(2))
    a = pad["aceito"].search(l)
    if a:
        aceitos[(a.group(2), a.group(3), a.group(1))] += 1
        continue
    achou = False
    for chave in ("usuario_invalido", "senha_errada", "usuario_existente"):
        x = pad[chave].search(l)
        if x:
            usuario, ip = x.group(1), x.group(2)
            por_dia[dia]["tentativas"] += 1
            ips[ip] += 1
            usuarios[usuario or "(vazio)"] += 1
            usuarios_por_ip[ip][usuario or "(vazio)"] += 1
            if chave == "usuario_existente":
                usuarios_existentes[usuario] += 1
            horas[hora] += 1
            eventos_ip[ip].add(dia)
            achou = True
            break
    if achou:
        continue
    v = pad["varredura"].search(l)
    if v:
        por_dia[dia]["varreduras"] += 1
        varredura_ips[v.group(1)] += 1

bans = []
for l in linhas(F2B):
    m = re.search(r"^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}).*\[sshd\] Ban (\S+)", l)
    if m and m.group(1) >= INICIO:
        bans.append({"dia": m.group(1), "hora": m.group(2), "ip": m.group(3)})

# Quais IPs da semana já estão na lista da comunidade do CrowdSec (CAPI)?
import subprocess, ipaddress, os
bloqueados = set()
try:
    dec = json.loads(subprocess.run(["cscli", "decisions", "list", "-a", "-o", "json", "-l", "0"], capture_output=True, text=True).stdout or "[]")
    for alerta in dec or []:
        for d in alerta.get("decisions") or []:
            if d.get("scope", "").lower() == "ip":
                bloqueados.add(d["value"])
except Exception as e:
    print(f"aviso: {e}", file=sys.stderr)

PROPRIOS = ipaddress.ip_network(os.environ.get("ADMIN_CIDR", "203.0.113.0/24"))
def proprio(ip):
    try:
        return ipaddress.ip_address(ip) in PROPRIOS or ip.startswith("169.254.")
    except ValueError:
        return False

atac_login = sorted(ip for ip in ips if not proprio(ip))
atac_scan = sorted(ip for ip in varredura_ips if not proprio(ip))
todos_atac = sorted(set(atac_login) | set(atac_scan))
usuarios_atac = sum((usuarios_por_ip[ip] for ip in atac_login), Counter())

saida = {
    "lista_comunidade_total": len(bloqueados),
    "ips_atacantes": todos_atac,
    "ips_login": {ip: ips[ip] for ip in atac_login},
    "ips_varredura": {ip: varredura_ips[ip] for ip in atac_scan},
    "atacantes_na_lista_comunidade": sorted(ip for ip in todos_atac if ip in bloqueados),
    "tentativas_proprias_excluidas": {ip: ips[ip] for ip in ips if proprio(ip)},
    "periodo": {"inicio": INICIO},
    "por_dia": {d: dict(c) for d, c in sorted(por_dia.items())},
    "total_tentativas": sum(c["tentativas"] for c in por_dia.values()),
    "total_varreduras": sum(c["varreduras"] for c in por_dia.values()),
    "ips_unicos_tentativas": len(ips),
    "ips_unicos_varredura": len(varredura_ips),
    "top_ips": ips.most_common(15),
    "ips_varios_dias": sum(1 for s in eventos_ip.values() if len(s) > 1),
    "top_usuarios": usuarios.most_common(20),
    # Só os atacantes, sem a faixa da administração: é o que vai para o relatório.
    "total_tentativas_atacantes": sum(ips[ip] for ip in atac_login),
    "total_varreduras_atacantes": sum(varredura_ips[ip] for ip in atac_scan),
    "top_usuarios_atacantes": usuarios_atac.most_common(20),
    "usuarios_existentes_tentados": usuarios_existentes.most_common(10),
    "por_hora": dict(sorted(horas.items())),
    "logins_aceitos": [{"usuario": u, "ip": ip, "metodo": m, "vezes": n} for (u, ip, m), n in aceitos.items()],
    "fail2ban_bans": bans,
}
json.dump(saida, sys.stdout, ensure_ascii=False, indent=1)
