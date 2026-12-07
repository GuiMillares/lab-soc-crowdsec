#!/usr/bin/env python3
# Classifica os ataques reais da VPS nos mesmos tipos do lab de ataques simulados (só leitura).
# Uso, numa conexão SSH só (o ufw limita conexões seguidas):
#   ssh usuario@vps 'sudo python3 - 2026-11-19 "${SSH_CONNECTION%% *}"' < scripts/classificar_ataques.py > ataques.json
# O primeiro argumento é a data de início. O segundo, opcional, é o IP desta conexão, que
# fica de fora junto com a faixa da administração (lida da exceção do CrowdSec ou de ADMIN_CIDR).
# Lê o auth.log e o fail2ban.log (com os girados), o log de acesso do Caddy pelo Docker e os
# alertas do CrowdSec. A saída é JSON com os IPs completos: anonimize antes de publicar.
import glob, gzip, ipaddress, json, os, re, statistics, subprocess, sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

INICIO = sys.argv[1] if len(sys.argv) > 1 else "2026-11-19"
INICIO_DT = datetime.fromisoformat(INICIO).astimezone()
AGORA = datetime.now().astimezone()
avisos = []

# Limiares, iguais aos do lab quando existe um equivalente.
LIMITE = 5             # maxretry do fail2ban
JANELA_RAPIDA = 60     # 5 tentativas em 60 s: força bruta rápida (ataque 2)
JANELA_F2B = 600       # findtime do fail2ban: 10 minutos
MUITOS_USUARIOS = 5    # 5 usuários ou mais, até 2 tentativas em cada (ataque 4)
CAMPANHA_IPS = 3       # 3 IPs ou mais abaixo do limite, mesmo usuário, mesmo dia (ataque 5)
VARREDURA_404 = 10     # 10 caminhos diferentes com 404 (ataque 6)
BAN_PADRAO = timedelta(hours=4)  # duração do ban local do CrowdSec quando a decisão não diz

# ---------- faixa da administração ----------
ARQS_ADMIN = os.environ.get("ADMIN_ARQS", "/etc/crowdsec/parsers/s02-enrich/whitelist-admin.yaml,"
                            "/etc/crowdsec/parsers/s02-enrich/castro-whitelist.yaml").split(",")

def redes_admin():
    """Exceção da administração no parser do CrowdSec, nas allowlists centrais e em ADMIN_CIDR."""
    textos = []
    for arq in ARQS_ADMIN:
        try:
            with open(arq) as f:
                for l in f:
                    m = re.match(r"^\s*-\s*[\"']?([0-9a-fA-F:.]+(?:/\d+)?)[\"']?\s*$", l)
                    if m:
                        textos.append(m.group(1))
        except FileNotFoundError:
            pass
    try:
        nomes = json.loads(subprocess.run(["cscli", "allowlists", "list", "-o", "json"], capture_output=True,
                                          text=True, stdin=subprocess.DEVNULL, timeout=60).stdout or "[]") or []
        for n in nomes:
            bruto = subprocess.run(["cscli", "allowlists", "inspect", n.get("name", ""), "-o", "json"], capture_output=True,
                                   text=True, stdin=subprocess.DEVNULL, timeout=60).stdout
            textos += re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b", bruto)
    except Exception as e:
        avisos.append(f"allowlists: {e}")
    textos += [x for x in os.environ.get("ADMIN_CIDR", "").split(",") if x.strip()]
    if len(sys.argv) > 2 and sys.argv[2].strip():
        textos.append(sys.argv[2].strip())
    redes = []
    for t in textos:
        try:
            redes.append(ipaddress.ip_network(t.strip(), strict=False))
        except ValueError:
            pass
    return redes

ADMIN = redes_admin()

def tipo_ip(ip):
    """'admin', 'interno' (privado, loopback) ou 'externo'."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalido"
    if any(a in r for r in ADMIN):
        return "admin"
    if a.is_private or a.is_loopback or a.is_link_local:
        return "interno"
    return "externo"

# ---------- leitura dos logs girados ----------
def rodados(base):
    def ordem(c):
        m = re.search(r"\.(\d+)(?:\.gz)?$", c)
        return -int(m.group(1)) if m else 0
    return sorted(glob.glob(base) + glob.glob(base + ".*"), key=ordem)

def linhas(caminhos):
    for c in caminhos:
        try:
            abre = gzip.open if c.endswith(".gz") else open
            with abre(c, "rt", errors="replace") as f:
                yield from f
        except FileNotFoundError:
            pass

def iso(dt):
    return dt.astimezone().isoformat(timespec="seconds")

LOKI = os.environ.get("LOKI", "http://127.0.0.1:3100")

def loki(consulta, inicio, fim):
    """Todas as linhas de uma consulta LogQL no Loki, em ordem, de 5000 em 5000: (datetime, linha)."""
    import urllib.parse, urllib.request
    ini, fim_ns = int(inicio.timestamp() * 1e9), int(fim.timestamp() * 1e9)
    while ini < fim_ns:
        q = urllib.parse.urlencode({"query": consulta, "start": ini, "end": fim_ns, "limit": 5000, "direction": "forward"})
        with urllib.request.urlopen(f"{LOKI}/loki/api/v1/query_range?{q}", timeout=120) as r:
            dados = json.load(r)["data"]["result"]
        valores = sorted((int(ts), linha) for s in dados for ts, linha in s["values"])
        if not valores:
            break
        for ts, linha in valores:
            yield datetime.fromtimestamp(ts / 1e9, tz=timezone.utc), linha
        if len(valores) < 5000:
            break
        ini = valores[-1][0] + 1

# ---------- SSH ----------
linha_sshd = re.compile(r"^(\S+) \S+ sshd(?:-session)?\[\d+\]: (.*)$")
pad = {
    "usuario_invalido": re.compile(r"^Invalid user (\S*) from (\S+) port"),
    "senha_errada": re.compile(r"^Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+) port"),
    "usuario_existente": re.compile(r"^(?:Connection closed|Disconnected) (?:by|from) authenticating user (\S+) (\S+) port \d+ \[preauth\]"),
    "varredura": re.compile(r"^(?:banner exchange: Connection from|error: kex_exchange_identification.*|Connection closed by|Connection reset by) (\d+\.\d+\.\d+\.\d+) port \d+"),
    "aceito": re.compile(r"^Accepted (\S+) for (\S+) from (\S+) port"),
}

tentativas = defaultdict(list)          # ip -> [(datetime, usuario)]
varreduras = Counter()                  # ip -> conexões sem pedir usuário
varredura_dias = defaultdict(set)
aceitos = []
excluidos_ssh = Counter()
primeira_ssh = None

for l in linhas(rodados("/var/log/auth.log")):
    m = linha_sshd.match(l)
    if not m:
        continue
    try:
        quando = datetime.fromisoformat(m.group(1))
    except ValueError:
        continue
    if quando < INICIO_DT:
        continue
    primeira_ssh = primeira_ssh or quando
    msg = m.group(2)
    a = pad["aceito"].search(msg)
    if a:
        metodo, usuario, ip = a.groups()
        aceitos.append({"quando": iso(quando), "usuario": usuario, "ip": ip, "metodo": metodo, "origem": tipo_ip(ip)})
        continue
    achou = False
    for chave in ("usuario_invalido", "senha_errada", "usuario_existente"):
        x = pad[chave].search(msg)
        if x:
            usuario, ip = x.group(1) or "(vazio)", x.group(2)
            origem = tipo_ip(ip)
            if origem != "externo":
                excluidos_ssh[origem] += 1
            else:
                tentativas[ip].append((quando, usuario))
            achou = True
            break
    if achou:
        continue
    v = pad["varredura"].search(msg)
    if v:
        ip = v.group(1)
        if tipo_ip(ip) == "externo":
            varreduras[ip] += 1
            varredura_dias[ip].add(quando.date().isoformat())
        else:
            excluidos_ssh[tipo_ip(ip)] += 1

def max_na_janela(tempos, segundos):
    melhor, i = 0, 0
    for j in range(len(tempos)):
        while (tempos[j] - tempos[i]).total_seconds() > segundos:
            i += 1
        melhor = max(melhor, j - i + 1)
    return melhor

# ---------- fail2ban ----------
f2b_bans = defaultdict(list)
for l in linhas(rodados("/var/log/fail2ban.log")):
    m = re.search(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ .*\[(\S+)\] Ban (\S+)", l)
    if not m:
        continue
    quando = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").astimezone()
    if quando >= INICIO_DT:
        f2b_bans[m.group(3)].append({"quando": iso(quando), "jail": m.group(2)})

# ---------- CrowdSec ----------
def cmd_json(args):
    r = subprocess.run(args, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    if r.returncode != 0:
        avisos.append(f"{' '.join(args[:3])}: {r.stderr.strip()[:200]}")
        return []
    return json.loads(r.stdout or "[]") or []

def classificacao_cenarios():
    """Nome do cenário -> rótulos 'classification' (ATT&CK, CVE) dos arquivos do hub."""
    mapa = {}
    try:
        import yaml
    except ImportError:
        yaml = None
    for arq in glob.glob("/etc/crowdsec/scenarios/*.yaml"):
        try:
            with open(arq) as f:
                texto = f.read()
        except OSError:
            continue
        if yaml:
            try:
                for doc in yaml.safe_load_all(texto):
                    if isinstance(doc, dict) and doc.get("name"):
                        rot = (doc.get("labels") or {}).get("classification") or []
                        mapa[doc["name"]] = rot if isinstance(rot, list) else [rot]
                continue
            except Exception:
                pass
        for bloco in texto.split("\n---"):
            n = re.search(r"^name:\s*(\S+)", bloco, re.M)
            if n:
                mapa[n.group(1)] = re.findall(r"attack\.T\d+(?:\.\d+)?|cve\.CVE-[\d-]+", bloco)
    return mapa

def quando_cs(texto):
    try:
        return datetime.fromisoformat(texto.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None

def duracao(texto):
    m = re.fullmatch(r"(-?)(?:(\d+)h)?(?:(\d+)m)?(?:([\d.]+)s)?", texto or "")
    if not m or not any(m.groups()[1:]):
        return None
    t = timedelta(hours=int(m.group(2) or 0), minutes=int(m.group(3) or 0), seconds=float(m.group(4) or 0))
    return -t if m.group(1) else t

cenario_mitre = classificacao_cenarios()
alertas = cmd_json(["cscli", "alerts", "list", "-o", "json", "-l", "0", "--since", f"{int((AGORA - INICIO_DT).total_seconds() // 3600) + 1}h"])
cs_por_cenario = defaultdict(lambda: {"alertas": 0, "simulados": 0, "ips": set()})
cs_por_ip = defaultdict(set)
bans_cs = defaultdict(list)   # ip -> [(inicio, fim)] dos bans reais (não simulados)
for al in alertas:
    cen = al.get("scenario") or "?"
    ip = (al.get("source") or {}).get("ip") or (al.get("source") or {}).get("value")
    simulado = bool(al.get("simulated"))
    c = cs_por_cenario[cen]
    c["alertas"] += 1
    c["simulados"] += simulado
    if ip:
        c["ips"].add(ip)
        cs_por_ip[ip].add(cen + (" (simulado)" if simulado else ""))
    criado = quando_cs(al.get("created_at")) or quando_cs(al.get("stop_at"))
    for d in al.get("decisions") or []:
        if d.get("simulated") or simulado or (d.get("type") or "").lower() != "ban" or not criado:
            continue
        fim = quando_cs(d.get("until"))
        if not fim:
            resto = duracao(d.get("duration"))
            fim = AGORA + resto if resto is not None else criado + BAN_PADRAO
        bans_cs[d.get("value") or ip].append((criado, fim))

# O banco do CrowdSec apaga alertas com mais de 7 dias (flush.max_age). O histórico inteiro
# vem do log do próprio CrowdSec no Loki: "Ip X performed 'cenário' (N events over T)" e
# "cenário by ip X (...) : 4h ban on Ip X".
r = subprocess.run(["cscli", "simulation", "status"], capture_output=True, text=True, stdin=subprocess.DEVNULL)
em_simulacao = set(re.findall(r"^\s*-\s*(\S+)", r.stdout + r.stderr, re.M))
cs_log = {"alertas": Counter(), "simulados": Counter(), "ips": defaultdict(set), "desde": None}
try:
    for quando, linha in loki('{job="crowdsec"} |~ "performed|ban on"', INICIO_DT, AGORA):
        p = re.search(r"Ip (\S+) performed '([^']+)'", linha)
        if p:
            ip, cen = p.groups()
            simulado = cen in em_simulacao or "simulat" in linha.lower()
            cs_log["desde"] = cs_log["desde"] or quando
            (cs_log["simulados"] if simulado else cs_log["alertas"])[cen] += 1
            cs_log["ips"][cen].add(ip)
            cs_por_ip[ip].add(cen + (" (simulado)" if simulado else ""))
            continue
        b = re.search(r"\) (\S+) by ip (\S+) .*?: (\S+) ban on Ip (\S+)", linha)
        if b and b.group(1) not in em_simulacao and "simulat" not in linha.lower():
            bans_cs[b.group(4)].append((quando, quando + (duracao(b.group(3)) or BAN_PADRAO)))
except Exception as e:
    avisos.append(f"loki crowdsec: {e}")

comunidade = cmd_json(["cscli", "decisions", "list", "-a", "-o", "json", "-l", "0"])
lista_comunidade = set()
for al in comunidade:
    for d in al.get("decisions") or []:
        if (d.get("origin") or "").upper() in ("CAPI", "LISTS") and (d.get("scope") or "").lower() == "ip":
            lista_comunidade.add(d.get("value"))

# ---------- Caddy (log de acesso em JSON, pelo Docker) ----------
SONDAGEM = re.compile(
    r"(/\.env|/\.git/|/\.aws|/\.ssh|/\.ds_store|wp-login\.php|/wp-admin|xmlrpc\.php|/wp-content/|/wp-includes/"
    r"|/cgi-bin/|phpunit|eval-stdin|/vendor/|/actuator|/server-status|phpmyadmin|/pma/|/boaform|/hnap1"
    r"|/etc/passwd|\.\./|%2e%2e|/owa/|/autodiscover|/solr/|/manager/html|/jenkins|/druid|/geoserver"
    r"|/remote/login|/global-protect|/sslvpn|/containers/json|xdebug_session|/setup\.php|/install\.php"
    r"|/config\.json|\.(?:sql|bak|old)(?:$|\?)|/backup\.(?:zip|tar|gz|sql))", re.I)

def conteiner_caddy():
    r = subprocess.run(["docker", "ps", "--format", "{{.Names}} {{.Image}}"], capture_output=True, text=True, stdin=subprocess.DEVNULL)
    for l in r.stdout.splitlines():
        nome, _, imagem = l.partition(" ")
        if imagem.split(":")[0].endswith("caddy") or nome.startswith("caddy"):
            return nome
    return None

web_ip = defaultdict(lambda: {"pedidos": 0, "status": Counter(), "c404": set(), "sondagens": Counter(),
                              "durante_ban": 0, "primeiro": None, "ultimo": None, "hosts": Counter()})
caminhos_sondagem = Counter()
excluidos_web = Counter()
web = {"total": 0, "primeira": None, "fonte": None}

def json_caddy(linha):
    """A linha do Caddy em JSON, venha ela crua ou embrulhada no formato do Docker."""
    if '"request' not in linha:
        return None
    try:
        j = json.loads(linha[linha.index("{"):])
        if isinstance(j.get("log"), str):
            j = json.loads(j["log"])
    except (ValueError, json.JSONDecodeError):
        return None
    return j if isinstance(j.get("request"), dict) else None

def processa_caddy(j):
    req = j["request"]
    ip = req.get("client_ip") or req.get("remote_ip")
    if not ip or "ts" not in j:
        return
    quando = datetime.fromtimestamp(float(j["ts"]), tz=timezone.utc)
    if quando < INICIO_DT:
        return
    web["total"] += 1
    web["primeira"] = web["primeira"] or quando
    origem = tipo_ip(ip)
    if origem != "externo":
        excluidos_web[origem] += 1
        return
    w = web_ip[ip]
    w["pedidos"] += 1
    status = int(j.get("status") or 0)
    w["status"][status] += 1
    w["hosts"]["ip" if re.fullmatch(r"[\d.:\[\]]+", (req.get("host") or "").split(":")[0] or "x") else "dominio"] += 1
    caminho = (req.get("uri") or "").split("?")[0]
    if status == 404:
        w["c404"].add(caminho[:200])
    s = SONDAGEM.search(req.get("uri") or "")
    if s:
        w["sondagens"][s.group(1).lower()] += 1
        caminhos_sondagem[caminho[:120]] += 1
    for ini, fim in bans_cs.get(ip, []):
        if ini <= quando <= fim:
            w["durante_ban"] += 1
            break
    w["primeiro"] = w["primeiro"] or quando
    w["ultimo"] = quando

# O Loki guarda o histórico. O log do Docker some quando o contêiner é recriado, então fica de reserva.
try:
    for _, linha in loki('{job="caddy"}', INICIO_DT, AGORA):
        j = json_caddy(linha)
        if j:
            processa_caddy(j)
            web["fonte"] = "loki"
except Exception as e:
    avisos.append(f"loki caddy: {e}")
nome_caddy = conteiner_caddy()
if web["fonte"] is None and nome_caddy:
    web["fonte"] = "docker"
    p = subprocess.Popen(["docker", "logs", "--since", INICIO_DT.isoformat(), nome_caddy],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True, errors="replace")
    for l in p.stdout:
        j = json_caddy(l)
        if j:
            processa_caddy(j)
    p.wait()

# ---------- classificação por IP ----------
ssh_ips = []
for ip, ev in tentativas.items():
    ev.sort()
    tempos = [t for t, _ in ev]
    usuarios = Counter(u for _, u in ev)
    intervalos = [(b - a).total_seconds() for a, b in zip(tempos, tempos[1:])]
    n = len(ev)
    em60 = max_na_janela(tempos, JANELA_RAPIDA)
    em10 = max_na_janela(tempos, JANELA_F2B)
    tipos = []
    if em60 >= LIMITE:
        tipos.append("2_forca_bruta_rapida")
    elif n >= LIMITE:
        tipos.append("3_forca_bruta_lenta")
    else:
        tipos.append("abaixo_do_limite")
    if len(usuarios) >= MUITOS_USUARIOS and max(usuarios.values()) <= 2:
        tipos.append("4_muitos_usuarios")
    ssh_ips.append({
        "ip": ip, "tentativas": n, "usuarios_distintos": len(usuarios), "usuarios": usuarios.most_common(8),
        "max_em_60s": em60, "max_em_10min": em10,
        "intervalo_mediano_s": round(statistics.median(intervalos)) if intervalos else None,
        "primeira": iso(tempos[0]), "ultima": iso(tempos[-1]),
        "dias": len({t.date() for t in tempos}),
        "tambem_varreu": varreduras.get(ip, 0), "tipos": tipos,
        "fail2ban": f2b_bans.get(ip, []), "crowdsec": sorted(cs_por_ip.get(ip, [])),
        "na_lista_comunidade_hoje": ip in lista_comunidade,
    })

# Ataque 5: vários IPs abaixo do limite testando o mesmo usuário no mesmo dia.
abaixo = {x["ip"] for x in ssh_ips if "abaixo_do_limite" in x["tipos"]}
por_dia_usuario = defaultdict(set)
for ip in abaixo:
    for t, u in tentativas[ip]:
        por_dia_usuario[(t.date().isoformat(), u)].add(ip)
campanhas = sorted(({"dia": d, "usuario": u, "ips": sorted(ips)} for (d, u), ips in por_dia_usuario.items()
                    if len(ips) >= CAMPANHA_IPS), key=lambda c: (-len(c["ips"]), c["dia"]))
ips_campanha = {ip for c in campanhas for ip in c["ips"]}
for x in ssh_ips:
    if x["ip"] in ips_campanha:
        x["tipos"].append("5_varios_ips")

web_ips = []
for ip, w in web_ip.items():
    tipos = []
    if len(w["c404"]) >= VARREDURA_404:
        tipos.append("6_varredura_de_paginas")
    if w["sondagens"]:
        tipos.append("7_sondagem_de_falhas")
    if w["durante_ban"]:
        tipos.append("9_acesso_durante_ban")
    if not tipos:
        continue
    web_ips.append({
        "ip": ip, "pedidos": w["pedidos"], "caminhos_404": len(w["c404"]), "sondagens": w["sondagens"].most_common(8),
        "status": dict(w["status"].most_common(6)), "durante_ban": w["durante_ban"], "tipos": tipos,
        "por_ip_ou_dominio": dict(w["hosts"]),
        "primeiro": iso(w["primeiro"]), "ultimo": iso(w["ultimo"]),
        "crowdsec": sorted(cs_por_ip.get(ip, [])), "na_lista_comunidade_hoje": ip in lista_comunidade,
        "tambem_ssh": ip in tentativas or ip in varreduras,
    })

def resumo(lista, chave):
    r = defaultdict(lambda: {"ips": 0, "eventos": 0})
    for x in lista:
        for t in x["tipos"]:
            r[t]["ips"] += 1
            r[t]["eventos"] += x[chave]
    return dict(sorted(r.items()))

so_varredura = {ip: n for ip, n in varreduras.items() if ip not in tentativas}
saida = {
    "periodo": {"inicio": iso(INICIO_DT), "fim": iso(AGORA),
                "primeira_linha_ssh": iso(primeira_ssh) if primeira_ssh else None,
                "primeiro_acesso_web": iso(web["primeira"]) if web["primeira"] else None,
                "primeiro_alerta_no_log_crowdsec": iso(cs_log["desde"]) if cs_log["desde"] else None},
    "limiares": {"limite": LIMITE, "janela_rapida_s": JANELA_RAPIDA, "janela_fail2ban_s": JANELA_F2B,
                 "muitos_usuarios": MUITOS_USUARIOS, "campanha_ips": CAMPANHA_IPS, "varredura_404": VARREDURA_404},
    "excluidos": {"ssh": dict(excluidos_ssh), "web": dict(excluidos_web), "redes_admin": len(ADMIN)},
    "ssh": {
        "1_varredura": {"ips": len(so_varredura), "conexoes": sum(so_varredura.values()),
                        "ips_que_tambem_tentaram_login": sum(1 for ip in varreduras if ip in tentativas)},
        "tentativas_total": sum(len(v) for v in tentativas.values()),
        "ips_com_tentativa": len(tentativas),
        "por_tipo": resumo(ssh_ips, "tentativas"),
        "campanhas_5": campanhas[:30], "campanhas_5_total": len(campanhas),
        "aceitos": [a for a in aceitos if a["origem"] != "admin"],
        "aceitos_admin": sum(1 for a in aceitos if a["origem"] == "admin"),
        "ips": sorted(ssh_ips, key=lambda x: -x["tentativas"]),
        "varredura_por_ip": dict(Counter(so_varredura).most_common(40)),
    },
    "web": {
        "fonte": web["fonte"], "conteiner": nome_caddy, "pedidos_total": web["total"],
        "ips_externos": len(web_ip), "pedidos_externos": sum(w["pedidos"] for w in web_ip.values()),
        "por_tipo": resumo(web_ips, "pedidos"),
        "caminhos_sondagem": caminhos_sondagem.most_common(40),
        "ips": sorted(web_ips, key=lambda x: -x["pedidos"]),
    },
    "crowdsec": {
        "em_simulacao_hoje": sorted(em_simulacao),
        "historico_log": {cen: {"alertas": cs_log["alertas"][cen], "simulados": cs_log["simulados"][cen],
                                "ips": len(cs_log["ips"][cen]), "classificacao": cenario_mitre.get(cen, [])}
                          for cen in sorted(cs_log["ips"])},
        "alertas": len(alertas),
        "banco_ultimos_7_dias": {k: {"alertas": v["alertas"], "simulados": v["simulados"], "ips": len(v["ips"]),
                            "classificacao": cenario_mitre.get(k, [])} for k, v in sorted(cs_por_cenario.items())},
        "ips_com_ban_real": len(bans_cs),
        "lista_comunidade_hoje": len(lista_comunidade),
    },
    "fail2ban": {"bans": sum(len(v) for v in f2b_bans.values()), "ips": len(f2b_bans)},
    "avisos": avisos,
}
json.dump(saida, sys.stdout, ensure_ascii=False, indent=1, default=str)
