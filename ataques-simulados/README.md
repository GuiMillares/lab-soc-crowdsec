# Ataques simulados: CrowdSec e fail2ban lado a lado

Na VPS de produção eu só vejo os ataques que aparecem. Aqui eu provoco cada um, num ambiente fechado no meu PC, e anoto o que cada ferramenta detecta, em quanto tempo e o que deixa passar.

Nada disto roda contra a VPS das rádios nem contra endereço de terceiros. O atacante só aponta para a máquina do alvo.

## O ambiente

Duas máquinas virtuais no Hyper-V do Windows 11 Pro, as duas no "Default Switch":

| Máquina | Sistema | Memória | Papel |
| --- | --- | --- | --- |
| `alvo` | Ubuntu Server 26.04, igual à VPS | 4 GB | SSH, Caddy em Docker, CrowdSec, fail2ban, Loki e Grafana |
| `kali` | Kali Linux, imagem pronta para Hyper-V | 4 GB | nmap, hydra, nikto, ffuf, curl |

Ao longo do roteiro:

- `ALVO` é o IP do alvo (`ip -br a` no alvo)
- `KALI` é o IP do Kali (`ip -br a` no Kali)
- `PC` é o IP do Windows no Default Switch (`ipconfig`, no adaptador "vEthernet (Default Switch)")

O Default Switch pode trocar os IPs quando o Windows reinicia. Confira os três no começo de cada sessão.

## Parte 1: preparar o Windows

1. Ative o Hyper-V. Num PowerShell como administrador:
   ```powershell
   Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All
   ```
   Reinicie quando pedir.
2. Baixe a imagem do Ubuntu Server 26.04 (ISO) e a do Kali para Hyper-V (kali.org, Get Kali, Virtual Machines, aba Hyper-V).

## Parte 2: montar o alvo

### 2.1 Criar a máquina

No Gerenciador do Hyper-V: Novo, Máquina Virtual.

- Geração 2, 4096 MB de memória, rede "Default Switch", disco novo de 30 GB, instalar pela ISO do Ubuntu.
- Antes de ligar, em Configurações, Segurança: troque o modelo do Secure Boot para **Microsoft UEFI Certificate Authority**. Com o modelo padrão, o Ubuntu não dá boot.
- Em Processador, 2 núcleos.

Na instalação, crie o usuário `lab` e marque **Install OpenSSH server**. Depois de instalado, crie um ponto de verificação (checkpoint) chamado `so-instalado`.

Do Windows, entre por SSH (fica mais fácil copiar e colar):

```powershell
ssh lab@ALVO
```

### 2.2 Copiar este repositório para o alvo

No Windows, numa janela nova:

```powershell
scp -r F:\millares-castro-synchro-showcase-main\docs\lab-soc-crowdsec lab@ALVO:~/
```

### 2.3 Sistema, Docker e o site de teste

```bash
sudo apt-get update && sudo apt-get full-upgrade -y
sudo apt-get install -y docker.io docker-compose-v2 fail2ban nodejs git sshpass
sudo mkdir -p /opt/lab
sudo cp -r ~/lab-soc-crowdsec/ataques-simulados/alvo/caddy /opt/lab/
sudo docker compose -f /opt/lab/caddy/compose.yml up -d
curl -s http://localhost | head -5
```

Se `docker-compose-v2` não existir no 26.04, instale o Docker pelo repositório oficial (docs.docker.com, Ubuntu).

O contêiner precisa se chamar `caddy-caddy-1`, o mesmo nome da VPS: o CrowdSec e o Alloy procuram por ele.

### 2.4 Senha no SSH

Os ataques de senha só funcionam se o SSH aceitar senha. Confira:

```bash
sudo sshd -T | grep -i passwordauthentication
```

Se vier `no`, ajuste em `/etc/ssh/sshd_config.d/` e rode `sudo systemctl reload ssh`.

Crie o usuário que vai ser atacado. A senha dele vai para o arquivo `senha-certa.txt` só no Kali:

```bash
sudo adduser teste
```

### 2.5 CrowdSec igual à VPS

Siga a [Parte A do guia de instalação](../docs/instalacao.md), passos 1, 2, 3, 5, 7 e 8. No passo 6, use o IP do Windows (`PC/32`) no lugar de `203.0.113.0/24`, para você nunca se trancar fora.

Depois, três ajustes que só existem no lab:

**Ler os ataques de IP privado.** A coleção padrão descarta eventos de IPs privados (10.x, 172.16 a 172.31, 192.168), e o Kali ataca de um IP privado. Sem isto, nada é detectado:

```bash
sudo cscli parsers remove crowdsecurity/whitelists --force
```

**Não mandar sinais para a comunidade.** Ataque de laboratório não é ataque real. Em `/etc/crowdsec/config.yaml`, comente o bloco `online_client:` (e a linha `credentials_path` dele) e reinicie:

```bash
sudo systemctl restart crowdsec
sudo cscli capi status    # agora deve dizer que a API central não está configurada
```

**Modo só detecção.** Para comparar as duas ferramentas no mesmo ataque, nenhuma pode bloquear. Se o CrowdSec bloqueia primeiro, o fail2ban para de ver as tentativas, e vice-versa. O bouncer fica desligado; o CrowdSec continua criando a decisão (com a hora), só não aplica:

```bash
sudo systemctl stop crowdsec-firewall-bouncer
sudo systemctl disable crowdsec-firewall-bouncer
sudo nft list tables | grep crowdsec    # não deve aparecer nada
```

### 2.6 fail2ban igual à VPS, em modo só detecção

```bash
sudo cp ~/lab-soc-crowdsec/ataques-simulados/alvo/fail2ban/lab.local /etc/fail2ban/jail.d/
sudo nano /etc/fail2ban/jail.d/lab.local    # troque PC pelo IP do Windows
sudo systemctl restart fail2ban
sudo fail2ban-client status sshd
```

A ação `dummy` escreve o "Ban" no `fail2ban.log` e não bloqueia nada.

### 2.7 Loki, Alloy, Prometheus e Grafana

Siga a [Parte B do guia](../docs/instalacao.md), com duas diferenças:

- No passo 2, em `observabilidade/scripts/gerar_paineis.cjs`, troque `203\.0\.113\.` pelo IP do Windows com os pontos escapados e um espaço no fim (exemplo: `172\.20\.48\.1 `). Assim seus acessos de administração não entram nas contagens. Os painéis oficiais: `git clone https://github.com/crowdsecurity/grafana-dashboards /tmp/gd` e use `/tmp/gd/dashboards_v5`.
- Pule o passo 4 (histórico): o alvo é novo.

Túnel do Windows para o Grafana:

```powershell
ssh -N -L 3000:127.0.0.1:3000 lab@ALVO
```

E abra http://localhost:3000.

### 2.8 Scripts de coleta e ponto de verificação

```bash
sudo cp ~/lab-soc-crowdsec/ataques-simulados/alvo/{coletar,zerar}.sh /opt/lab/
sudo chmod +x /opt/lab/*.sh
```

Desligue o alvo e crie o ponto de verificação `alvo-limpo`. Se algo quebrar, volte para ele.

## Parte 3: montar o Kali

1. Descompacte o arquivo do Kali. Se vier um script `create-vm.ps1`, rode-o num PowerShell como administrador. Se não vier, crie uma máquina Geração 2 com 4096 MB, rede "Default Switch", usando o disco `.vhdx` existente, e desligue o Secure Boot.
2. Entre com `kali` / `kali` e troque a senha na hora: `passwd`.
3. Ferramentas e listas:
   ```bash
   sudo apt-get update
   sudo apt-get install -y nmap hydra nikto ffuf sshpass curl dirb
   mkdir -p ~/lab && cd ~/lab
   printf 'senha%s\n' $(seq 1 30) > senhas-erradas.txt
   printf '%s\n' admin root ubuntu pi oracle postgres git deploy user test guest ftp mysql backup sol suporte ana joao maria teste > usuarios.txt
   ```
4. Teste: `ping -c 3 ALVO` e `curl -s http://ALVO | head -3`.

## Parte 4: os ataques

### Antes de cada um

No alvo:

```bash
sudo /opt/lab/zerar.sh
```

No Kali, anote a hora:

```bash
date '+%F %T'
```

### Depois de cada um

Espere um minuto e, no alvo:

```bash
sudo /opt/lab/coletar.sh 30 | tee ~/ataque-NN.txt
```

O número é a janela em minutos. Tire o print do painel no Grafana com o mesmo intervalo e preencha a [ficha](ficha.md).

### 1. Varredura de portas (T1595, T1046)

```bash
sudo nmap -sS -p- --min-rate 1000 ALVO
nmap -sV -p 22,80 ALVO
```

Pergunta: alguma das duas ferramentas percebe uma varredura de portas sem log de firewall ligado? E a varredura de versão, que fala com o SSH?

### 2. Força bruta rápida no SSH (T1110.001)

```bash
hydra -l teste -P senhas-erradas.txt -t 4 -V ssh://ALVO
```

Pergunta: quantas tentativas cada ferramenta precisou ver, e quantos segundos depois da primeira tentativa ela decidiu banir?

### 3. Força bruta lenta (T1110.001)

O caso real da semana 1 era 5 tentativas em 11 minutos. Aqui, uma tentativa a cada 2 minutos:

```bash
for i in 1 2 3 4 5 6; do
  date "+%T tentativa $i"
  sshpass -p "errada$i" ssh -o StrictHostKeyChecking=no -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 teste@ALVO true
  sleep 120
done
```

Depois repita com `sleep 180`. Pergunta: em que ritmo cada ferramenta deixa de perceber?

### 4. Uma senha para muitos usuários (T1110.003)

```bash
hydra -L usuarios.txt -p Verao2026 -t 4 -V ssh://ALVO
```

Pergunta: a detecção por IP ainda pega quando cada usuário é testado uma vez só? O CrowdSec tem um cenário de enumeração de usuários: ele dispara?

### 5. Vários IPs, poucas tentativas cada (T1110)

No Kali, veja o prefixo da rede com `ip -br a` e adicione 5 IPs livres na mesma faixa (exemplo com /20):

```bash
for n in 201 202 203 204 205; do sudo ip addr add 172.20.60.$n/20 dev eth0; done
for n in 201 202 203 204 205; do
  for i in 1 2 3; do
    sshpass -p "x$i" ssh -b 172.20.60.$n -o StrictHostKeyChecking=no -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 teste@ALVO true
  done
done
```

Pergunta: 15 tentativas no total, 3 por IP. Alguém percebe? No fim, remova os IPs: `sudo ip addr del 172.20.60.$n/20 dev eth0` para cada um.

### 6. Varredura de páginas no site (T1595.003)

```bash
nikto -h http://ALVO
ffuf -u http://ALVO/FUZZ -w /usr/share/wordlists/dirb/common.txt
```

Pergunta: quais cenários do CrowdSec disparam? Os que estão em simulação (`http-probing`, `http-crawl-non_statics`) aparecem como simulados? O fail2ban, que só olha o SSH, vê alguma coisa?

### 7. Sondagem de falhas na aplicação (T1190)

Com um navegador comum no User-Agent, para separar a detecção do conteúdo da detecção da ferramenta:

```bash
for p in "/.env" "/.git/config" "/wp-login.php" "/?id=1%27%20OR%20%271%27=%271" "/?q=%3Cscript%3Ealert(1)%3C/script%3E" "/../../../../etc/passwd"; do
  curl -s -o /dev/null -A "Mozilla/5.0" --path-as-is -w "%{http_code} $p\n" "http://ALVO$p"
done
```

Pergunta: cada tipo (arquivo sensível, SQL injection, XSS, path traversal) tem um cenário próprio? Quantos pedidos bastam?

### 8. Login com a senha certa (T1078)

```bash
ssh teste@ALVO
```

Pergunta: alguma ferramenta reage a um login que dá certo? (Spoiler provável: não. É aqui que entra o alerta da Parte 5.)

### 9. IP banido acessando o site no Docker

Este é o único com bloqueio de verdade. No alvo:

```bash
sudo systemctl start crowdsec-firewall-bouncer
sudo cscli decisions add --ip KALI --duration 15m --reason "teste do lab"
```

No Kali:

```bash
curl -m 5 -s -o /dev/null -w "%{http_code}\n" http://ALVO
ssh -o ConnectTimeout=5 teste@ALVO
```

Depois, no alvo, tire o `forward` de `nftables_hooks` em `/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml`, rode `sudo systemctl restart crowdsec-firewall-bouncer` e teste de novo. Pergunta: o que passa sem o forward? No fim, devolva o `forward`, apague a decisão e pare o bouncer.

## Parte 5: corrigir e testar de novo

### Cenário próprio para a força bruta lenta

Escreva `/etc/crowdsec/scenarios/ssh-lento.yaml`. O ponto de partida:

```yaml
type: leaky
name: lab/ssh-lento
description: "Força bruta lenta no SSH: 5 falhas, com uma vazando a cada 10 minutos"
filter: "evt.Meta.log_type == 'ssh_failed-auth'"
groupby: evt.Meta.source_ip
capacity: 4
leakspeed: 10m
blackhole: 10m
labels:
  remediation: true
```

Entenda antes de rodar: o balde enche uma unidade por falha e esvazia uma a cada `leakspeed`. Com `capacity: 4`, a quinta falha antes de vazar transborda e vira alerta. Calcule no papel o que acontece com uma tentativa a cada 2 e a cada 3 minutos, e depois confira.

```bash
sudo cscli simulation enable lab/ssh-lento
sudo systemctl reload crowdsec
sudo cscli scenarios list | grep lento
```

Repita o ataque 3, com 120 e 180 segundos. Se funcionar sem falso positivo, tire da simulação (`sudo cscli simulation disable lab/ssh-lento`).

### Alerta de login aceito

No Grafana, em Alertas, crie uma regra com a fonte Loki:

```
sum(count_over_time({job="auth"} |~ `sshd(-session)?\[\d+\]: Accepted (password|publickey) for` !~ `from PC ` [5m]))
```

Dispara quando passar de 0. Repita o ataque 8 e veja o alerta acender.

## Parte 6: o resultado

Uma ficha por ataque em `resultados/` (copie a [ficha](ficha.md) como `resultados/01-varredura.md` e assim por diante) e, no fim, a tabela comparativa da ficha preenchida em `resultados/comparativo.md`. Antes de publicar, troque os IPs do Default Switch por `ALVO`, `KALI` e `PC`.
