# Instalação passo a passo

Testado em 24/11/2026 numa VPS com Ubuntu 26.04, Docker e Caddy em contêiner. Os comandos rodam na VPS, com um usuário que tem sudo. Troque `203.0.113.0/24` pela faixa de IP de onde você administra.

## Parte A: CrowdSec

### 1. Ver o sistema e a versão disponível

```bash
cat /etc/os-release
apt-cache policy crowdsec
```

O Ubuntu 26.04 só traz o CrowdSec 1.4.6, de 2022. A versão atual vem do repositório oficial.

### 2. Adicionar o repositório oficial

O script `curl -s https://install.crowdsec.net | sudo sh` procura o repositório do 26.04 ("resolute"), que ainda não existe. Por isso o repositório entra à mão, apontando para o do 24.04 ("noble"). Funciona porque o CrowdSec é um programa em Go, com poucas dependências.

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://packagecloud.io/crowdsec/crowdsec/gpgkey | sudo gpg --dearmor -o /etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg
echo "deb [signed-by=/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg] https://packagecloud.io/crowdsec/crowdsec/ubuntu/ noble main" | sudo tee /etc/apt/sources.list.d/crowdsec_crowdsec.list
sudo apt-get update
```

### 3. Instalar

```bash
sudo apt-get install -y crowdsec
```

O instalador roda o `cscli setup`: detecta o SSH e o syslog, instala as coleções linux, sshd e whitelist-good-actors e registra a máquina na API central da comunidade.

### 4. Fazer o Caddy registrar os acessos

Ver [caddy/Caddyfile.exemplo](../caddy/Caddyfile.exemplo): o bloco `log` com `output stdout` e `format json` em cada site, e depois `caddy validate` e `caddy reload`.

### 5. Ler o Caddy e reconhecer ataques a sites

```bash
sudo cscli collections install crowdsecurity/caddy crowdsecurity/http-cve
sudo cp crowdsec/acquis.d/caddy.yaml /etc/crowdsec/acquis.d/
```

### 6. Proteger a faixa da administração

```bash
sudo cp crowdsec/parsers/s02-enrich/whitelist-admin.yaml /etc/crowdsec/parsers/s02-enrich/
sudo cscli allowlists create admin -d "Administração: nunca bloquear"
sudo cscli allowlists add admin 203.0.113.0/24
```

São duas camadas: a do parser descarta os eventos antes dos cenários, e a allowlist central vale até contra a lista da comunidade, que não passa pelos parsers.

### 7. Deixar em simulação os cenários com risco de falso positivo

```bash
sudo cscli simulation enable crowdsecurity/http-crawl-non_statics crowdsecurity/http-probing
sudo systemctl reload crowdsec
```

Em simulação o cenário avisa, mas não bane. No lab, o player de um dos sites pedia várias vezes um arquivo que não existia (404 em sequência). Com `http-probing` ligado, visitantes reais seriam banidos.

### 8. Instalar o bouncer do firewall

```bash
sudo apt-get install -y crowdsec-firewall-bouncer-nftables
sudo grep -A3 nftables_hooks /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
```

Confira `input` e `forward`. O input protege a própria máquina (SSH). O forward protege os contêineres, porque o Docker publica as portas por fora do ufw.

### 9. Conferir

```bash
systemctl is-active crowdsec crowdsec-firewall-bouncer
sudo cscli metrics show acquisition parsers
sudo cscli bouncers list
sudo cscli capi status
sudo nft list tables | grep crowdsec
```

## Parte B: Loki, Alloy, Prometheus e Grafana

Tudo roda em `network_mode: host` e escuta só em `127.0.0.1`: nada fica exposto na internet. O Grafana é acessado por túnel SSH.

### 1. Copiar a pasta para a VPS

```bash
sudo mkdir -p /opt/lab
sudo cp -r observabilidade /opt/lab/
```

### 2. Gerar os painéis

Troque a faixa `203\.0\.113\.` em `scripts/gerar_paineis.cjs` pela sua. Baixe os painéis oficiais do CrowdSec ([crowdsecurity/grafana-dashboards](https://github.com/crowdsecurity/grafana-dashboards), pasta `dashboards_v5`) numa pasta e rode:

```bash
node /opt/lab/observabilidade/scripts/gerar_paineis.cjs <pasta com os JSON oficiais>
```

O script gera o painel "SOC da VPS" e ajusta os oficiais para a fonte de dados `prometheus` deste Grafana.

### 3. Subir

```bash
sudo docker compose -f /opt/lab/observabilidade/compose.yml up -d
```

### 4. Carregar o histórico

O Alloy lê só os arquivos atuais. O que já girou (`auth.log.1`, `fail2ban.log.1`) entra uma vez:

```bash
sudo python3 /opt/lab/observabilidade/scripts/backfill.py
```

### 5. Abrir o Grafana pelo túnel

No seu PC:

```bash
ssh -i ~/.ssh/chave_vps -N -L 3000:127.0.0.1:3000 usuario@<IP da VPS>
```

E abra http://localhost:3000. Quem chega pelo túnel vê os painéis sem senha. Para editar, entre como `admin`; o Grafana pede para trocar a senha no primeiro login.

Para um print público, use a versão sem quadros de log e com os IPs mascarados (`/d/soc-vps-publico`). O `scripts/capturar_painel.sh` abre o túnel, tira o print com o Chrome sem janela e fecha o túnel.

### 6. Validar os números

Compare um total do painel com a contagem direta nos logs. Exemplo de consulta LogQL, no Explore do Grafana:

```
sum(count_over_time({job="auth"} |~ `^\S+ \S+ sshd(-session)?\[\d+\]: Invalid user` [7d]))
```

## Armadilhas encontradas

- **`sshd-session`:** no Ubuntu 26.04 o processo do SSH aparece como `sshd-session[pid]`. Regex com `sshd[pid]` conta zero.
- **O sudo também escreve no auth.log:** um `sudo cscli explain --log "<linha de ataque>"` grava a linha de ataque dentro do comando, e a contagem infla. Ancore a regex no começo da linha.
- **O Loki escondia o histórico:** por padrão (`query_ingesters_within: 3h`), dados antigos que ainda estão na memória só aparecem depois de gravados em disco. O `loki.yaml` do lab usa `0`.
- **Limite do ufw no SSH:** várias conexões seguidas (`scp` e logo um `ssh`) caem por 30 segundos. Faça tudo numa conexão só: `ssh ... 'sudo python3 -' < script.py`.
