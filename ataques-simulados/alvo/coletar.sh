#!/usr/bin/env bash
# Junta o que o alvo registrou nos últimos N minutos. Rode logo depois de cada ataque:
#   sudo /opt/lab/coletar.sh 30 | tee ~/ataque-NN.txt
set -u
min="${1:-30}"
desde_auth=$(date -d "-$min min" '+%Y-%m-%dT%H:%M:%S')
desde_f2b=$(date -d "-$min min" '+%Y-%m-%d %H:%M:%S')

echo "== Janela: últimos $min minutos (desde $desde_f2b) =="

echo
echo "== SSH: linhas de ataque no auth.log =="
awk -v d="$desde_auth" 'substr($1,1,19) >= d' /var/log/auth.log \
  | grep -E '^\S+ \S+ sshd(-session)?\[[0-9]+\]: ' \
  | grep -E 'Invalid user|Failed (password|publickey)|Accepted|authenticating user|banner exchange|not receive identification' \
  > /tmp/coleta-auth.txt
echo "Falhas de senha:  $(grep -cE 'Failed password' /tmp/coleta-auth.txt)"
echo "Usuário inválido: $(grep -c 'Invalid user' /tmp/coleta-auth.txt)"
echo "Logins aceitos:   $(grep -c 'Accepted' /tmp/coleta-auth.txt)"
echo "Primeira e última linha:"
head -n 1 /tmp/coleta-auth.txt
tail -n 1 /tmp/coleta-auth.txt

echo
echo "== fail2ban: tentativas vistas e bans =="
awk -v d="$desde_f2b" '($1" "substr($2,1,8)) >= d' /var/log/fail2ban.log \
  | grep -E 'Found|Ban|Unban' | tail -n 30
fail2ban-client status sshd | grep -E 'Total failed|Total banned|Banned IP'

echo
echo "== CrowdSec: alertas =="
cscli alerts list --since "${min}m"

echo
echo "== CrowdSec: decisões ativas =="
cscli decisions list

echo
echo "== Site: acessos ao Caddy =="
total=$(docker logs --since "${min}m" caddy-caddy-1 2>&1 | grep -c '"request"')
echo "Pedidos: $total"
docker logs --since "${min}m" caddy-caddy-1 2>&1 | grep -o '"status":[0-9]*' | sort | uniq -c
