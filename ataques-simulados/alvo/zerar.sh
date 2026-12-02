#!/usr/bin/env bash
# Deixa o alvo pronto para o próximo ataque, sem apagar o histórico (alertas,
# logs no Loki e métricas ficam). Rode antes de cada ataque:
#   sudo /opt/lab/zerar.sh
set -u

echo "Apagando as decisões do CrowdSec"
cscli decisions delete --all

echo "Desbanindo tudo no fail2ban"
fail2ban-client unban --all

echo "Reiniciando o CrowdSec e o fail2ban para zerar as contagens em andamento"
systemctl restart crowdsec fail2ban
sleep 5
systemctl is-active crowdsec fail2ban

echo "Bouncer (deve estar inactive, menos no ataque 9):"
systemctl is-active crowdsec-firewall-bouncer
date '+Pronto às %F %T'
