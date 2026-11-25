#!/usr/bin/env bash
# Tira um print da versão para print do painel "SOC da VPS" (IPs mascarados).
# Abre um túnel SSH temporário até o Grafana, captura com o Chrome sem janela
# e fecha o túnel. Feito para o Git Bash no Windows; no Linux, troque CHROME.
#
# Uso:
#   VPS_SSH=usuario@<IP da VPS> VPS_CHAVE=~/.ssh/chave_vps \
#     ./capturar_painel.sh painel.png 2026-11-19
#
# O segundo argumento é o primeiro dia do período (padrão: 7 dias atrás).
set -euo pipefail

SAIDA="${1:-painel.png}"
INICIO="${2:-$(date -d '7 days ago' +%F)}"
PORTA="${PORTA:-3302}"
CHROME="${CHROME:-/c/Program Files/Google/Chrome/Application/chrome.exe}"
: "${VPS_SSH:?defina VPS_SSH=usuario@ip}" "${VPS_CHAVE:?defina VPS_CHAVE=caminho da chave}"

# Início do período à meia-noite de Brasília, em milissegundos (formato do Grafana).
DE="$(date -d "$INICIO 00:00 -0300" +%s)000"

# O Chrome do Windows quer caminhos no formato C:/...
caminho() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else echo "$1"; fi; }
mkdir -p "$(dirname "$SAIDA")"
SAIDA_ABS="$(caminho "$(cd "$(dirname "$SAIDA")" && pwd)/$(basename "$SAIDA")")"
PERFIL="$(mktemp -d)"

ssh -i "$VPS_CHAVE" -o ExitOnForwardFailure=yes -o ConnectTimeout=15 -N -L "$PORTA:127.0.0.1:3000" "$VPS_SSH" &
TUNEL=$!
trap 'kill $TUNEL 2>/dev/null; rm -rf "$PERFIL"' EXIT

for _ in $(seq 30); do
  curl -fs "http://localhost:$PORTA/api/health" >/dev/null && break
  sleep 1
done

"$CHROME" --headless=new --disable-gpu --hide-scrollbars --no-first-run --lang=pt-BR \
  --force-device-scale-factor=2 --window-size=1600,1240 \
  --user-data-dir="$(caminho "$PERFIL")" --virtual-time-budget=30000 \
  --screenshot="$SAIDA_ABS" \
  "http://localhost:$PORTA/d/soc-vps-publico/x?orgId=1&from=$DE&to=now&kiosk&theme=dark" 2>/dev/null

echo "print salvo em $SAIDA_ABS"
