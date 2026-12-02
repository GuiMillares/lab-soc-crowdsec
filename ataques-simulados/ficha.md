# Ataque NN: nome

## O ataque

- **Técnica (MITRE ATT&CK):**
- **Ferramenta e comando:**
- **Ritmo:** quantas tentativas, em quanto tempo
- **Origem:** quantos IPs
- **Início e fim (hora do Kali):**

## O que eu esperava

Uma ou duas frases, escritas antes de rodar.

## O que aconteceu

| | CrowdSec | fail2ban |
| --- | --- | --- |
| Detectou? | | |
| Por qual regra ou cenário? | | |
| Tentativas até decidir | | |
| Tempo entre a 1ª tentativa e a decisão | | |
| Decisão | ban / simulado / nada | ban / nada |

**No log:** o trecho que mostra o ataque (até 10 linhas, saída do `coletar.sh`).

**No painel:** print do Grafana, em `resultados/NN-painel.png`.

## Leitura

- **Acertou o que eu esperava?**
- **Risco de falso positivo:** uma pessoa de verdade faria algo parecido?
- **O que eu ajustaria na produção:**

## Reteste (se houve ajuste)

- **Ajuste:**
- **Resultado:**

---

# Tabela comparativa (resultados/comparativo.md)

| # | Ataque | MITRE | CrowdSec | fail2ban | Tempo até a decisão | Observação |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Varredura de portas | T1595, T1046 | | | | |
| 2 | Força bruta rápida no SSH | T1110.001 | | | | |
| 3 | Força bruta lenta, 1 a cada 2 min | T1110.001 | | | | |
| 3b | Força bruta lenta, 1 a cada 3 min | T1110.001 | | | | |
| 4 | Uma senha, muitos usuários | T1110.003 | | | | |
| 5 | Vários IPs, 3 tentativas cada | T1110 | | | | |
| 6 | Varredura de páginas | T1595.003 | | | | |
| 7 | Sondagem de falhas na aplicação | T1190 | | | | |
| 8 | Login com a senha certa | T1078 | | | | |
| 9 | IP banido e o site no Docker | | | | | |
| 3c | Força bruta lenta com o cenário próprio | T1110.001 | | | | |
| 8b | Login certo com o alerta do Grafana | T1078 | | | | |
