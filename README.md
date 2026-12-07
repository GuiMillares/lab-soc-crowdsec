# Lab de SOC numa VPS de produção: CrowdSec, Loki e Grafana

Um servidor de verdade, exposto na internet, como laboratório de SOC. A VPS transmite rádios online de clientes; em cima dela montei detecção e bloqueio com o CrowdSec, coleta de logs com o Alloy e o Loki e um painel no estilo SIEM no Grafana. Toda semana sai um relatório com os ataques reais, mapeados no MITRE ATT&CK.

**Na primeira semana (19 a 24/11/2026):** 80 IPs de 35 países, 135 varreduras na porta do SSH e 17 tentativas de login. Nenhuma entrou. [Relatório completo](relatorios/semana-01-2026-11-19-a-24.md).

![Painel "SOC da VPS" no Grafana, com o último número dos IPs escondido](docs/painel.png)

## Arquitetura

```mermaid
flowchart LR
    subgraph VPS["VPS de produção: Ubuntu 26.04 e Docker"]
        SSH["SSH<br/>auth.log"]
        CADDY["Caddy em Docker<br/>acessos em JSON"]
        F2B["fail2ban"]
        CS["CrowdSec<br/>parsers e cenários"]
        LAPI["API local<br/>decisões"]
        BO["Bouncer nftables<br/>input e forward"]
        AL["Alloy"]
        LO["Loki"]
        PR["Prometheus"]
        GR["Grafana"]
        SSH --> CS
        CADDY --> CS
        CS --> LAPI --> BO
        SSH --> AL
        CADDY --> AL
        F2B --> AL
        AL --> LO --> GR
        CS -- métricas --> PR --> GR
    end
    LAPI <--> CAPI[("Comunidade<br/>CrowdSec")]
    ANALISTA["Analista"] -- túnel SSH --> GR
```

## O que foi feito

- **Detecção e bloqueio:** CrowdSec 1.8.2 lendo o SSH, o sistema e os acessos do Caddy em Docker, com o bouncer de firewall em nftables nas entradas `input` e `forward`. O forward é o que protege os contêineres, porque o Docker publica as portas por fora do ufw.
- **Ajuste de falso positivo:** os cenários de muitas páginas em sequência e de muitos erros 404 ficaram em simulação. O player de um dos sites pedia um arquivo inexistente várias vezes, e esses cenários baniriam ouvintes de verdade.
- **Exceções:** a faixa da administração fica fora em duas camadas: no parser e na allowlist central, que vale também contra a lista da comunidade.
- **Painel no estilo SIEM:** Grafana com Loki (logs) e Prometheus (métricas do CrowdSec), acessível só por túnel SSH. O painel "SOC da VPS" mostra tentativas de login, varreduras, IPs e usuários mais testados, 404 mais procurados, bans, alertas, logins aceitos e uma busca livre nos logs. Uma segunda versão, sem os quadros de log e com o último número dos IPs escondido, serve para prints públicos.
- **Relatório semanal:** script em Python que conta os ataques no `auth.log`, enriquecido com país e rede de cada IP, e mapeado no MITRE ATT&CK.
- **Validação:** os totais do painel batem com a contagem direta nos logs (17 tentativas e 135 varreduras na semana 1).

## O que aprendi

1. **A lista da comunidade não cobriu nenhum atacante.** Ela bloqueia cerca de 15 mil IPs, mas nenhum dos 80 que atacaram a VPS na semana estava nela.
2. **A regra padrão deixou passar o ataque lento.** Um IP tentou 5 vezes em 11 minutos, uma a cada 3 minutos. O cenário `ssh-slow-bf` do CrowdSec precisa de mais de 10 falhas sem folga de 1 minuto; o fail2ban, com 5 falhas em 10 minutos, pegou. Por isso os dois ficam ligados.
3. **O Docker passa por fora do ufw.** Sem o hook `forward` no bouncer, um IP banido continuaria acessando os sites.
4. **Contar log exige cuidado.** No Ubuntu 26.04 o processo virou `sshd-session`, e o sudo grava no mesmo log os comandos que citam linhas de ataque. As duas coisas distorcem uma contagem ingênua.
5. **O Loki escondia o histórico recém-carregado** até ajustar `query_ingesters_within`.

## MITRE ATT&CK

| Tática | Técnica | Onde apareceu |
| --- | --- | --- |
| Reconhecimento (TA0043) | T1595, varredura ativa | Conexões que só testam se a porta 22 responde |
| Acesso a credenciais (TA0006) | T1110, força bruta | Tentativas de login com listas de usuários (ubuntu, sol, pi, nomes turcos) |

## Como reproduzir

O passo a passo está em [docs/instalacao.md](docs/instalacao.md). A estrutura:

| Pasta | O que tem |
| --- | --- |
| `crowdsec/` | Fonte de log do Caddy pelo Docker e a exceção da faixa da administração |
| `caddy/` | O trecho do Caddyfile que registra os acessos em JSON |
| `observabilidade/` | Docker Compose com Loki, Alloy, Prometheus e Grafana, as configurações, o gerador do painel e o script de histórico |
| `scripts/analise_ssh.py` | A contagem semanal de varreduras e tentativas de login |
| `scripts/classificar_ataques.py` | Os ataques reais da VPS (SSH, site e CrowdSec) classificados nos mesmos tipos do lab de ataques simulados |
| `scripts/capturar_painel.sh` | O print da versão pública do painel, por um túnel SSH temporário |
| `relatorios/` | Os relatórios semanais |
| `ataques-simulados/` | Lab local no Hyper-V: cada ataque provocado de propósito, com o CrowdSec e o fail2ban comparados lado a lado |

Os dados publicados estão anonimizados: sem o IP nem o domínio da VPS, com a faixa da administração trocada pela faixa de documentação (203.0.113.0/24) e com o último número dos IPs atacantes escondido.

## Próximos passos

- [ ] Escrever um cenário próprio no CrowdSec para a força bruta lenta (5 falhas em 10 minutos) e testar em simulação.
- [ ] Mudar a porta do SSH e comparar o antes e o depois no painel.
- [ ] Alertas do Grafana no Telegram para login aceito de IP desconhecido.
- [ ] Repetir o lab com o Wazuh numa VPS separada.

## Licença

MIT. Os painéis oficiais do CrowdSec não estão neste repositório: o script baixa e ajusta os do [crowdsecurity/grafana-dashboards](https://github.com/crowdsecurity/grafana-dashboards).
