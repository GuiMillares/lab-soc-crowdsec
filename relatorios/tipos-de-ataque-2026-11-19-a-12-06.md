# Tipos de ataque na VPS: 19/11 a 06/12/2026

Os ataques reais da VPS, classificados nos mesmos nove tipos do [lab de ataques simulados](../ataques-simulados/README.md). O lab mostra o que cada ferramenta detecta quando eu sei qual ataque fiz. Este relatório mostra quais desses ataques aparecem de verdade, e com que frequência.

Gerado por [`scripts/classificar_ataques.py`](../scripts/classificar_ataques.py), que só lê os logs: o `auth.log` e o `fail2ban.log` com os girados, o log de acesso do Caddy e o log do CrowdSec guardados no Loki, e os alertas do CrowdSec. Os acessos da administração ficam de fora.

## Por tipo

| Ataque do lab | Na VPS, de 19/11 a 06/12 | O que a VPS fez |
| --- | --- | --- |
| 1. Varredura de portas | 282 IPs só abriram a porta 22, sem pedir usuário (467 conexões). Outros 7 abriram e depois tentaram login | Nenhum ban nem alerta para quem só abriu a porta |
| 2. Força bruta rápida (5 ou mais em 60 s) | Nenhum IP | |
| 3. Força bruta lenta (5 ou mais, nunca 5 em 60 s) | 5 IPs, 27 tentativas, uma a cada 2,5 minutos em média | fail2ban baniu 4. O que escapou fez 7 tentativas em 15 minutos, sem nunca juntar 5 em 10 minutos. Nenhum alerta do CrowdSec |
| 4. Uma senha, muitos usuários | 1 IP, 5 usuários diferentes (ahmet, mehmet, mustafa, ali...) | Banido pelo fail2ban |
| 5. Vários IPs, poucas tentativas cada | Nenhum grupo pelo critério do script (3 IPs ou mais abaixo do limite, mesmo usuário, mesmo dia). Mas veja "Duas segundas-feiras" | |
| 6. Varredura de páginas (10 ou mais 404) | Nenhum IP chegou a 10 caminhos diferentes com 404 | |
| 7. Sondagem de falhas na aplicação | 54 IPs, 130 pedidos: roteadores (`/boaform`, `/HNAP1`), WordPress (`xmlrpc.php`, `wp-login.php`, `/wp-admin`) e `/.git/config` | 1 alerta do CrowdSec (`netgear_rce`, T1190). O cenário `http-probing` segue em simulação |
| 8. Login com a senha certa | Nenhum login aceito de fora da administração | |
| 9. IP banido acessando o site | Nenhum IP banido pelo CrowdSec pediu o site durante o ban, então ainda não há dado para avaliar | |

## O que chamou a atenção

**Duas segundas-feiras.** Os 5 IPs da força bruta lenta vieram em dois grupos, com o mesmo jeito:

| IP | Dia | Horário | Tentativas | Usuários | Intervalo médio | fail2ban |
| --- | --- | --- | --- | --- | --- | --- |
| 24.199.84.x | seg 23/11 | 20h16 a 20h25 | 5 | ubuntu | 148 s | ban |
| 67.205.170.x | seg 23/11 | 20h31 a 20h41 | 5 | sol, paladin | 152 s | ban |
| 174.138.32.x | seg 23/11 | 20h32 a 20h43 | 5 | 5 nomes turcos | 168 s | ban |
| 192.241.152.x | seg 30/11 | 19h46 a 20h01 | 7 | root | 153 s | sem ban |
| 159.89.53.x | seg 30/11 | 19h52 a 20h02 | 5 | ethereum, eth, ether | 146 s | ban |

Mesmo dia da semana, mesma hora e o mesmo ritmo de uma tentativa a cada 2,5 minutos. Nesse ritmo, 5 tentativas levam uns 10 minutos, bem no limite da regra do fail2ban (5 em 10 minutos): 4 passaram dela e 1 ficou abaixo. Os três de 23/11 são da DigitalOcean ([relatório da semana 1](semana-01-2026-11-19-a-24.md)). Parece um mesmo operador trocando de IP, mas é inferência pelo padrão, não prova.

**Rápido e curto.** Em 02/12, o 190.186.86.x fez 4 tentativas em poucos segundos (admin, root, user). O CrowdSec abriu alerta `ssh-bf`, com ban. O fail2ban não chegou ao limite dele. Os dois contam tipos de linha diferentes do log, como o ataque 2 do lab mostrou.

**Na web, ninguém procurou página por página.** As sondagens miram poucos caminhos: nenhum IP passou de 2 caminhos com 404, e quem mais insistiu repetiu o mesmo alvo (o `/boaform`, até 17 vezes). Os alvos são equipamentos e sistemas conhecidos: o `/boaform` é de modems e roteadores com o servidor web Boa, o `/HNAP1` é da D-Link, o alerta `netgear_rce` é de roteadores da Netgear, e o resto é WordPress. Quem manda esses pedidos varre a internet inteira atrás de um equipamento vulnerável e não estuda este site. A maioria dos pedidos ao `/boaform` chegou pela porta 80 e recebeu só o redirecionamento para HTTPS, que o robô não seguiu.

**A lista da comunidade não ajudou.** O CrowdSec tem hoje 18.611 IPs na lista da comunidade, e nenhum dos IPs que tentaram login ou mandaram sondagem está nela.

## Limites dos dados

- O banco do CrowdSec apaga alertas com mais de 7 dias. O histórico de alertas vem do log do próprio CrowdSec no Loki. O CrowdSec só entrou na VPS em 24/11, então os ataques de 23/11 só passaram por ele no replay da semana 1.
- O log do SSH não registra a senha tentada. No tipo 4, "uma senha" é deduzido do padrão.
- Os limiares do script (5 tentativas, 60 segundos, 10 minutos, 3 IPs, 10 páginas com 404) são escolhas minhas, iguais às regras do lab quando existe uma equivalente.
- Na VPS o bloqueio está ligado. O que aparece aqui é o que chegou até o servidor. No lab, as ferramentas estão em modo só detecção e veem o ataque inteiro.

## Como gerar de novo

Numa conexão SSH só, porque o ufw limita conexões seguidas:

```bash
ssh usuario@vps 'sudo python3 - 2026-11-19 "${SSH_CONNECTION%% *}"' < scripts/classificar_ataques.py > ataques.json
```

O segundo argumento é o IP da própria conexão, que fica de fora junto com a faixa da administração. A saída tem os IPs completos: anonimize antes de publicar.
