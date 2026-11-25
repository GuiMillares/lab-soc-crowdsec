// Gera o painel "SOC da VPS" e ajusta os painéis oficiais do CrowdSec para a
// fonte de dados "prometheus" deste Grafana. Uso: node gerar_paineis.cjs
const fs = require("fs");
const path = require("path");

const base = path.join(__dirname, "..", "grafana", "dashboards");
const L = { type: "loki", uid: "loki" };
const P = { type: "prometheus", uid: "prometheus" };

// Os mesmos filtros do relatório semanal (analise_ssh.py): só linhas do sshd,
// ancorado no começo da linha (data, máquina, processo). Assim um comando do
// sudo que cite uma linha de ataque não entra na conta.
const SSHD = String.raw`^\S+ \S+ sshd(-session)?\[\d+\]: `;
const LOGIN = SSHD + String.raw`(Invalid user|Failed (password|publickey) for|(Disconnected from|Connection closed by) authenticating user)`;
const SCAN = SSHD + String.raw`(banner exchange: Connection from|Connection closed by|Connection reset by) \d+\.\d+\.\d+\.\d+ port`;
const ACEITO = SSHD + "Accepted ";
const q = (re) => "`" + re + "`";

let id = 0;
const alvo = (ds, expr, extra = {}) => ({ refId: String.fromCharCode(65 + (extra.idx || 0)), datasource: ds, expr, ...extra.campos });

const stat = (titulo, desc, ds, expr, x, y, cor) => ({
  id: ++id, type: "stat", title: titulo, description: desc, datasource: ds,
  gridPos: { h: 4, w: 4, x, y },
  targets: [alvo(ds, expr, { campos: ds === L ? { queryType: "instant" } : { instant: true, range: false } })],
  options: { reduceOptions: { calcs: ["lastNotNull"], fields: "", values: false }, colorMode: "value", graphMode: "none", textMode: "value", justifyMode: "center", orientation: "auto" },
  fieldConfig: { defaults: { unit: "none", decimals: 0, color: { mode: "fixed", fixedColor: cor }, thresholds: { mode: "absolute", steps: [{ color: cor, value: null }] }, noValue: "0" }, overrides: [] },
});

const barras = (titulo, desc, ds, expr, rotulo, x, y, w, h) => ({
  id: ++id, type: "bargauge", title: titulo, description: desc, datasource: ds,
  gridPos: { h, w, x, y },
  targets: [alvo(ds, expr, { campos: ds === L ? { queryType: "instant", legendFormat: `{{${rotulo}}}` } : { instant: true, range: false, legendFormat: `{{${rotulo}}}` } })],
  options: { orientation: "horizontal", displayMode: "basic", valueMode: "color", showUnfilled: true, namePlacement: "left", sizing: "auto", reduceOptions: { calcs: ["lastNotNull"], fields: "", values: false } },
  fieldConfig: { defaults: { unit: "none", decimals: 0, displayName: `\${__field.labels.${rotulo}}`, color: { mode: "fixed", fixedColor: "#8AB8FF" }, thresholds: { mode: "absolute", steps: [{ color: "#8AB8FF", value: null }] } }, overrides: [] },
});

// Lista "top 10" do Loki como tabela: cada série (um IP, um usuário, uma página)
// vira uma linha, com a contagem desenhada como barra dentro da célula.
const tabela = (titulo, desc, expr, rotulo, nomeRotulo, x, y, w, h) => ({
  id: ++id, type: "table", title: titulo, description: desc, datasource: L,
  gridPos: { h, w, x, y },
  targets: [alvo(L, expr, { campos: { queryType: "instant" } })],
  transformations: [
    { id: "labelsToFields", options: {} },
    { id: "merge", options: {} },
    { id: "organize", options: { excludeByName: { Time: true }, indexByName: { [rotulo]: 0, "Value #A": 1 }, renameByName: { [rotulo]: nomeRotulo, "Value #A": "Vezes", Value: "Vezes" } } },
    { id: "sortBy", options: { sort: [{ field: "Vezes", desc: true }] } },
  ],
  options: { showHeader: true, cellHeight: "sm", footer: { show: false } },
  fieldConfig: {
    defaults: { custom: { align: "auto", cellOptions: { type: "auto" } }, decimals: 0 },
    overrides: [
      { matcher: { id: "byName", options: "Vezes" }, properties: [{ id: "custom.cellOptions", value: { type: "gauge", mode: "basic", valueDisplayMode: "text" } }, { id: "color", value: { mode: "fixed", fixedColor: "#8AB8FF" } }, { id: "min", value: 0 }, { id: "custom.width", value: 160 }] },
    ],
  },
});

const serie = (titulo, desc, ds, consultas, x, y, w, h, opcoes = {}) => ({
  id: ++id, type: "timeseries", title: titulo, description: desc, datasource: ds,
  gridPos: { h, w, x, y }, interval: opcoes.intervalo || undefined,
  targets: consultas.map(([expr, legenda], i) => alvo(ds, expr, { idx: i, campos: { legendFormat: legenda, ...(ds === L ? { queryType: "range" } : {}) } })),
  options: { legend: { displayMode: "list", placement: "bottom", showLegend: true }, tooltip: { mode: "multi", sort: "desc" } },
  fieldConfig: {
    defaults: {
      unit: "short",
      custom: { drawStyle: opcoes.barras ? "bars" : "line", fillOpacity: opcoes.barras ? 80 : 10, lineWidth: 1, stacking: { mode: opcoes.empilhar ? "normal" : "none", group: "A" }, showPoints: "never", spanNulls: false },
      color: { mode: "palette-classic" },
    },
    overrides: opcoes.cores || [],
  },
});

const logs = (titulo, desc, expr, x, y, w, h) => ({
  id: ++id, type: "logs", title: titulo, description: desc, datasource: L,
  gridPos: { h, w, x, y },
  targets: [alvo(L, expr, { campos: { queryType: "range" } })],
  options: { showTime: true, wrapLogMessage: true, sortOrder: "Descending", enableLogDetails: true, dedupStrategy: "none", prettifyLogMessage: false },
});

const cor = (nome, c) => ({ matcher: { id: "byName", options: nome }, properties: [{ id: "color", value: { mode: "fixed", fixedColor: c } }] });

const paineis = [
  stat("Tentativas de login", "Linhas em que alguém mandou um usuário para entrar (Invalid user, Failed...). Com login só por chave, nenhuma passa. T1110, força bruta.", L, `sum(count_over_time({job="auth"} |~ ${q(LOGIN)} !~ \`$admin\` [$__range]))`, 0, 0, "#F2CC0C"),
  stat("Varreduras no SSH", "Conexões que só testaram se a porta responde, sem mandar usuário. T1595, varredura ativa.", L, `sum(count_over_time({job="auth"} |~ ${q(SCAN)} [$__range]))`, 4, 0, "#8AB8FF"),
  stat("Bans do fail2ban", "Cada linha 'Ban' do fail2ban: 5 falhas em 10 minutos dão 1 hora de bloqueio.", L, `sum(count_over_time({job="fail2ban"} |= "] Ban " [$__range]))`, 8, 0, "#FF9830"),
  stat("Alertas CrowdSec", "Cenários que dispararam (o balde encheu). Os em simulação também aparecem aqui.", L, `sum(count_over_time({job="crowdsec"} |= " performed " [$__range]))`, 12, 0, "#F2495C"),
  stat("IPs bloqueados", "Decisões ativas na API local, somando as da comunidade (CAPI) e as da própria VPS.", P, `sum(cs_active_decisions)`, 16, 0, "#73BF69"),
  stat("Acessos web", "Pedidos que chegaram ao Caddy (rádio, painel do Zabbix e o que mais estiver atrás dele).", L, `sum(count_over_time({job="caddy"} |= "http.log.access" [$__range]))`, 20, 0, "#B877D9"),

  serie("SSH por hora: varreduras e tentativas de login", "Cada barra é uma hora. Varredura é ruído normal da internet; pico de tentativa de login é ataque direcionado ao SSH.", L, [
    [`sum(count_over_time({job="auth"} |~ ${q(SCAN)} [$__interval]))`, "Varreduras"],
    [`sum(count_over_time({job="auth"} |~ ${q(LOGIN)} !~ \`$admin\` [$__interval]))`, "Tentativas de login"],
  ], 0, 4, 24, 8, { intervalo: "1h", barras: true, cores: [cor("Varreduras", "#8AB8FF"), cor("Tentativas de login", "#F2CC0C")] }),

  tabela("IPs que mais tentaram login", "Os 10 IPs com mais tentativas de login no período.", `topk(10, sum by (ip) (count_over_time({job="auth"} |~ ${q(LOGIN)} !~ \`$admin\` | regexp ${q(String.raw`(from|user \S+) (?P<ip>\d+\.\d+\.\d+\.\d+) port`)} | ip != "" [$__range])))`, "ip", "IP", 0, 12, 8, 9),
  tabela("Usuários mais testados", "Os nomes que os atacantes tentaram. Usuário que existe na VPS (como o seu usuário de administração) aqui pede atenção.", `topk(10, sum by (usuario) (count_over_time({job="auth"} | regexp ${q(SSHD + String.raw`Invalid user (?P<usuario>\S*) from`)} | usuario != "" [$__range])))`, "usuario", "Usuário", 8, 12, 8, 9),
  tabela("IPs que mais fizeram varredura", "Os 10 IPs que mais bateram na porta 22 sem tentar login.", `topk(10, sum by (ip) (count_over_time({job="auth"} | regexp ${q(SSHD + String.raw`(banner exchange: Connection from|Connection closed by|Connection reset by) (?P<ip>\d+\.\d+\.\d+\.\d+) port`)} | ip != "" [$__range])))`, "ip", "IP", 16, 12, 8, 9),

  serie("Respostas dos sites por código", "Pedidos ao Caddy por hora, separados pelo código de resposta: 2xx deu certo, 3xx redirecionou, 4xx não achou ou foi negado, 5xx erro do servidor.", L, [
    [`sum by (status) (count_over_time({job="caddy"} |= "http.log.access" | json status="status" [$__interval]))`, "{{status}}"],
  ], 0, 21, 12, 9, { intervalo: "1h", barras: true, empilhar: true }),
  tabela("Páginas inexistentes mais procuradas (404)", "Robôs procurando falhas conhecidas: /wp-login.php, /.env, /phpmyadmin e parecidos.", `topk(10, sum by (uri) (count_over_time({job="caddy"} |= "http.log.access" | json status="status", uri="request.uri" | status="404" [$__range])))`, "uri", "Página", 12, 21, 12, 9),

  barras("Decisões ativas por motivo", "O que a lista da comunidade bloqueia, por tipo de ataque.", P, `sum by (reason) (cs_active_decisions)`, "reason", 0, 30, 12, 8),
  serie("Linhas lidas pelo CrowdSec por fonte", "Linhas por segundo que o CrowdSec leu de cada log. Uma fonte zerada por muito tempo é sinal de problema na coleta.", P, [
    [`sum by (source) (rate(cs_filesource_hits_total[5m]))`, "{{source}}"],
    [`sum by (source) (rate(cs_dockersource_hits_total[5m]))`, "{{source}}"],
  ], 12, 30, 12, 8),

  logs("Logins aceitos no SSH", "Todo login aceito precisa ser seu. Um IP desconhecido aqui é incidente: trate na hora.", `{job="auth"} |~ ${q(ACEITO)}`, 0, 38, 8, 9),
  logs("Alertas do CrowdSec", "As linhas em que um cenário disparou, com o IP e o cenário.", `{job="crowdsec"} |= " performed "`, 8, 38, 8, 9),
  logs("Banimentos do fail2ban", "Quem foi banido e quando o banimento venceu.", `{job="fail2ban"} |~ "] (Ban|Unban) "`, 16, 38, 8, 9),

  logs("Busca nos logs", "Escolha a fonte e escreva o que procurar no campo Buscar (aceita expressão regular). Vazio mostra tudo.", `{job="$fonte"} |~ "(?i)$busca"`, 0, 47, 24, 12),
];

const painel = {
  uid: "soc-vps",
  title: "SOC da VPS: ataques e defesa",
  description: "Ataques ao SSH e aos sites, decisões do CrowdSec e do fail2ban. Gerado por scripts/gerar_paineis.cjs.",
  tags: ["soc", "crowdsec", "ssh", "caddy"],
  timezone: "America/Sao_Paulo",
  editable: true,
  graphTooltip: 1,
  schemaVersion: 41,
  time: { from: "now-7d", to: "now" },
  refresh: "1m",
  annotations: { list: [] },
  templating: {
    list: [
      { type: "custom", name: "fonte", label: "Fonte", query: "auth,caddy,fail2ban,crowdsec", current: { text: "auth", value: "auth" }, options: [], multi: false, includeAll: false },
      // Faixa da administração (troque pela sua): sai das contas de ataque.
      // 203.0.113.0/24 é a faixa reservada para documentação.
      { type: "constant", name: "admin", hide: 2, query: String.raw`203\.0\.113\.` },
      { type: "textbox", name: "busca", label: "Buscar", query: "", current: { text: "", value: "" } },
    ],
  },
  panels: paineis,
};

fs.writeFileSync(path.join(base, "soc", "soc-vps.json"), JSON.stringify(painel, null, 2));

// Versão para print (post, README): os mesmos quadros de cima, sem os de log e
// sem a lista de páginas 404 (que mostra endereços dos sites), com o último
// número dos IPs trocado por "x". Abra com &kiosk para sair sem os menus.
const MASCARA = [{ type: "regex", options: { pattern: String.raw`^(\d+\.\d+\.\d+)\.\d+$`, result: { text: "$1.x", index: 0 } } }];
const publicos = JSON.parse(JSON.stringify(paineis))
  .filter((p) => p.gridPos.y < 30 && p.type !== "logs" && !p.title.includes("(404)"))
  .concat(JSON.parse(JSON.stringify(paineis.filter((p) => p.title === "Decisões ativas por motivo"))));
for (const p of publicos) {
  if (p.title === "Decisões ativas por motivo") p.gridPos = { h: 9, w: 12, x: 12, y: 21 };
  if (p.type === "table" && p.title.startsWith("IPs ")) {
    p.fieldConfig.overrides.push({ matcher: { id: "byName", options: "IP" }, properties: [{ id: "mappings", value: MASCARA }] });
  }
}
const publico = {
  ...painel,
  uid: "soc-vps-publico",
  title: "SOC da VPS: versão para print",
  description: "Os quadros principais do SOC da VPS, com os IPs mascarados, para capturas de tela públicas. Gerado por scripts/gerar_paineis.cjs.",
  tags: [...painel.tags, "publico"],
  refresh: "",
  templating: { list: painel.templating.list.filter((v) => v.name === "admin") },
  panels: publicos,
};
fs.writeFileSync(path.join(base, "soc", "soc-vps-publico.json"), JSON.stringify(publico, null, 2));

// Painéis oficiais do CrowdSec (dashboards_v5 do GitHub): troca a fonte de dados
// do modelo de importação (${DS_PROMETHEUS}) pela deste Grafana.
const origem = process.argv[2];
if (origem) {
  for (const f of fs.readdirSync(origem).filter((n) => n.endsWith(".json"))) {
    let s = fs.readFileSync(path.join(origem, f), "utf8");
    s = s.split('"datasource": "${DS_PROMETHEUS}"').join('"datasource": {"type": "prometheus", "uid": "prometheus"}');
    s = s.split("${DS_PROMETHEUS}").join("prometheus").split("IH0jqv6nz").join("prometheus");
    const j = JSON.parse(s);
    delete j.__inputs;
    delete j.__requires;
    j.id = null;
    const nome = f.toLowerCase().replace(/\s+/g, "-");
    fs.writeFileSync(path.join(base, "crowdsec", nome), JSON.stringify(j, null, 2));
  }
}
console.log(`painel soc-vps com ${paineis.length} quadros e versão para print com ${publicos.length}`);
