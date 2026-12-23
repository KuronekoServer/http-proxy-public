"use strict";

const byId = id => document.getElementById(id);
const number = new Intl.NumberFormat("ja-JP");
const decimal = new Intl.NumberFormat("ja-JP", {maximumFractionDigits: 1});
const svgNS = "http://www.w3.org/2000/svg";
const routes = ["overview", "sessions", "clients", "bans", "logs", "settings"];
let page = "";
let viewRequest;
let sessionFilter = "";

function node(tag, text, className) {
  const el = document.createElement(tag);
  if (text !== undefined) el.textContent = text;
  if (className) el.className = className;
  return el;
}

function svg(tag, attrs) {
  const el = document.createElementNS(svgNS, tag);
  for (const [name, value] of Object.entries(attrs)) el.setAttribute(name, value);
  return el;
}

function message(text, error = false) {
  const box = byId("message");
  box.textContent = text;
  box.classList.toggle("error", error);
  box.hidden = !text;
}

async function api(path, {method = "GET", data, signal, download = false} = {}) {
  const headers = {};
  if (method !== "GET") headers["X-KProxy-CSRF"] = "1";
  if (data !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, {method, headers, body: JSON.stringify(data), signal, credentials: "same-origin"});
  if (!res.ok) {
    const detail = await res.json().catch(() => ({}));
    throw new Error(detail.error || ("通信に失敗しました（HTTP " + res.status + "）。"));
  }
  if (res.status === 204) return null;
  return download ? res.blob() : res.json();
}

function amount(value) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i++;
  }
  return (i ? decimal : number).format(value) + " " + units[i];
}

function elapsed(seconds) {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor(seconds / 3600) % 24;
  const minutes = Math.floor(seconds / 60) % 60;
  return (days ? days + "日 " : "") + (hours ? hours + "時間 " : "") + minutes + "分 " + Math.floor(seconds % 60) + "秒";
}

function stamp(value) {
  return value ? value.replace("T", " ") : "—";
}

function pairs(id, rows, empty) {
  byId(id).replaceChildren(...(rows.length ? rows : [[empty, "—"]]).map(([label, value]) => {
    const row = node("div");
    row.append(node("dt", label), node("dd", value));
    return row;
  }));
}

function chart(title, data, lines, format, windowEnd) {
  const fig = node("figure", undefined, "chart");
  fig.append(node("h3", title));
  if (data.length === 0) {
    fig.append(node("p", "計測中です。"));
    return fig;
  }
  const graph = svg("svg", {viewBox: "0 0 300 112", role: "img", "aria-label": title + "（過去1時間）"});
  const yMax = Math.max(1, ...data.flatMap(point => lines.map(([key]) => point[key])));
  const start = windowEnd - 3600;
  const x = t => 8 + 284 * Math.max(0, Math.min(1, (t - start) / 3600));
  const y = v => 89 - 66 * v / yMax;
  graph.append(svg("path", {d: "M 8 23 H 292 M 8 89 H 292", class: "axis"}));
  lines.forEach(([key], i) => {
    const points = data.map(point => x(point.t) + "," + y(point[key])).join(" ");
    if (data.length === 1) {
      graph.append(svg("circle", {cx: x(data[0].t), cy: y(data[0][key]), r: 2, class: "line series-" + i}));
    } else {
      graph.append(svg("polyline", {points, class: "line series-" + i}));
    }
  });
  for (const [text, xPos, yPos, anchor] of [[format(yMax), 8, 16, "start"], ["1時間前", 8, 107, "start"], ["現在", 292, 107, "end"]]) {
    const label = svg("text", {x: xPos, y: yPos, "text-anchor": anchor});
    label.textContent = text;
    graph.append(label);
  }
  const last = data.at(-1);
  fig.append(graph, node("figcaption", lines.map(([key, label], i) =>
    (i ? "破線 " : "実線 ") + label + " " + format(last[key])).join(" ／ ")));
  return fig;
}

async function overview(signal) {
  const s = await api("/api/overview", {signal});
  if (signal.aborted) return;
  pairs("metrics", [
    ["稼働時間", elapsed(s.uptime_sec)], ["アクティブ接続", number.format(s.conns_active)],
    ["アクティブセッション", number.format(s.sessions_active)], ["要求累計", number.format(s.requests_total)],
    ["送信累計", amount(s.bytes_up)], ["受信累計", amount(s.bytes_down)], ["拒否累計", number.format(s.denied_total)],
  ]);
  const listeners = ["http", "https", "http3", "socks5", "socks5_tls"];
  pairs("listeners", listeners.map(key => [key, number.format(s.listeners[key] || 0)]));
  pairs("denials", Object.entries(s.denied).sort((a, b) => b[1] - a[1]).map(([reason, count]) => [reason, number.format(count)]), "拒否の記録はありません");
  const now = s.now;
  const points = (s.series || []).filter(point => point.t >= now - 3600);
  byId("charts").replaceChildren(
    chart("アクティブ接続・セッション", points, [["conns", "接続"], ["active", "セッション"]], number.format, now),
    chart("要求・拒否（10秒間隔）", points, [["requests", "要求"], ["denied", "拒否"]], number.format, now),
    chart("通信量（10秒間隔）", points, [["bytes_up", "送信"], ["bytes_down", "受信"]], amount, now),
  );
}

function table(id, label, headings, rows, wide = []) {
  const host = byId(id);
  if (!rows.length) {
    host.replaceChildren(node("p", "該当する記録はありません。"));
    return;
  }
  const wrap = node("div", undefined, "table-scroll");
  wrap.tabIndex = 0;
  wrap.setAttribute("role", "region");
  wrap.setAttribute("aria-label", label);
  const grid = node("table");
  const header = grid.createTHead().insertRow();
  for (const heading of headings) {
    const cell = node("th", heading);
    cell.scope = "col";
    header.append(cell);
  }
  const body = grid.createTBody();
  for (const row of rows) {
    const tr = body.insertRow();
    row.forEach((value, i) => {
      const td = tr.insertCell();
      if (wide.includes(i)) td.className = "long";
      if (value instanceof Node) td.append(value);
      else td.textContent = value ?? "—";
    });
  }
  wrap.append(grid);
  host.replaceChildren(wrap);
}

function action(label, accessibleName, method, path, data, success, confirmation) {
  const button = node("button", label, "danger");
  button.type = "button";
  button.setAttribute("aria-label", accessibleName);
  button.addEventListener("click", () => {
    if (confirmation && !window.confirm(confirmation)) return;
    const actionPage = page;
    run(button, async () => {
      await api(path, {method, data});
      message(success);
      if (page === actionPage && (document.activeElement === button || document.activeElement === document.body)) {
        byId(page + "-title").focus();
      }
      await load();
    });
  });
  return button;
}

async function sessions(signal) {
  const rows = await api("/api/sessions?filter=" + encodeURIComponent(sessionFilter), {signal}) || [];
  if (signal.aborted) return;
  table("sessions-table", "アクティブセッション",
    ["利用者", "受付", "プロトコル", "宛先", "経過時間", "送信", "受信", "操作"],
    rows.map(s => [s.client, s.listener, s.proto, s.target, elapsed(Math.max(0, (Date.now() - Date.parse(s.start)) / 1000)),
      amount(s.up), amount(s.down), action("切断", s.client + " のセッション " + s.id + " を切断", "POST", "/api/sessions/kill",
        {id: s.id}, "切断を要求しました。", s.client + " のセッションを切断しますか？")]), [3]);
}

async function clients(signal) {
  const rows = await api("/api/clients", {signal}) || [];
  if (signal.aborted) return;
  table("clients-table", "上位の利用者",
    ["IP / プレフィックス", "アクティブ接続", "接続累計", "拒否", "違反", "最終通信", "操作"],
    rows.map(c => [c.key, number.format(c.conns), number.format(c.total), number.format(c.denied),
      number.format(c.violations), stamp(c.last_seen),
      action("1時間 BAN", c.key + " を1時間 BAN", "POST", "/api/bans",
        {prefix: c.key, duration_seconds: 3600, reason: "利用者一覧からの手動 BAN"}, c.key + " を1時間 BAN しました。")]));
}

async function bans(signal) {
  const rows = await api("/api/bans", {signal}) || [];
  if (signal.aborted) return;
  table("bans-table", "有効な BAN", ["プレフィックス", "理由", "種別", "追加日時", "期限", "操作"],
    rows.map(b => [b.prefix, b.reason, b.source === "auto" ? "自動" : "手動", stamp(b.created),
      b.expires?.startsWith("0001-") ? "無期限" : stamp(b.expires),
      action("解除", b.prefix + " の BAN を解除", "DELETE", "/api/bans", {prefix: b.prefix}, "BAN を解除しました。")]), [1]);
}

async function run(button, callback) {
  if (button) button.disabled = true;
  message("");
  try {
    await callback();
  } catch (err) {
    message(err.message, true);
  } finally {
    if (button) button.disabled = false;
  }
}

function logFilter() {
  const fields = {};
  for (const [key, value] of new FormData(byId("log-form"))) {
    if (value.trim()) fields[key] = key.endsWith("_port") ? Number(value) : value.trim();
  }
  return fields;
}

function endpoint(ip, port) {
  if (!ip) return "—";
  if (!port) return ip;
  return (ip.includes(":") ? "[" + ip + "]" : ip) + ":" + port;
}

function logTask(button, callback) {
  const controls = [...byId("log-form").querySelectorAll("button"), byId("verify")];
  if (controls.some(control => control.disabled)) return;
  for (const control of controls) control.disabled = true;
  run(button, callback).finally(() => {
    for (const control of controls) control.disabled = false;
  });
}

byId("session-form").addEventListener("submit", event => {
  event.preventDefault();
  sessionFilter = new FormData(event.currentTarget).get("filter");
  load();
});

byId("ban-form").addEventListener("submit", event => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = Object.fromEntries(new FormData(form));
  data.duration_seconds = Number(data.duration_seconds);
  run(event.submitter, async () => {
    await api("/api/bans", {method: "POST", data});
    form.reset();
    message("BAN を追加しました。");
    form.elements.prefix.focus();
    await load();
  });
});

byId("log-form").addEventListener("submit", event => {
  event.preventDefault();
  const filter = logFilter();
  byId("result-count").textContent = "検索中…";
  byId("logs-table").replaceChildren();
  logTask(event.submitter, async () => {
    try {
      const result = await api("/api/logs/search", {method: "POST", data: filter});
      byId("result-count").textContent = result.truncated
        ? "先頭200件を表示しています。条件を絞るか、出力ボタンで全件を取得できます。"
        : number.format(result.records.length) + "件";
      table("logs-table", "ログ検索結果",
        ["開始日時", "終了日時", "利用者", "接続先ホスト", "接続先 IP", "プロキシ発信元", "接続 ID", "結果", "応答"],
        result.records.map(r => [stamp(r.start), stamp(r.time), endpoint(r.client_ip, r.client_port),
          r.dest_host || r.url, endpoint(r.dest_ip, r.dest_port), endpoint(r.out_ip, r.out_port), r.conn_id,
          r.repeat ? r.result + "（" + number.format(r.repeat) + "件）" : r.result, r.status]), [3]);
    } catch (err) {
      byId("result-count").textContent = "";
      throw err;
    }
  });
});

document.querySelectorAll("[data-export]").forEach(button => button.addEventListener("click", () => {
  const form = byId("log-form");
  if (!form.reportValidity()) return;
  const format = button.dataset.export;
  const filter = logFilter();
  logTask(button, async () => {
    const file = await api("/api/logs/export", {method: "POST", data: {format, filter}, download: true});
    const url = URL.createObjectURL(file);
    const link = node("a");
    link.href = url;
    link.download = "kproxy-logs." + (format === "text" ? "txt" : format);
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
    message("ダウンロードを開始しました。");
  });
}));

byId("verify").addEventListener("click", event => {
  const box = byId("verify-result");
  box.hidden = false;
  box.classList.remove("error");
  box.textContent = "検証中…";
  logTask(event.currentTarget, async () => {
    try {
      const r = await api("/api/logs/verify", {method: "POST"});
      const summary = r.ok ? (r.records ? "不整合は見つかりませんでした。" : "検証対象の記録はありません。")
        : number.format(r.problem_count) + "件の不整合が見つかりました。";
      box.textContent = summary + " " + number.format(r.files) + "ファイル、" + number.format(r.records) + "件";
      box.classList.toggle("error", !r.ok);
      if (r.problems.length) {
        const list = node("ul");
        for (const p of r.problems) list.append(node("li", p.file + (p.line ? " 行 " + p.line : "") + " — " + p.message));
        box.append(list);
        if (r.problem_count > r.problems.length) box.append(node("p", "先頭100件を表示しています。全件は CLI で確認できます。"));
      }
    } catch (err) {
      box.hidden = true;
      throw err;
    }
  });
});

const loaders = {
  overview, sessions, clients, bans,
  async logs(signal) {
    const r = await api("/api/logs/timezone", {signal});
    if (!signal.aborted) byId("log-zone").textContent = r.timezone;
  },
  async settings(signal) {
    const r = await api("/api/settings", {signal});
    if (signal.aborted) return;
    byId("version").textContent = r.version;
    byId("configuration").textContent = JSON.stringify(r.config, null, 2);
  },
};

async function load() {
  viewRequest?.abort();
  viewRequest = new AbortController();
  const {signal} = viewRequest;
  try {
    await loaders[page](signal);
  } catch (err) {
    if (!signal.aborted) message(err.message, true);
  }
}

function navigate() {
  const hash = location.hash.slice(1);
  const moveFocus = page !== "";
  page = routes.includes(hash) ? hash : "overview";
  for (const id of routes) {
    byId(id).hidden = id !== page;
    const link = document.querySelector('nav a[href="#' + id + '"]');
    if (id === page) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  if (moveFocus) byId(page + "-title").focus();
  message("");
  load();
}

window.addEventListener("hashchange", navigate);
setInterval(() => {
  if (document.hidden || !byId("auto-refresh").checked) return;
  if (page === "overview" || (["sessions", "clients", "bans"].includes(page) &&
      !byId(page + "-table").contains(document.activeElement) &&
      !byId(page + "-table").querySelector("button:disabled"))) load();
}, 10000);
navigate();
