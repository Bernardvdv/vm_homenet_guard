/* VM HomeNet Guard card: map + list of devices on the LAN. No external dependencies. ASCII only. */
const MATCHED_BY = {
  mac: "same MAC", identifier: "MAC in device id", bluetooth: "Bluetooth MAC",
  local_id: "LAN device id", ip: "same IP",
};
const RISK_COLOR = {
  ok: "var(--success-color, #43a047)",
  low: "var(--info-color, #039be5)",
  medium: "var(--warning-color, #fb8c00)",
  high: "var(--error-color, #e53935)",
};
const RISK_RANK = { ok: 0, low: 1, medium: 2, high: 3 };
const LINKS = { wired: "Wired / other", g5: "Wi-Fi 5 GHz", g24: "Wi-Fi 2.4 GHz", g6: "Wi-Fi 6 GHz", scan: "Scan only" };
const DOT = "\u00b7";
const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

function linkOf(d) {
  const band = String(d.band || "").toLowerCase();
  if (band) {
    if (band.includes("6g") || band.startsWith("6")) return "g6";
    if (band.includes("5")) return "g5";
    return "g24";
  }
  return d.connected || !d.scanned ? "wired" : "scan";
}

function ago(iso) {
  if (!iso) return "never";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 90) return "just now";
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 129600) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}

const FILTERS = {
  untrusted: ["Untrusted", (d) => !d.trusted],
  risky: ["Risky", (d) => RISK_RANK[d.risk] >= 2],
  weak: ["Weak Wi-Fi", (d) => d.weak_signal],
  watched: ["Watched", (d) => d.watch],
};

class HomeNetGuardCard extends HTMLElement {
  static getStubConfig() {
    return { title: "Network", height: 600 };
  }

  setConfig(config) {
    this._config = { height: 600, show_offline: false, refresh: 30, view: "overview", group_by: "type", wallboard: false, ...config };
    if (this._config.wallboard) this._config.view = "overview";
    this._hist = new Map();
    this._pulse = new Map();
    this._range = 24;
    this._open = new Set();
    this._showOffline = !!this._config.show_offline;
    this._tab = this._config.view;
    this._groupBy = this._config.group_by;
    this._filter = "";
    this._chips = new Set();
    this._sort = { key: "risk", dir: -1 };
    this._view = { x: 0, y: 0, k: 1 };
    this._nodes = new Map();
    if (!this.shadowRoot) this._build();
  }

  set hass(hass) {
    const first = !this._hass;
    this._hass = hass;
    if (first) {
      this._load();
      this._timer = setInterval(() => this._load(), this._config.refresh * 1000);
    }
  }

  disconnectedCallback() {
    clearInterval(this._timer);
    cancelAnimationFrame(this._raf);
    this._hass = null;
  }

  getCardSize() {
    return Math.ceil(this._config.height / 50) + 2;
  }

  _build() {
    const root = this.attachShadow({ mode: "open" });
    root.innerHTML = `
      <style>
        ha-card { overflow: hidden; display:block; color: var(--primary-text-color); background: var(--ha-card-background, var(--card-background-color)); }
        .head { display:flex; flex-wrap:wrap; gap:8px; align-items:center; padding:12px 16px 4px; }
        .title { font-size:1.2em; font-weight:500; margin-right:auto; }
        .stats { font-size:.85em; color:var(--secondary-text-color); }
        .stats b { color:var(--primary-text-color); }
        .bar { display:flex; flex-wrap:wrap; gap:6px; align-items:center; padding:4px 16px 8px; }
        .seg { display:inline-flex; border:1px solid var(--divider-color); border-radius:8px; overflow:hidden; }
        .seg button { border-radius:0; background:transparent; color:var(--primary-text-color); padding:4px 10px; }
        .seg button.on { background:var(--primary-color); color:var(--text-primary-color,#fff); }
        .chip { cursor:pointer; padding:3px 10px; border-radius:14px; font-size:.82em; border:1px solid var(--divider-color);
          background:transparent; color:var(--primary-text-color); }
        .chip.on { background:var(--primary-color); color:var(--text-primary-color,#fff); border-color:transparent; }
        .chip .n { opacity:.7; margin-left:4px; }
        input[type=search] { flex:1 1 140px; min-width:120px; padding:5px 8px; border-radius:6px;
          border:1px solid var(--divider-color); background:var(--card-background-color); color:var(--primary-text-color); }
        label { font-size:.85em; display:inline-flex; align-items:center; gap:4px; }
        button { cursor:pointer; border:0; border-radius:6px; padding:6px 10px; font:inherit; font-size:.85em;
          background:var(--primary-color); color:var(--text-primary-color,#fff); }
        button.sec { background:var(--secondary-background-color); color:var(--primary-text-color); }
        button:disabled { opacity:.5; cursor:default; }
        .scanmsg { font-size:.8em; color:var(--secondary-text-color); }
        .scanmsg.err { color:var(--error-color); }
        .wrap { position:relative; }
        svg { width:100%; display:block; touch-action:none; cursor:grab; }
        svg text { font-size:10px; fill:var(--primary-text-color); pointer-events:none; }
        .link { stroke:var(--divider-color); }
        .node circle.dot { stroke:var(--card-background-color); stroke-width:1.5; cursor:pointer; }
        .node circle.ring { fill:none; stroke:var(--warning-color,#fb8c00); stroke-width:2; stroke-dasharray:3 2; }
        .node.offline circle.dot { fill:var(--card-background-color) !important; stroke:var(--disabled-text-color); stroke-dasharray:2 2; }
        .node.offline ha-icon { color:var(--disabled-text-color); }
        .node.dim { opacity:.12; }
        .node foreignObject { pointer-events:none; overflow:visible; }
        .node ha-icon { color:#fff; display:block; }
        .group circle { fill:var(--secondary-background-color); stroke:var(--divider-color); }
        .group text, .hub text { font-weight:600; font-size:11px; }
        .hub circle { fill:var(--primary-color); }
        .list { max-height:var(--h); overflow:auto; }
        table.t { width:100%; border-collapse:collapse; font-size:.85em; }
        table.t th { position:sticky; top:0; background:var(--card-background-color); text-align:left; padding:6px 8px;
          cursor:pointer; border-bottom:1px solid var(--divider-color); white-space:nowrap; }
        table.t td { padding:5px 8px; border-bottom:1px solid var(--divider-color); white-space:nowrap; }
        table.t tr { cursor:pointer; }
        table.t tr:hover td { background:var(--secondary-background-color); }
        table.t tr.off td { color:var(--disabled-text-color); }
        .lvl { display:inline-block; min-width:52px; text-align:center; border-radius:10px; color:#fff; font-size:.75em; padding:1px 6px; }
        .tag { display:inline-block; font-size:.72em; padding:0 6px; border-radius:8px; background:var(--secondary-background-color); margin-left:4px; }
        .tag.warn { background:var(--warning-color,#fb8c00); color:#fff; }
        .panel { position:absolute; top:8px; right:8px; width:min(340px, 80%); max-height:calc(100% - 16px); overflow:auto;
          background:var(--card-background-color); border:1px solid var(--divider-color); border-radius:8px;
          box-shadow:var(--ha-card-box-shadow, 0 2px 6px rgba(0,0,0,.2)); padding:12px; font-size:.9em; display:none; z-index:2; }
        .panel.open { display:block; }
        .panel h3 { margin:0 24px 4px 0; font-size:1.05em; }
        .panel .x { position:absolute; top:6px; right:10px; cursor:pointer; font-size:1.2em; }
        .panel table { border-collapse:collapse; width:100%; margin:6px 0; }
        .panel td { padding:2px 4px; vertical-align:top; }
        .panel td:first-child { color:var(--secondary-text-color); white-space:nowrap; }
        .panel .ack { opacity:.5; text-decoration:line-through; }
        .edit { display:grid; grid-template-columns:auto 1fr; gap:6px 8px; align-items:center; margin:8px 0; }
        .edit input[type=text], .edit select, .edit input[type=number] { padding:4px 6px; border-radius:6px; border:1px solid var(--divider-color);
          background:var(--card-background-color); color:var(--primary-text-color); font:inherit; }
        .btns { display:flex; gap:8px; flex-wrap:wrap; margin-top:8px; }
        .err { padding:16px; color:var(--error-color); }
        @keyframes pulse { 0% { r: 8; opacity: .9; } 100% { r: 34; opacity: 0; } }
        @keyframes glow { 0%,100% { opacity: .35; } 50% { opacity: 1; } }
        .node circle.pulse { fill:none; stroke:var(--primary-color); stroke-width:3; animation:pulse 1.6s ease-out 3; }
        .node.offline circle.pulse { stroke:var(--disabled-text-color); }
        .node circle.ring { animation: glow 2.4s ease-in-out infinite; }
        .ov { display:grid; grid-template-columns: minmax(220px, 300px) 1fr; gap:16px; padding:8px 16px 16px; }
        @media (max-width: 760px) { .ov { grid-template-columns: 1fr; } }
        .score { display:flex; flex-direction:column; align-items:center; gap:8px; }
        .score svg { width:180px; height:180px; cursor:default; }
        .score .num { font-size:44px; font-weight:600; fill:var(--primary-text-color); }
        .score .lbl { font-size:13px; fill:var(--secondary-text-color); }
        .tiles { display:grid; grid-template-columns:repeat(3, 1fr); gap:8px; width:100%; }
        .tile { background:var(--secondary-background-color); border-radius:10px; padding:8px; text-align:center; cursor:pointer; }
        .tile b { display:block; font-size:1.4em; }
        .tile span { font-size:.75em; color:var(--secondary-text-color); }
        .sect { font-weight:600; margin:4px 0 6px; display:flex; justify-content:space-between; align-items:center; }
        .issues, .activity { max-height:calc(var(--h) - 40px); overflow:auto; }
        .issue { border:1px solid var(--divider-color); border-left:4px solid var(--c); border-radius:8px; padding:8px 10px; margin-bottom:6px; }
        .issue .t { font-weight:500; }
        .issue .d { font-size:.8em; color:var(--secondary-text-color); }
        .issue .f { font-size:.85em; margin-top:4px; display:none; }
        .issue.open .f { display:block; }
        .issue .btns { margin-top:6px; }
        .act { display:flex; gap:8px; font-size:.85em; padding:4px 0; border-bottom:1px solid var(--divider-color); }
        .act .w { color:var(--secondary-text-color); white-space:nowrap; min-width:72px; }
        .net { padding:8px 16px 16px; display:grid; grid-template-columns:repeat(auto-fit, minmax(300px, 1fr)); gap:16px; }
        .box { border:1px solid var(--divider-color); border-radius:10px; padding:10px 12px; }
        .kv { display:grid; grid-template-columns:auto 1fr; gap:4px 12px; font-size:.9em; }
        .kv span:nth-child(odd) { color:var(--secondary-text-color); }
        svg.chart { width:100%; height:110px; cursor:default; }
        svg.chart path.l { fill:none; stroke:var(--primary-color); stroke-width:1.6; }
        svg.chart path.a { fill:var(--primary-color); opacity:.12; }
        svg.chart text { font-size:9px; fill:var(--secondary-text-color); }
        .tl { width:100%; height:14px; display:block; border-radius:3px; background:var(--secondary-background-color); cursor:default; }
        .tlsm { width:90px; height:10px; display:inline-block; vertical-align:middle; border-radius:2px; background:var(--secondary-background-color); cursor:default; }
        .rng button { padding:2px 8px; }
        .muted { color:var(--secondary-text-color); font-size:.85em; }
        .dom { display:flex; justify-content:space-between; gap:8px; font-size:.85em; padding:1px 0; font-family:monospace; }
        .dom span:first-child { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
        .dom.blk { color:var(--error-color,#d33); }
        :host([wallboard]) ha-card { background:#0b1220; color:#e6edf3; --primary-text-color:#e6edf3; --secondary-text-color:#8b98a9;
          --secondary-background-color:#151f33; --divider-color:#22304a; --card-background-color:#0b1220; }
        :host([wallboard]) .bar, :host([wallboard]) #chips { display:none !important; }
        :host([wallboard]) .score svg { width:260px; height:260px; }
        :host([wallboard]) .title { font-size:1.6em; }
      </style>
      <ha-card>
        <div class="head">
          <span class="title"></span>
          <span class="stats" id="stats"></span>
        </div>
        <div class="bar">
          <span class="seg" id="tabs"><button data-t="overview">Overview</button><button data-t="map">Map</button><button data-t="list">List</button><button data-t="internet">Internet</button></span>
          <span class="seg" id="group"><button data-g="type">By type</button><button data-g="risk">By risk</button><button data-g="area">By room</button><button data-g="link">By link</button></span>
          <input type="search" placeholder="Search name, IP, vendor, port">
          <label><input type="checkbox" id="off"> offline</label>
          <button id="scan" class="sec">Scan now</button>
          <span class="scanmsg" id="scanmsg"></span>
        </div>
        <div class="bar" id="chips"></div>
        <div class="wrap">
          <svg><g id="vp"><g id="links"></g><g id="nodes"></g></g></svg>
          <div class="list" id="list"></div>
          <div id="overview"></div>
          <div id="internet"></div>
          <div class="panel"><span class="x">&times;</span><div id="detail"></div></div>
        </div>
      </ha-card>`;
    this._svg = root.querySelector("svg");
    this._vp = root.querySelector("#vp");
    this._panel = root.querySelector(".panel");
    root.querySelector(".x").onclick = () => this._select(null);
    const search = root.querySelector("input[type=search]");
    search.oninput = () => {
      this._filter = search.value.trim().toLowerCase();
      this._refreshView(false);
    };
    root.querySelector("#off").onchange = (e) => {
      this._showOffline = e.target.checked;
      this._refreshView(true);
    };
    root.querySelector("#tabs").onclick = (e) => {
      if (!e.target.dataset.t) return;
      this._tab = e.target.dataset.t;
      this._refreshView(true);
    };
    root.querySelector("#group").onclick = (e) => {
      if (!e.target.dataset.g) return;
      this._groupBy = e.target.dataset.g;
      this._refreshView(true);
    };
    root.querySelector("#scan").onclick = async () => {
      await this._hass.callService("vm_homenet_guard", "scan", {});
      setTimeout(() => this._load(), 1500);
    };
    root.querySelector("#chips").onclick = (e) => {
      const c = e.target.closest(".chip");
      if (!c) return;
      if (c.dataset.f === "trustall") return this._trustAll();
      this._chips.has(c.dataset.f) ? this._chips.delete(c.dataset.f) : this._chips.add(c.dataset.f);
      this._refreshView(true);
    };
    this._wirePanZoom();
  }

  async _load() {
    if (!this._hass) return;
    try {
      const msg = { type: "vm_homenet_guard/devices" };
      if (this._config.entry_id) msg.entry_id = this._config.entry_id;
      const data = await this._hass.callWS(msg);
      if (this._data) {
        const prev = new Map(this._data.devices.map((d) => [d.mac, d.connected]));
        for (const d of data.devices) if (prev.has(d.mac) ? prev.get(d.mac) !== d.connected : true) this._pulse.set(d.mac, Date.now());
      }
      const changed = JSON.stringify(data.devices.map((d) => [d.mac, d.connected, d.risk, d.type, d.name, d.trusted])) !==
        JSON.stringify((this._data?.devices || []).map((d) => [d.mac, d.connected, d.risk, d.type, d.name, d.trusted]));
      this._data = data;
      this._error = null;
      this._refreshView(changed);
    } catch (e) {
      this._error = e.message || String(e);
      this._refreshView(false);
    }
  }

  _matches(d) {
    if (!this._showOffline && !d.connected && !this._chips.has("watched")) return false;
    for (const f of this._chips) if (FILTERS[f] && !FILTERS[f][1](d)) return false;
    return true;
  }

  _searchHit(d) {
    const q = this._filter;
    if (!q) return true;
    return [d.name, d.ip, d.mac, d.vendor, d.model, d.manufacturer, d.hostname, d.risk, d.type, ...(d.ports || []).map((p) => `${p.port} ${p.service || ""}`)]
      .join(" ").toLowerCase().includes(q);
  }

  _refreshView(relayout) {
    const root = this.shadowRoot;
    root.querySelector(".title").textContent = this._config.title || "Network";
    root.querySelector("#off").checked = this._showOffline;
    root.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("on", b.dataset.t === this._tab));
    root.querySelectorAll("#group button").forEach((b) => b.classList.toggle("on", b.dataset.g === this._groupBy));
    root.querySelector("#group").style.display = this._tab === "map" ? "" : "none";
    const browse = this._tab === "map" || this._tab === "list";
    root.querySelector("input[type=search]").style.display = browse ? "" : "none";
    root.querySelector("#off").parentElement.style.display = browse ? "" : "none";
    root.querySelector("#chips").style.display = browse ? "" : "none";
    if (this._config.wallboard) this.setAttribute("wallboard", ""); else this.removeAttribute("wallboard");
    root.querySelector("#tabs").style.display = this._config.wallboard ? "none" : "";
    for (const id of ["overview", "internet"]) {
      const el = root.querySelector(`#${id}`);
      el.style.display = this._tab === id ? "" : "none";
      el.style.setProperty("--h", `${this._config.height}px`);
    }
    const h = this._config.height;
    this._svg.style.display = this._tab === "map" ? "" : "none";
    const list = root.querySelector("#list");
    list.style.display = this._tab === "list" ? "" : "none";
    list.style.setProperty("--h", `${h}px`);
    this._svg.setAttribute("height", h);
    if (this._error) {
      root.querySelector("#stats").textContent = "";
      list.style.display = "";
      list.innerHTML = `<div class="err">${esc(this._error)}</div>`;
      return;
    }
    if (!this._data) return;
    const all = this._data.devices;
    const online = all.filter((d) => d.connected);
    const n = (fn) => online.filter(fn).length;
    root.querySelector("#stats").innerHTML =
      `<b>${online.length}</b> online ${DOT} <b style="color:${RISK_COLOR.high}">${n((d) => d.risk === "high")}</b> high ${DOT} ` +
      `<b style="color:${RISK_COLOR.medium}">${n((d) => d.risk === "medium")}</b> medium ${DOT} <b>${n((d) => !d.trusted)}</b> untrusted`;
    this._renderScan();
    const base = all.filter((d) => this._showOffline || d.connected || this._chips.has("watched"));
    root.querySelector("#chips").innerHTML =
      Object.entries(FILTERS)
        .map(([k, [label, fn]]) => `<span class="chip ${this._chips.has(k) ? "on" : ""}" data-f="${k}">${label}<span class="n">${base.filter(fn).length}</span></span>`)
        .join("") +
      (n((d) => !d.trusted) ? `<span class="chip" data-f="trustall" title="Mark everything online now as trusted">Trust all online</span>` : "");
    if (this._tab === "list") this._renderList();
    else if (this._tab === "overview") this._renderOverview();
    else if (this._tab === "internet") this._renderInternet();
    else if (relayout || !this._nodes.size) this._layout(relayout);
    else { this._applyFilter(); this._draw(); this._tick(); }
    if (this._selected) this._select(this._selected);
  }

  _renderScan() {
    const d = this._data;
    const btn = this.shadowRoot.querySelector("#scan");
    const msg = this.shadowRoot.querySelector("#scanmsg");
    btn.disabled = !!d.scan_running;
    btn.textContent = d.scan_running ? "Scanning..." : "Scan now";
    msg.classList.toggle("err", !!d.scan_error && !d.scan_running);
    if (d.scan_running) msg.textContent = "port scan running (5-15 min)";
    else if (d.scan_error) msg.textContent = `last scan failed: ${d.scan_error.split("\n")[0].slice(0, 80)}`;
    else msg.textContent = `ports scanned ${ago(d.scan_time)}`;
  }

  _renderList() {
    const rows = this._data.devices.filter((d) => this._matches(d) && this._searchHit(d));
    const { key, dir } = this._sort;
    const val = (d) =>
      key === "risk" ? RISK_RANK[d.risk] * 10 + (d.trusted ? 0 : 1)
      : key === "rssi" ? (d.rssi ?? -999)
      : key === "ip" ? (d.ip || "").split(".").map((x) => x.padStart(3, "0")).join(".")
      : key === "ports" ? (d.ports || []).length
      : String(d[key] ?? "").toLowerCase();
    rows.sort((a, b) => (val(a) > val(b) ? dir : val(a) < val(b) ? -dir : 0));
    const cols = [["name", "Name"], ["ip", "IP"], ["type", "Type"], ["vendor", "Maker / model"], ["link", "Link"], ["rssi", "Signal"],
      ["ports", "Ports"], ["risk", "Risk"], ["last_seen", "Last seen"], ["tl", "Last 24 h"]];
    const icon = (d) => `<ha-icon icon="${esc((this._data.types || {})[d.type] || "mdi:help-network")}" style="--mdc-icon-size:16px;margin-right:4px"></ha-icon>`;
    const list = this.shadowRoot.querySelector("#list");
    list.innerHTML = `<table class="t"><thead><tr>${cols
      .map(([k, l]) => `<th data-k="${k}">${l}${key === k ? (dir > 0 ? " ^" : " v") : ""}</th>`).join("")}</tr></thead><tbody>${rows
      .map((d) => `<tr data-mac="${esc(d.mac)}" class="${d.connected ? "" : "off"}">
        <td>${icon(d)}${esc(d.name)}${d.trusted ? "" : '<span class="tag warn">untrusted</span>'}${d.watch ? '<span class="tag">watched</span>' : ""}${d.update?.available ? '<span class="tag warn">update</span>' : ""}</td>
        <td>${esc(d.ip || "")}</td><td>${esc(d.type)}${d.type_guessed ? "?" : ""}</td><td>${esc(d.model ? `${d.manufacturer || d.vendor || ""} ${d.model}`.trim() : d.vendor || "")}</td>
        <td>${esc(LINKS[linkOf(d)])}</td>
        <td style="${d.weak_signal ? "color:var(--warning-color)" : ""}">${d.rssi != null ? `${d.rssi} dBm` : ""}</td>
        <td>${(d.ports || []).map((p) => p.port).join(", ")}</td>
        <td><span class="lvl" style="background:${RISK_COLOR[d.risk]}">${esc(d.risk)}</span></td>
        <td>${d.connected ? "online" : esc(ago(d.last_seen))}</td>
        <td><svg class="tlsm" data-tl="${esc(d.tracker_entity || "")}"></svg></td></tr>`).join("")}</tbody></table>`;
    this._fillTimelines(list, 24);
    list.querySelectorAll("th").forEach((th) => (th.onclick = () => {
      const k = th.dataset.k;
      this._sort = { key: k, dir: this._sort.key === k ? -this._sort.dir : 1 };
      this._renderList();
    }));
    list.querySelectorAll("tr[data-mac]").forEach((tr) => (tr.onclick = () => this._select(tr.dataset.mac)));
  }

  _groupKey(d) {
    if (this._groupBy === "area") return `a:${d.area || "No room set"}`;
    if (this._groupBy === "risk") return `r:${d.risk || "ok"}`;
    if (this._groupBy === "link") return `l:${linkOf(d)}`;
    return `t:${d.type}`;
  }

  _groupLabel(key) {
    const [kind, v] = key.split(":");
    const pretty = { tv: "TV", iot: "IoT", hub: "Smart hubs", other: "Other / unknown" };
    const risk = { high: "High risk", medium: "Medium risk", low: "Low risk", ok: "No findings" };
    if (kind === "a") return key.slice(2);
    if (kind === "r") return risk[v] || v;
    return kind === "t" ? pretty[v] || v.charAt(0).toUpperCase() + v.slice(1) : LINKS[v];
  }

  _layout(reset) {
    const w = this._svg.clientWidth || 800;
    const h = this._config.height;
    const devices = this._data.devices.filter((d) => this._matches(d));
    const prev = this._nodes;
    const nodes = new Map();
    const keep = (id, init) => {
      const p = !reset && prev.get(id);
      const node = p ? Object.assign(p, init, { x: p.x, y: p.y, vx: p.vx, vy: p.vy, fixed: p.fixed }) : init;
      nodes.set(id, node);
      return node;
    };
    keep("hub", { id: "hub", kind: "hub", x: w / 2, y: h / 2, r: 14, fixed: true, label: "Hub" });
    const groups = [...new Set(devices.map((d) => this._groupKey(d)))];
    const ring = Math.min(w, h) * (groups.length > 6 ? 0.32 : 0.22);
    groups.forEach((g, i) => {
      const a = (i / Math.max(groups.length, 1)) * Math.PI * 2;
      keep(`g:${g}`, { id: `g:${g}`, kind: "group", label: this._groupLabel(g), r: 9, x: w / 2 + Math.cos(a) * ring, y: h / 2 + Math.sin(a) * ring });
    });
    for (const d of devices) {
      const g = nodes.get(`g:${this._groupKey(d)}`);
      keep(d.mac, {
        id: d.mac, kind: "device", d, group: g.id, label: d.name,
        r: 8 + Math.min(d.ports?.length || 0, 5),
        x: g.x + (Math.random() - 0.5) * 80, y: g.y + (Math.random() - 0.5) * 80,
      });
    }
    this._nodes = nodes;
    this._links = [];
    for (const node of nodes.values()) {
      if (node.kind === "group") this._links.push({ s: "hub", t: node.id, len: ring * 0.9 });
      if (node.kind === "device") {
        const rssi = node.d.rssi;
        const len = rssi && this._groupBy === "link" ? 45 + Math.min(Math.max(-rssi - 40, 0), 50) * 1.6 : 60;
        this._links.push({ s: node.group, t: node.id, len, rssi: this._groupBy === "link" ? rssi : null });
      }
    }
    this._draw();
    this._simulate(reset || prev.size === 0 ? 400 : 120);
  }

  _draw() {
    const linkG = this.shadowRoot.querySelector("#links");
    const nodeG = this.shadowRoot.querySelector("#nodes");
    const sig = (r) => (r == null ? "" : `style="stroke:${r > -60 ? RISK_COLOR.ok : r > -72 ? "var(--warning-color,#fb8c00)" : RISK_COLOR.high};stroke-width:${r > -60 ? 2.5 : r > -72 ? 1.8 : 1.2};opacity:.7"`);
    linkG.innerHTML = this._links.map((l) => `<line class="link" ${sig(l.rssi)} data-s="${esc(l.s)}" data-t="${esc(l.t)}"></line>`).join("");
    nodeG.innerHTML = "";
    const types = this._data.types || {};
    for (const node of this._nodes.values()) {
      const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
      g.dataset.id = node.id;
      if (node.kind === "device") {
        const d = node.d;
        const r = node.r;
        g.setAttribute("class", `node${d.connected ? "" : " offline"}`);
        const label = RISK_RANK[d.risk] >= 2 || !d.trusted || this._nodes.size < 30;
        const pulsed = Date.now() - (this._pulse.get(d.mac) || 0) < 8000;
        g.innerHTML =
          (pulsed ? `<circle class="pulse" r="${r}"></circle>` : "") +
          (d.trusted ? "" : `<circle class="ring" r="${r + 3}"></circle>`) +
          `<circle class="dot" r="${r}" fill="${RISK_COLOR[d.risk] || RISK_COLOR.ok}"></circle>` +
          `<foreignObject x="${-r * 0.7}" y="${-r * 0.7}" width="${r * 1.4}" height="${r * 1.4}">` +
          `<ha-icon icon="${esc(types[d.type] || "mdi:help-network")}" style="--mdc-icon-size:${Math.round(r * 1.4)}px"></ha-icon></foreignObject>` +
          `<title>${esc(d.name)}\n${esc(d.ip || "")} ${DOT} ${esc(d.vendor || "unknown vendor")}\n${esc(d.type)} ${DOT} risk: ${esc(d.risk)}${d.trusted ? "" : " " + DOT + " untrusted"}</title>` +
          (label ? `<text x="${r + 4}" y="3">${esc(d.name)}</text>` : "");
        g.addEventListener("click", (e) => {
          e.stopPropagation();
          this._select(d.mac);
        });
      } else {
        g.setAttribute("class", node.kind);
        const riskFill = node.id.startsWith("g:r:") ? RISK_COLOR[node.id.slice(4)] : null;
        g.innerHTML = `<circle r="${node.r}"${riskFill ? ` style="fill:${riskFill}"` : ""}></circle><text x="${node.r + 4}" y="4">${esc(node.label)}</text>`;
      }
      this._wireDrag(g, node);
      nodeG.appendChild(g);
    }
    this._applyFilter();
  }

  _simulate(ticks) {
    cancelAnimationFrame(this._raf);
    const nodes = [...this._nodes.values()];
    const byId = this._nodes;
    let left = ticks;
    const step = () => {
      const alpha = Math.max(left / ticks, 0.05);
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          let dx = b.x - a.x, dy = b.y - a.y;
          const d2 = dx * dx + dy * dy || 0.01;
          if (d2 > 90000) continue;
          const f = (1100 * alpha) / d2;
          const dist = Math.sqrt(d2);
          dx /= dist; dy /= dist;
          a.vx = (a.vx || 0) - dx * f; a.vy = (a.vy || 0) - dy * f;
          b.vx = (b.vx || 0) + dx * f; b.vy = (b.vy || 0) + dy * f;
        }
      }
      for (const l of this._links) {
        const s = byId.get(l.s), t = byId.get(l.t);
        if (!s || !t) continue;
        const dx = t.x - s.x, dy = t.y - s.y;
        const dist = Math.sqrt(dx * dx + dy * dy) || 0.01;
        const f = ((dist - l.len) / dist) * 0.08 * alpha;
        s.vx = (s.vx || 0) + dx * f; s.vy = (s.vy || 0) + dy * f;
        t.vx = (t.vx || 0) - dx * f; t.vy = (t.vy || 0) - dy * f;
      }
      for (const node of nodes) {
        if (node.fixed || node.dragging) { node.vx = node.vy = 0; continue; }
        node.vx *= 0.6; node.vy *= 0.6;
        node.x += node.vx; node.y += node.vy;
      }
      this._tick();
      if (--left > 0) this._raf = requestAnimationFrame(step);
    };
    this._raf = requestAnimationFrame(step);
  }

  _tick() {
    const byId = this._nodes;
    for (const el of this.shadowRoot.querySelectorAll("#links line")) {
      const s = byId.get(el.dataset.s), t = byId.get(el.dataset.t);
      if (!s || !t) continue;
      el.setAttribute("x1", s.x); el.setAttribute("y1", s.y);
      el.setAttribute("x2", t.x); el.setAttribute("y2", t.y);
    }
    for (const el of this.shadowRoot.querySelectorAll("#nodes > g")) {
      const node = byId.get(el.dataset.id);
      if (node) el.setAttribute("transform", `translate(${node.x},${node.y})`);
    }
  }

  _applyFilter() {
    for (const el of this.shadowRoot.querySelectorAll("#nodes > g.node")) {
      const d = this._nodes.get(el.dataset.id)?.d;
      if (d) el.classList.toggle("dim", !this._searchHit(d));
    }
  }

  _select(mac) {
    this._selected = mac;
    const d = mac && (this._data?.devices || []).find((x) => x.mac === mac);
    if (!d) {
      this._panel.classList.remove("open");
      return;
    }
    const keepOpen = this._panel.classList.contains("open") && this._panelMac === mac && this.shadowRoot.activeElement;
    if (keepOpen) return; // don't wipe a form the user is typing in
    this._panelMac = mac;
    const row = (k, v) => (v || v === 0 ? `<tr><td>${k}</td><td>${esc(v)}</td></tr>` : "");
    const fmt = (t) => (t ? new Date(t).toLocaleString() : "");
    const findings = (d.findings || [])
      .map((f) => `<div class="${f.acknowledged ? "ack" : ""}"><span class="lvl" style="background:${RISK_COLOR[f.level]}">${esc(f.level)}</span> ${esc(f.label)}</div>`)
      .join("") || "<div>None</div>";
    const portLine = (p) => {
      const pr = p.probe || {};
      const bits = [p.product, pr.http?.title && `"${pr.http.title}"`, pr.http?.server,
        pr.cert && `cert ${pr.cert.subject || "?"}, ${pr.cert.expired ? "EXPIRED" : "expires"} ${String(pr.cert.expires).slice(0, 10)}${pr.cert.self_signed ? ", self-signed" : ""}`,
        pr.socks_noauth && "open SOCKS, no password"].filter(Boolean);
      return `${p.port}/${esc(p.service || "?")}${bits.length ? ` <small>${esc(bits.join(" " + DOT + " "))}</small>` : ""}`;
    };
    const ports = (d.ports || []).map(portLine).join("<br>")
      || (d.scanned ? "None open" : "Not scanned yet");
    const types = Object.keys(this._data.types || {});
    this.shadowRoot.querySelector("#detail").innerHTML = `
      <h3>${esc(d.name)}</h3>
      <span class="lvl" style="background:${RISK_COLOR[d.risk]}">${esc(d.risk)}</span>
      ${d.connected ? "online" : `offline since ${esc(ago(d.offline_since || d.last_seen))}`}
      ${d.ha_device_name ? ` ${DOT} in HA as ${esc(d.ha_device_name)}${MATCHED_BY[d.identified_by] ? ` <small>(${MATCHED_BY[d.identified_by]})</small>` : ""}` : ` ${DOT} not in HA`}
      <div class="edit">
        <span>Name</span><input type="text" id="e-name" placeholder="${esc(d.name)}" value="">
        <span>Type</span><select id="e-type"><option value="">auto (${esc(d.type_guessed ? d.type : "guess")})</option>${types
          .map((t) => `<option value="${t}" ${!d.type_guessed && d.type === t ? "selected" : ""}>${t}</option>`).join("")}</select>
        <span>Trusted</span><label><input type="checkbox" id="e-trusted" ${d.trusted ? "checked" : ""}> I know this device</label>
        <span>Watch</span><label><input type="checkbox" id="e-watch" ${d.watch ? "checked" : ""}> alert if offline for
          <input type="number" id="e-min" min="5" max="1440" value="${d.watch_minutes || 10}" style="width:56px"> min</label>
      </div>
      <div class="btns"><button id="save">Save</button>
        ${d.tracker_entity ? `<button class="sec" id="more">Entity</button>` : ""}
        ${(d.findings || []).some((f) => !f.acknowledged) ? `<button class="sec" id="ack">Accept risks</button>` : ""}
        ${(d.findings || []).some((f) => f.acknowledged) ? `<button class="sec" id="unack">Un-accept</button>` : ""}
        ${d.ip ? `<button class="sec" id="ident" ${d.identifying ? "disabled" : ""}>${d.identifying ? "Identifying... (up to 5 min)" : d.identify ? "Identify again" : "Identify"}</button>` : ""}
        ${d.ip && d.adguard ? `<button class="sec" id="egress" ${d.egressing ? "disabled" : ""}>${d.egressing ? "Loading lookups..." : d.egress ? "Refresh egress" : "Show egress"}</button>` : ""}</div>
      <table>
        ${row("Model", [d.manufacturer, d.model].filter(Boolean).join(" "))}
        ${row("Firmware", d.firmware ? d.firmware + (d.update?.available ? ` (update to ${d.update.latest} available)` : d.update ? " (up to date)" : "") : null)}
        ${row("IP", d.ip)}${row("MAC", d.mac + (d.randomized_mac ? " (private address)" : ""))}${row("Network chip", d.vendor)}
        ${row("Announces", (d.services || []).map((x) => x.replace(/^_/, "")).join(", "))}
        ${row("Hostname", d.hostname)}${row("Link", [LINKS[linkOf(d)], d.ssid].filter(Boolean).join(" " + DOT + " "))}
        ${row("Signal", d.rssi != null ? `${d.rssi} dBm${d.weak_signal ? " (weak)" : ""}` : null)}
        ${row("OS", d.os)}
        ${row("First seen", fmt(d.first_seen))}${row("Last seen", fmt(d.last_seen))}
      </table>
      ${d.identify ? `<div><b>Identify</b> <small>${esc(fmt(d.identify.time))}</small></div>
        <div class="muted">${(d.identify.evidence || []).map(esc).join("<br>") || "Nothing answered beyond the port scan."}</div>
        <div class="muted">All open ports: ${esc((d.identify.ports || []).join(", ") || "none")}</div>` : ""}
      ${d.egress ? `<div><b>Egress (DNS lookups)</b> <small>${esc(fmt(d.egress.time))}</small></div>
        ${d.egress.error ? `<div class="muted">Couldn't reach AdGuard: ${esc(d.egress.error)}</div>`
          : `<div class="muted">${d.egress.unique || 0} domains, ${d.egress.total || 0} lookups, ${d.egress.blocked || 0} blocked</div>
             <div>${(d.egress.domains || []).map((x) => `<div class="dom${x.blocked ? " blk" : ""}"><span>${esc(x.host)}</span><span>${x.count}${x.blocked ? " ⛔" : ""}</span></div>`).join("") || "<span class='muted'>No lookups logged for this device yet.</span>"}</div>`}` : ""}
      <div class="sect"><span>Presence</span><span class="seg rng"><button data-r="24" class="${this._range === 24 ? "on" : ""}">24 h</button><button data-r="168" class="${this._range === 168 ? "on" : ""}">7 d</button></span></div>
      <svg class="tl" data-tl="${esc(d.tracker_entity || "")}"></svg>
      <div class="muted" id="tl-sum"></div>
      <div><b>Findings</b></div>${findings}
      <div style="margin-top:6px"><b>Open ports</b></div><div>${ports}</div>`;
    const $ = (id) => this.shadowRoot.getElementById(id);
    const on = (id, fn) => { const b = $(id); if (b) b.onclick = fn; };
    on("save", async () => {
      const name = $("e-name").value.trim();
      const data = { mac: d.mac, type: $("e-type").value, trusted: $("e-trusted").checked, watch: $("e-watch").checked,
        watch_minutes: Number($("e-min").value) || 10 };
      if (name) data.name = name;
      await this._hass.callService("vm_homenet_guard", "set_device", data);
      this._panelMac = null;
      await this._load();
    });
    on("more", () => this.dispatchEvent(new CustomEvent("hass-more-info", { bubbles: true, composed: true, detail: { entityId: d.tracker_entity } })));
    on("ack", () => this._call("acknowledge", { mac: d.mac }));
    on("unack", () => this._call("unacknowledge", { mac: d.mac }));
    const runAndPoll = async (service, busyKey) => {
      await this._hass.callService("vm_homenet_guard", service, { mac: d.mac });
      const poll = async () => {
        await this._load();
        const cur = (this._data?.devices || []).find((x) => x.mac === d.mac);
        if (this._selected === d.mac) { this._panelMac = null; this._select(d.mac); }
        if (cur?.[busyKey]) setTimeout(poll, cur.identifying ? 5000 : 1500);
      };
      setTimeout(poll, 1000);
    };
    on("ident", () => runAndPoll("identify", "identifying"));
    on("egress", () => runAndPoll("egress", "egressing"));
    this.shadowRoot.querySelectorAll(".rng button").forEach((b) => (b.onclick = () => {
      this._range = Number(b.dataset.r);
      this._panelMac = null;
      this._select(mac);
    }));
    this._fillTimelines(this._panel, this._range, (sum) => {
      const el = this.shadowRoot.getElementById("tl-sum");
      if (el) el.textContent = sum;
    });
    this._panel.classList.add("open");
  }

  async _history(entityIds, hours) {
    const ids = entityIds.filter(Boolean);
    const key = `${hours}:${ids.join(",")}`;
    const hit = this._hist.get(key);
    if (hit && Date.now() - hit.at < 300000) return hit.data;
    const start = new Date(Date.now() - hours * 3600000).toISOString();
    let data = {};
    try {
      data = await this._hass.callWS({
        type: "history/history_during_period", start_time: start, entity_ids: ids,
        minimal_response: true, no_attributes: true, significant_changes_only: false,
      });
    } catch (e) {
      data = {};
    }
    this._hist.set(key, { at: Date.now(), data });
    return data;
  }

  async _fillTimelines(container, hours, onSummary) {
    const els = [...container.querySelectorAll("svg[data-tl]")].filter((e) => e.dataset.tl);
    if (!els.length || !this._hass) return;
    const data = await this._history(els.map((e) => e.dataset.tl), hours);
    const end = Date.now();
    const start = end - hours * 3600000;
    for (const el of els) {
      const rows = data[el.dataset.tl] || [];
      const segs = [];
      rows.forEach((r, i) => {
        const t0 = Math.max(((r.lu ?? r.lc ?? 0) * 1000) || start, start);
        const t1 = i + 1 < rows.length ? (rows[i + 1].lu ?? rows[i + 1].lc) * 1000 : end;
        segs.push([t0, t1, r.s]);
      });
      const w = 1000;
      let on = 0, drops = 0;
      el.setAttribute("viewBox", `0 0 ${w} 10`);
      el.setAttribute("preserveAspectRatio", "none");
      el.innerHTML = segs.map(([a, b, st], i) => {
        if (st === "home") on += b - a;
        if (st !== "home" && i > 0 && segs[i - 1][2] === "home") drops += 1;
        const color = st === "home" ? RISK_COLOR.ok : st === "not_home" ? "var(--disabled-text-color,#bbb)" : "transparent";
        return `<rect x="${((a - start) / (end - start)) * w}" width="${Math.max(((b - a) / (end - start)) * w, 0.5)}" y="0" height="10" fill="${color}"></rect>`;
      }).join("");
      if (onSummary) onSummary(rows.length ? `Online ${Math.round((on / (end - start)) * 100)}% of the last ${hours === 24 ? "24 hours" : "7 days"}, dropped off ${drops} time${drops === 1 ? "" : "s"}` : "No history recorded yet");
    }
  }

  _ring(score, grade) {
    const r = 70, c = 2 * Math.PI * r, frac = Math.max(0, Math.min(1, (score ?? 0) / 100));
    const color = score >= 90 ? RISK_COLOR.ok : score >= 75 ? "#7cb342" : score >= 60 ? RISK_COLOR.medium : RISK_COLOR.high;
    return `<svg viewBox="0 0 180 180"><circle cx="90" cy="90" r="${r}" fill="none" stroke="var(--secondary-background-color)" stroke-width="14"></circle>
      <circle cx="90" cy="90" r="${r}" fill="none" stroke="${color}" stroke-width="14" stroke-linecap="round"
        stroke-dasharray="${c * frac} ${c}" transform="rotate(-90 90 90)" style="transition:stroke-dasharray .8s"></circle>
      <text x="90" y="98" text-anchor="middle" class="num">${score ?? "-"}</text>
      <text x="90" y="122" text-anchor="middle" class="lbl">security score ${DOT} ${esc(grade || "")}</text></svg>`;
  }

  _renderOverview() {
    const d = this._data;
    const el = this.shadowRoot.querySelector("#overview");
    const devs = d.devices;
    const online = devs.filter((x) => x.connected);
    const tile = (n, label, go) => `<div class="tile" data-go="${go}"><b>${n}</b><span>${label}</span></div>`;
    const lvl = { high: RISK_COLOR.high, medium: RISK_COLOR.medium, low: RISK_COLOR.low };
    const issues = d.issues || [];
    const shown = this._config.wallboard ? issues.filter((i) => i.level !== "low").slice(0, 8) : issues;
    const act = (i) => ({
      ack: `<button class="sec" data-a="ack" data-mac="${esc(i.mac)}" data-f="${esc(i.finding)}">Accept risk</button>`,
      trust: `<button class="sec" data-a="trust" data-mac="${esc(i.mac)}">Trust</button>`,
      upnp_off: `<button data-a="upnp">Turn UPnP off</button>`,
    })[i.action] || "";
    el.innerHTML = `<div class="ov">
      <div class="score">${this._ring(d.score, d.grade)}
        <div class="tiles">
          ${tile(online.length, "online", "map")}
          ${tile(online.filter((x) => !x.trusted).length, "untrusted", "untrusted")}
          ${tile(online.filter((x) => x.risk === "high").length, "high risk", "risky")}
          ${tile(online.filter((x) => x.risk === "medium").length, "medium risk", "risky")}
          ${tile(online.filter((x) => x.weak_signal).length, "weak Wi-Fi", "weak")}
          ${tile(devs.filter((x) => x.watch && !x.connected).length, "watched offline", "watched")}
        </div>
        <div class="muted">${d.scan_running ? "Port scan running..." : `Ports scanned ${ago(d.scan_time)}`}</div>
      </div>
      <div style="display:grid;grid-template-rows:auto auto;gap:12px;min-width:0">
        <div><div class="sect"><span>Fix list (${issues.length})</span>${issues.some((i) => i.action === "trust") && !this._config.wallboard ? '<button class="sec" data-a="trustall">Trust all online</button>' : ""}</div>
          <div class="issues">${shown.map((i) => `<div class="issue ${this._open.has(i.id) ? "open" : ""}" style="--c:${lvl[i.level]}" data-id="${esc(i.id)}">
            <div class="t">${esc(i.title)}</div><div class="d">${esc(i.detail || "")}</div>
            <div class="f">${esc(i.fix || "")}</div>
            ${this._config.wallboard ? "" : `<div class="btns">${act(i)}${i.mac ? `<button class="sec" data-a="show" data-mac="${esc(i.mac)}">Show</button>` : ""}<button class="sec" data-a="how">How to fix</button></div>`}
          </div>`).join("") || '<div class="muted">Nothing to fix. Nice.</div>'}</div></div>
        <div><div class="sect"><span>Recent activity</span></div>
          <div class="activity">${(d.log || []).slice(0, this._config.wallboard ? 12 : 40).map((e) => `<div class="act"><span class="w">${esc(ago(e.time))}</span><span>${esc(e.text)}</span></div>`).join("")
            || '<div class="muted">No activity yet. New devices, offline alerts and Hub changes will show here.</div>'}</div></div>
      </div></div>`;
    el.querySelectorAll(".tile").forEach((t) => (t.onclick = () => {
      if (this._config.wallboard) return;
      const go = t.dataset.go;
      this._chips.clear();
      if (FILTERS[go]) this._chips.add(go);
      if (go === "watched") this._showOffline = true;
      this._tab = "list";
      this._refreshView(true);
    }));
    el.querySelectorAll("button[data-a]").forEach((b) => (b.onclick = async (ev) => {
      ev.stopPropagation();
      const a = b.dataset.a;
      if (a === "how") {
        const box = b.closest(".issue");
        box.classList.toggle("open");
        box.classList.contains("open") ? this._open.add(box.dataset.id) : this._open.delete(box.dataset.id);
        return;
      }
      if (a === "ack") return this._call("acknowledge", { mac: b.dataset.mac, finding: b.dataset.f });
      if (a === "trust") return this._call("set_device", { mac: b.dataset.mac, trusted: true });
      if (a === "trustall") return this._trustAll();
      if (a === "upnp") {
        if (!window.confirm("Turn off UPnP on the Hub? Games consoles may report a strict NAT type afterwards.")) return;
        return this._call("set_upnp", { enable: false });
      }
      if (a === "show") {
        this._tab = "map";
        this._showOffline = true;
        this._refreshView(true);
        setTimeout(() => this._select(b.dataset.mac), 50);
      }
    }));
  }

  _chart(rows, unit) {
    const pts = (rows || []).map((r) => [(r.lu ?? r.lc) * 1000, parseFloat(r.s)]).filter((p) => !isNaN(p[1]));
    if (pts.length < 2) return '<div class="muted">Not enough history yet.</div>';
    const w = 600, h = 100, pad = 4;
    const t0 = pts[0][0], t1 = Date.now();
    pts.push([t1, pts[pts.length - 1][1]]);
    const vs = pts.map((p) => p[1]);
    let lo = Math.min(...vs), hi = Math.max(...vs);
    if (hi === lo) { hi += 1; lo -= 1; }
    const X = (t) => pad + ((t - t0) / (t1 - t0)) * (w - 2 * pad);
    const Y = (v) => h - pad - ((v - lo) / (hi - lo)) * (h - 2 * pad - 10);
    let line = "";
    pts.forEach(([t, v], i) => { line += `${i ? "L" : "M"}${X(t).toFixed(1)},${Y(v).toFixed(1)} `; if (i + 1 < pts.length) line += `H${X(pts[i + 1][0]).toFixed(1)} `; });
    const area = `${line} L${X(t1)},${h} L${X(t0)},${h} Z`;
    const fmt = (v) => (Math.abs(v) >= 100 ? Math.round(v) : v.toFixed(1)) + unit;
    return `<div class="muted" style="display:flex;justify-content:space-between"><span>${t0 ? ago(new Date(t0).toISOString()) : ""}</span><span>${fmt(lo)} to ${fmt(hi)}</span></div>
      <svg class="chart" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"><path class="a" d="${area}"></path><path class="l" d="${line}"></path></svg>`;
  }

  async _renderInternet() {
    const d = this._data;
    const hub = d.hub || {};
    const he = d.hub_entities || {};
    const el = this.shadowRoot.querySelector("#internet");
    const states = this._hass.states;
    const speed = Object.keys(states).filter((id) => /^sensor\.speedtest_(download|upload|ping)/.test(id));
    const fwd = (hub.port_forwards || []).map((r) => `${esc(r.protocol)} ${r.external_start_port}${r.external_end_port !== r.external_start_port ? "-" + r.external_end_port : ""} &rarr; ${esc(r.local_address)}${r.enabled ? "" : " (off)"}`);
    const range = this._range;
    el.innerHTML = `<div class="sect" style="padding:0 16px"><span></span><span class="seg rng"><button data-r="24" class="${range === 24 ? "on" : ""}">24 h</button><button data-r="168" class="${range === 168 ? "on" : ""}">7 d</button></span></div>
      <div class="net">
      <div class="box"><div class="sect">Connection</div><div class="kv">
        <span>Hub</span><span>${d.hub_available ? "reachable" : "not answering"}</span>
        <span>Public IP</span><span>${esc(hub.wan_ip || "-")}</span>
        <span>Gateway</span><span>${esc(hub.wan_gateway || "-")}</span>
        <span>DNS</span><span>${esc((hub.dns || []).join(", ") || "-")}</span>
        <span>Firmware</span><span>${esc(hub.firmware || "-")}</span>
        <span>UPnP</span><span>${hub.upnp ? `<b style="color:${RISK_COLOR.medium}">on</b> <button class="sec" id="upnp">Turn off</button>` : "off"}</span>
        <span>DMZ</span><span>${hub.dmz_enabled ? `<b style="color:${RISK_COLOR.high}">on (${esc(hub.dmz_ip)})</b>` : "off"}</span>
        <span>Port forwards</span><span>${fwd.join("<br>") || "none"}</span>
      </div></div>
      <div class="box"><div class="sect">Seen from the internet</div>${(() => {
        const x = d.exposure;
        if (!x) return '<div class="muted">Checking your public IP against Shodan...</div>';
        const ports = x.ports || [], vulns = x.vulns || [];
        return `<div class="kv"><span>Open ports</span><span>${ports.length ? `<b style="color:${RISK_COLOR.medium}">${ports.join(", ")}</b>` : `<b style="color:${RISK_COLOR.ok}">none seen</b>`}</span>
          <span>Known vulns</span><span>${vulns.length ? `<b style="color:${RISK_COLOR.high}">${esc(vulns.slice(0, 6).join(", "))}</b>` : "none"}</span>
          ${(x.hostnames || []).length ? `<span>Names</span><span>${esc(x.hostnames.slice(0, 3).join(", "))}</span>` : ""}
          ${(x.tags || []).length ? `<span>Tags</span><span>${esc(x.tags.join(", "))}</span>` : ""}
          <span>Checked</span><span>${esc(ago(x.time))}</span></div>
          <div class="muted" style="margin-top:6px">From Shodan's scans of ${esc(x.ip)}; they revisit every few days, so a port you just closed can linger.</div>`;
      })()}</div>
      <div class="box"><div class="sect">Measured speed</div>${speed.length
        ? speed.map((id) => `<div class="kv"><span>${esc(states[id].attributes.friendly_name || id)}</span><span>${esc(states[id].state)} ${esc(states[id].attributes.unit_of_measurement || "")}</span></div><div data-ch="${id}" data-u=""></div>`).join("")
        : '<div class="muted">Add the Speedtest.net integration (Settings > Devices & services) to chart real download and upload speeds here. The Hub itself only reports its provisioned speed.</div>'}</div>
      <div class="box"><div class="sect">Downstream SNR (min) <span class="muted">${esc(hub.downstream_snr_min ?? "-")} dB</span></div><div data-ch="${esc(he.downstream_snr_min || "")}" data-u=" dB"></div>
        <div class="muted">Healthy: 35 dB or more.</div></div>
      <div class="box"><div class="sect">Downstream power <span class="muted">${esc(hub.downstream_power_min ?? "-")} to ${esc(hub.downstream_power_max ?? "-")} dBmV</span></div><div data-ch="${esc(he.downstream_power_min || "")}" data-u=" dBmV"></div>
        <div class="muted">Healthy: -6 to +10 dBmV.</div></div>
      <div class="box"><div class="sect">Uncorrected errors <span class="muted">${esc(hub.uncorrected_errors ?? "-")}</span></div><div data-ch="${esc(he.uncorrected_errors || "")}" data-u=""></div>
        <div class="muted">A rising line means packet loss on the cable.</div></div>
      <div class="box"><div class="sect">T3 timeouts <span class="muted">${esc(hub.t3_timeouts ?? "-")}</span></div><div data-ch="${esc(he.t3_timeouts || "")}" data-u=""></div>
        <div class="muted">Each one is a dropped contact with Virgin's network.</div></div>
      <div class="box" style="grid-column:1/-1"><div class="sect">Hub event log</div><div class="activity" style="max-height:260px">
        ${(d.events || []).map((e) => `<div class="act"><span class="w">${esc(ago(e.time))}</span><span class="w">${esc(e.priority || "")}</span><span>${esc(e.message)}</span></div>`).join("") || '<div class="muted">No events.</div>'}
      </div></div></div>`;
    el.querySelectorAll(".rng button").forEach((b) => (b.onclick = () => { this._range = Number(b.dataset.r); this._renderInternet(); }));
    const up = el.querySelector("#upnp");
    if (up) up.onclick = async () => {
      if (!window.confirm("Turn off UPnP on the Hub? Games consoles may report a strict NAT type afterwards.")) return;
      await this._call("set_upnp", { enable: false });
    };
    const charts = [...el.querySelectorAll("[data-ch]")].filter((c) => c.dataset.ch);
    if (!charts.length) return;
    const hist = await this._history(charts.map((c) => c.dataset.ch), range);
    for (const c of charts) c.innerHTML = this._chart(hist[c.dataset.ch], c.dataset.u);
  }

  async _call(service, data) {
    await this._hass.callService("vm_homenet_guard", service, data);
    this._panelMac = null;
    await this._load();
  }

  async _trustAll() {
    const count = this._data.devices.filter((d) => d.connected && !d.trusted).length;
    if (!window.confirm(`Mark all ${count} online devices as trusted? New devices after this will be flagged.`)) return;
    await this._call("trust_all", {});
  }

  _toLocal(ev) {
    const r = this._svg.getBoundingClientRect();
    const v = this._view;
    return { x: (ev.clientX - r.left - v.x) / v.k, y: (ev.clientY - r.top - v.y) / v.k };
  }

  _applyView() {
    const v = this._view;
    this._vp.setAttribute("transform", `translate(${v.x},${v.y}) scale(${v.k})`);
  }

  _wireDrag(el, node) {
    el.addEventListener("pointerdown", (ev) => {
      ev.stopPropagation();
      const start = { x: ev.clientX, y: ev.clientY };
      let moved = false;
      el.setPointerCapture(ev.pointerId);
      const move = (e) => {
        if (!moved && Math.hypot(e.clientX - start.x, e.clientY - start.y) < 4) return;
        moved = true;
        node.dragging = true;
        const p = this._toLocal(e);
        node.x = p.x; node.y = p.y;
        this._tick();
      };
      const up = () => {
        el.removeEventListener("pointermove", move);
        el.removeEventListener("pointerup", up);
        if (moved) { node.dragging = false; node.fixed = node.kind !== "device"; this._simulate(60); }
      };
      el.addEventListener("pointermove", move);
      el.addEventListener("pointerup", up);
    });
  }

  _wirePanZoom() {
    this._svg.addEventListener("wheel", (ev) => {
      ev.preventDefault();
      const r = this._svg.getBoundingClientRect();
      const v = this._view;
      const k = Math.min(Math.max(v.k * (ev.deltaY < 0 ? 1.15 : 1 / 1.15), 0.3), 4);
      const mx = ev.clientX - r.left, my = ev.clientY - r.top;
      v.x = mx - ((mx - v.x) * k) / v.k;
      v.y = my - ((my - v.y) * k) / v.k;
      v.k = k;
      this._applyView();
    }, { passive: false });
    this._svg.addEventListener("pointerdown", (ev) => {
      const start = { x: ev.clientX, y: ev.clientY, vx: this._view.x, vy: this._view.y };
      this._svg.setPointerCapture(ev.pointerId);
      const move = (e) => {
        this._view.x = start.vx + e.clientX - start.x;
        this._view.y = start.vy + e.clientY - start.y;
        this._applyView();
      };
      const up = (e) => {
        this._svg.removeEventListener("pointermove", move);
        this._svg.removeEventListener("pointerup", up);
        if (Math.hypot(e.clientX - start.x, e.clientY - start.y) < 4) this._select(null);
      };
      this._svg.addEventListener("pointermove", move);
      this._svg.addEventListener("pointerup", up);
    });
  }
}

if (!customElements.get("homenet-guard-card")) {
  customElements.define("homenet-guard-card", HomeNetGuardCard);
  window.customCards = window.customCards || [];
  window.customCards.push({
    type: "homenet-guard-card",
    name: "VM HomeNet Guard",
    description: "Security score, network map, device list and line health for Virgin Media Hubs.",
  });
}
