(function () {
  const state = {
    range: "1h",
    activeTab: "overview",
    selectedService: null,
    overview: null,
    timer: null,
    logs: [],
    logsOldestId: null,
  };

  function fmtBytes(b) {
    if (b == null || isNaN(b)) return "—";
    const u = ["B", "KiB", "MiB", "GiB", "TiB"];
    let v = Number(b);
    let i = 0;
    while (v >= 1024 && i < u.length - 1) {
      v /= 1024;
      i++;
    }
    return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} ${u[i]}`;
  }

  function fmtRate(bps) {
    return fmtBytes(bps) + "/s";
  }

  function fmtUptime(sec) {
    if (!sec) return "—";
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d}д ${h}ч`;
    if (h > 0) return `${h}ч ${m}м`;
    return `${m}м`;
  }

  function fmtAgo(ts) {
    if (!ts) return "никогда";
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - ts);
    if (diff < 60) return `${diff}с назад`;
    if (diff < 3600) return `${Math.floor(diff / 60)}м назад`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}ч назад`;
    return `${Math.floor(diff / 86400)}д назад`;
  }

  function esc(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  async function apiGet(path) {
    const res = await fetch(path, { credentials: "same-origin" });
    if (res.status === 401) {
      showLogin();
      throw new Error("Unauthorized");
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  }

  function showLogin() {
    document.getElementById("login-view").classList.remove("hidden");
    document.getElementById("app-view").classList.add("hidden");
    if (state.timer) clearInterval(state.timer);
  }

  function showApp(email) {
    document.getElementById("login-view").classList.add("hidden");
    document.getElementById("app-view").classList.remove("hidden");
    document.getElementById("user-email").textContent = email;
  }

  function renderHostKpis(ov) {
    const h = ov.snapshot.host;
    const f = ov.disk_forecast || {};
    const grid = document.getElementById("host-kpis");
    if (!h) {
      grid.innerHTML = `<div class="kpi"><div class="kpi-label">Статус</div><div class="kpi-value">Ожидание</div><div class="kpi-sub">Ждём первый снимок от коллектора</div></div>`;
      return;
    }
    const memPct = h.mem_total_b ? (h.mem_used_b / h.mem_total_b) * 100 : 0;
    const rootPct = h.disk_root_total_b ? (h.disk_root_used_b / h.disk_root_total_b) * 100 : 0;
    const dataPct = h.disk_data_total_b ? (h.disk_data_used_b / h.disk_data_total_b) * 100 : 0;
    const barColor = (p) => (p >= 90 ? "var(--red)" : p >= 80 ? "var(--amber)" : "var(--accent)");

    grid.innerHTML = `
      <div class="kpi">
        <div class="kpi-label">CPU хоста</div>
        <div class="kpi-value">${h.cpu_total_pct.toFixed(1)}%</div>
        <div class="kpi-sub">Load: ${h.load1.toFixed(2)} / ${h.load5.toFixed(2)} / ${h.load15.toFixed(2)} · steal ${h.cpu_steal_pct.toFixed(1)}%</div>
        <div class="kpi-bar"><div class="kpi-bar-fill" style="width:${Math.min(100, h.cpu_total_pct)}%;background:${barColor(h.cpu_total_pct)}"></div></div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Оперативная память</div>
        <div class="kpi-value">${fmtBytes(h.mem_used_b)}</div>
        <div class="kpi-sub">из ${fmtBytes(h.mem_total_b)} (${memPct.toFixed(1)}%) · Swap ${fmtBytes(h.swap_used_b)}</div>
        <div class="kpi-bar"><div class="kpi-bar-fill" style="width:${Math.min(100, memPct)}%;background:${barColor(memPct)}"></div></div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Диск /</div>
        <div class="kpi-value">${rootPct.toFixed(1)}%</div>
        <div class="kpi-sub">${fmtBytes(h.disk_root_used_b)} / ${fmtBytes(h.disk_root_total_b)} · inodes ${h.disk_root_inode_pct}%${f.root_days_to_full ? ` · ~${f.root_days_to_full}д` : ""}</div>
        <div class="kpi-bar"><div class="kpi-bar-fill" style="width:${Math.min(100, rootPct)}%;background:${barColor(rootPct)}"></div></div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Диск /mnt/newdisk</div>
        <div class="kpi-value">${dataPct.toFixed(1)}%</div>
        <div class="kpi-sub">${fmtBytes(h.disk_data_used_b)} / ${fmtBytes(h.disk_data_total_b)} · inodes ${h.disk_data_inode_pct}%${f.data_days_to_full ? ` · ~${f.data_days_to_full}д` : ""}</div>
        <div class="kpi-bar"><div class="kpi-bar-fill" style="width:${Math.min(100, dataPct)}%;background:${barColor(dataPct)}"></div></div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Сеть RX / TX</div>
        <div class="kpi-value">${fmtRate(h.net_rx_bps)}</div>
        <div class="kpi-sub">TX ${fmtRate(h.net_tx_bps)} · TCP ${h.tcp_established} est / ${h.tcp_time_wait} tw</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Аптайм хоста</div>
        <div class="kpi-value">${fmtUptime(h.uptime_sec)}</div>
        <div class="kpi-sub">Контейнеров: ${(ov.snapshot.containers || []).length}</div>
      </div>
    `;
  }

  function renderAlertBanner(ov) {
    const banner = document.getElementById("alert-banner");
    const active = ov.active_incidents || [];
    const incBadge = document.getElementById("tab-inc-count");
    incBadge.textContent = String(active.length);
    incBadge.classList.toggle("danger", active.length > 0);
    if (!active.length) {
      banner.classList.add("hidden");
      return;
    }
    banner.classList.remove("hidden");
    banner.innerHTML =
      `<b>Активные предупреждения (${active.length}):</b> ` +
      active.map((a) => `${esc(a.title)} (${esc(a.detail)})`).join(" · ");
  }

  function renderServicesTable() {
    const ov = state.overview;
    if (!ov) return;
    const filter = (document.getElementById("svc-filter").value || "").toLowerCase();
    const sortBy = document.getElementById("svc-sort").value;
    let list = [...(ov.snapshot.containers || [])];
    document.getElementById("tab-svc-count").textContent = String(list.length);

    if (filter) list = list.filter((c) => c.name.toLowerCase().includes(filter));
    list.sort((a, b) => {
      if (sortBy === "cpu") return b.cpu_pct - a.cpu_pct;
      if (sortBy === "name") return a.name.localeCompare(b.name);
      if (sortBy === "restarts") return b.restarts - a.restarts;
      return b.mem_bytes - a.mem_bytes;
    });

    if (!state.selectedService && list.length) {
      state.selectedService = list[0].name;
    }

    const tbody = document.getElementById("services-tbody");
    tbody.innerHTML = list
      .map((c) => {
        const ok = c.state === "running" && c.health !== "unhealthy";
        const cls = ok ? "st-ok" : "st-crit";
        const stText = c.health ? `${c.state} (${c.health})` : c.state;
        const limitTxt = c.mem_limit_bytes > 0 ? ` / ${fmtBytes(c.mem_limit_bytes)}` : "";
        const sel = c.name === state.selectedService ? "selected" : "";
        return `
          <tr class="clickable ${sel}" data-svc="${esc(c.name)}">
            <td><b>${esc(c.name)}</b></td>
            <td><span class="status-pill ${cls}">${esc(stText)}</span></td>
            <td>${c.cpu_pct.toFixed(2)}%</td>
            <td>${fmtBytes(c.mem_bytes)}${limitTxt}</td>
            <td>${c.pids}</td>
            <td>${c.restarts > 0 ? `<span class="status-pill st-warn">${c.restarts}</span>` : "0"}</td>
            <td>${c.oom_kills > 0 ? `<span class="status-pill st-crit">${c.oom_kills}</span>` : "0"}</td>
            <td>${fmtUptime(c.uptime_sec)}</td>
          </tr>
        `;
      })
      .join("");

    tbody.querySelectorAll("tr[data-svc]").forEach((tr) => {
      tr.addEventListener("click", () => {
        state.selectedService = tr.getAttribute("data-svc");
        renderServicesTable();
        loadSelectedServiceHistory();
      });
    });
  }

  async function loadSelectedServiceHistory() {
    if (!state.selectedService) return;
    document.getElementById("selected-svc-name").textContent = state.selectedService;
    document.getElementById("selected-svc-name-mem").textContent = state.selectedService;
    const data = await apiGet(
      `/api/v1/history/containers?range=${encodeURIComponent(state.range)}&name=${encodeURIComponent(state.selectedService)}`
    );
    window.PassiCharts.renderLineChart(
      "chart-svc-cpu",
      null,
      data.points,
      [{ label: "CPU %", color: "#3b82f6", fill: true, get: (p) => p.cpu_pct }],
      { unit: "%", minMaxY: 5 }
    );
    window.PassiCharts.renderLineChart(
      "chart-svc-mem",
      null,
      data.points,
      [{ label: "RAM", color: "#22c55e", fill: true, get: (p) => p.mem_bytes / (1024 * 1024) }],
      { unit: " MiB", minMaxY: 10 }
    );
  }

  function renderDbOverview(ov) {
    const d = ov.snapshot.databases;
    const grid = document.getElementById("db-kpis");
    const bars = document.getElementById("pg-db-bars");
    if (!d) {
      grid.innerHTML = `<div class="kpi"><div class="kpi-label">PostgreSQL / Redis</div><div class="kpi-value">—</div><div class="kpi-sub">Ожидание опроса</div></div>`;
      bars.innerHTML = "";
      return;
    }
    grid.innerHTML = `
      <div class="kpi">
        <div class="kpi-label">PostgreSQL коннекты</div>
        <div class="kpi-value">${d.pg_active + d.pg_idle} / ${d.pg_max_conn}</div>
        <div class="kpi-sub">active: ${d.pg_active} · idle: ${d.pg_idle}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">PostgreSQL Cache Hit</div>
        <div class="kpi-value">${d.pg_cache_hit_pct.toFixed(2)}%</div>
        <div class="kpi-sub">TPS: ${d.pg_tps.toFixed(1)} · deadlocks: ${d.pg_deadlocks}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Общий размер БД</div>
        <div class="kpi-value">${fmtBytes(d.pg_total_bytes)}</div>
        <div class="kpi-sub">${Object.keys(d.pg_db_sizes || {}).length} баз данных</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Redis память</div>
        <div class="kpi-value">${fmtBytes(d.redis_mem_bytes)}</div>
        <div class="kpi-sub">пик ${fmtBytes(d.redis_peak_bytes)} · клиентов ${d.redis_clients}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Redis ключи и Hit %</div>
        <div class="kpi-value">${d.redis_keys}</div>
        <div class="kpi-sub">Hit: ${d.redis_hit_pct.toFixed(1)}% · evicted: ${d.redis_evicted}</div>
      </div>
    `;
    const entries = Object.entries(d.pg_db_sizes || {}).sort((a, b) => b[1] - a[1]);
    const maxS = Math.max(1, ...entries.map((e) => e[1]));
    bars.innerHTML = entries
      .map(
        ([name, sz]) => `
        <div class="bar-row">
          <div><b>${esc(name)}</b></div>
          <div class="bar-track"><div class="bar-fill" style="width:${Math.max(2, (sz / maxS) * 100)}%"></div></div>
          <div style="text-align:right">${fmtBytes(sz)}</div>
        </div>`
      )
      .join("");
  }

  function renderHaproxy(ov) {
    const tbody = document.getElementById("haproxy-tbody");
    const rows = ov.snapshot.haproxy_backends || [];
    tbody.innerHTML = rows.length
      ? rows
          .map((b) => {
            const cls = b.status === "UP" ? "st-ok" : b.status === "DOWN" ? "st-crit" : "st-muted";
            return `<tr>
              <td><b>${esc(b.name)}</b></td>
              <td><span class="status-pill ${cls}">${esc(b.status)}</span></td>
              <td>${b.scur}</td>
              <td>${b.rtime_ms} ms</td>
              <td>${b.hrsp_2xx}</td>
              <td>${b.hrsp_4xx}</td>
              <td>${b.hrsp_5xx}</td>
            </tr>`;
          })
          .join("")
      : `<tr><td colspan="7" class="muted">Нет данных от HAProxy stats</td></tr>`;
  }

  function renderSecurityOverview(ov) {
    const pull = ov.snapshot.infra_pull || {};
    const failed = ov.snapshot.failed_systemd_units || [];
    const wg = ov.snapshot.wireguard || [];
    const sec = ov.snapshot.security || {};
    const osu = ov.snapshot.os_updates || null;
    const commitShort = pull.commit ? pull.commit.slice(0, 8) : "—";
    const pullOk = !pull.failed;
    const osBadge = osu
      ? osu.reboot_required
        ? `<span class="status-pill st-warn">Ребут в 03:30 UTC</span>`
        : `<span class="status-pill st-ok">ОС актуальна</span>`
      : `<span class="status-pill st-muted">—</span>`;
    const osSub = osu
      ? `Ядро ${esc(osu.kernel)} · обновлений: ${osu.pending_updates} (sec: ${osu.security_updates})`
      : "Ожидание данных ОС";

    document.getElementById("sec-kpis").innerHTML = `
      <div class="kpi">
        <div class="kpi-label">Обновления ОС</div>
        <div class="kpi-value" style="font-size:16px;margin:8px 0">${osBadge}</div>
        <div class="kpi-sub">${osSub}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">passi-infra-pull</div>
        <div class="kpi-value">${esc(commitShort)}</div>
        <div class="kpi-sub">${pullOk ? "OK" : "СБОЙ"} · ${pull.updated_at ? new Date(pull.updated_at).toLocaleString("ru-RU") : "—"}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Failed systemd units</div>
        <div class="kpi-value">${failed.length}</div>
        <div class="kpi-sub">${failed.length ? esc(failed.join(", ")) : "Все юниты в норме"}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">WireGuard пиры</div>
        <div class="kpi-value">${sec.wg_active_peers ?? 0} / ${sec.wg_total_peers ?? wg.length}</div>
        <div class="kpi-sub">RX ${fmtBytes(sec.wg_rx_total_b || 0)} · TX ${fmtBytes(sec.wg_tx_total_b || 0)}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">SSH ошибки (интервал)</div>
        <div class="kpi-value">${sec.ssh_failed_delta ?? 0}</div>
        <div class="kpi-sub">HTTP 4xx: ${sec.http_4xx_delta ?? 0} · 5xx: ${sec.http_5xx_delta ?? 0}</div>
      </div>
    `;

    const wgBody = document.getElementById("wg-tbody");
    wgBody.innerHTML = wg.length
      ? wg
          .map(
            (p) => `<tr>
              <td>${esc(p.interface)}</td>
              <td><code>${esc(p.peer_prefix)}</code></td>
              <td>${esc(p.allowed_ips)}</td>
              <td>${fmtAgo(p.latest_handshake)}</td>
              <td>${fmtBytes(p.rx_bytes)} / ${fmtBytes(p.tx_bytes)}</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="5" class="muted">Нет WireGuard пиров</td></tr>`;
  }

  async function refreshAll() {
    const ov = await apiGet("/api/v1/overview");
    state.overview = ov;
    document.getElementById("last-updated").textContent = ov.snapshot.updated_at
      ? "обновлено " + fmtAgo(ov.snapshot.updated_at)
      : "нет данных";

    renderAlertBanner(ov);
    renderHostKpis(ov);
    renderServicesTable();
    renderDbOverview(ov);
    renderHaproxy(ov);
    renderSecurityOverview(ov);

    const [hostH, dbH, secH, auditData, incData] = await Promise.all([
      apiGet(`/api/v1/history/host?range=${encodeURIComponent(state.range)}`),
      apiGet(`/api/v1/history/databases?range=${encodeURIComponent(state.range)}`),
      apiGet(`/api/v1/history/security?range=${encodeURIComponent(state.range)}`),
      apiGet("/api/v1/audit"),
      apiGet("/api/v1/incidents"),
    ]);

    window.PassiCharts.renderLineChart(
      "chart-cpu",
      "legend-cpu",
      hostH.points,
      [
        { label: "Total", color: "#3b82f6", fill: true, get: (p) => p.cpu_total_pct },
        { label: "User", color: "#22c55e", get: (p) => p.cpu_user_pct },
        { label: "Sys", color: "#f59e0b", get: (p) => p.cpu_sys_pct },
        { label: "IOwait", color: "#a855f7", get: (p) => p.cpu_iowait_pct },
        { label: "Steal", color: "#ef4444", get: (p) => p.cpu_steal_pct },
      ],
      { unit: "%", minMaxY: 20 }
    );

    window.PassiCharts.renderLineChart(
      "chart-mem",
      "legend-mem",
      hostH.points,
      [
        { label: "RAM Used", color: "#06b6d4", fill: true, get: (p) => p.mem_used_b / (1024 * 1024) },
        { label: "Swap Used", color: "#f59e0b", get: (p) => p.swap_used_b / (1024 * 1024) },
      ],
      { unit: " MiB", minMaxY: 512 }
    );

    window.PassiCharts.renderLineChart(
      "chart-diskio",
      "legend-diskio",
      hostH.points,
      [
        { label: "Read", color: "#22c55e", fill: true, get: (p) => p.disk_read_bps / 1024 },
        { label: "Write", color: "#f59e0b", get: (p) => p.disk_write_bps / 1024 },
      ],
      { unit: " KB/s", minMaxY: 10 }
    );

    window.PassiCharts.renderLineChart(
      "chart-net",
      "legend-net",
      hostH.points,
      [
        { label: "RX", color: "#3b82f6", fill: true, get: (p) => p.net_rx_bps / 1024 },
        { label: "TX", color: "#a855f7", get: (p) => p.net_tx_bps / 1024 },
      ],
      { unit: " KB/s", minMaxY: 10 }
    );

    window.PassiCharts.renderLineChart(
      "chart-tcp",
      "legend-tcp",
      hostH.points,
      [
        { label: "ESTABLISHED", color: "#22c55e", fill: true, get: (p) => p.tcp_established },
        { label: "TIME_WAIT", color: "#f59e0b", get: (p) => p.tcp_time_wait },
      ],
      { minMaxY: 10 }
    );

    window.PassiCharts.renderLineChart(
      "chart-pg-conn",
      "legend-pg-conn",
      dbH.points,
      [
        { label: "Active", color: "#22c55e", fill: true, get: (p) => p.pg_active },
        { label: "Idle", color: "#3b82f6", get: (p) => p.pg_idle },
      ],
      { minMaxY: 10 }
    );

    window.PassiCharts.renderLineChart(
      "chart-redis",
      "legend-redis",
      dbH.points,
      [
        { label: "RAM (MiB)", color: "#a855f7", fill: true, get: (p) => p.redis_mem_bytes / (1024 * 1024) },
        { label: "Hit %", color: "#22c55e", get: (p) => p.redis_hit_pct },
      ],
      { minMaxY: 10 }
    );

    window.PassiCharts.renderLineChart(
      "chart-http",
      "legend-http",
      secH.points,
      [
        { label: "2xx", color: "#22c55e", fill: true, get: (p) => p.http_2xx_delta },
        { label: "4xx", color: "#f59e0b", get: (p) => p.http_4xx_delta },
        { label: "5xx", color: "#ef4444", get: (p) => p.http_5xx_delta },
      ],
      { minMaxY: 5 }
    );

    window.PassiCharts.renderLineChart(
      "chart-sec",
      "legend-sec",
      secH.points,
      [
        { label: "SSH fail", color: "#ef4444", fill: true, get: (p) => p.ssh_failed_delta },
        { label: "HTTP 4xx", color: "#f59e0b", get: (p) => p.http_4xx_delta },
        { label: "HTTP 5xx", color: "#a855f7", get: (p) => p.http_5xx_delta },
      ],
      { minMaxY: 5 }
    );

    const auditBody = document.getElementById("audit-tbody");
    auditBody.innerHTML = (auditData.rows || []).length
      ? auditData.rows
          .map(
            (r) => `<tr>
              <td>${new Date(r.ts).toLocaleString("ru-RU")}</td>
              <td>${esc(r.actor)}</td>
              <td><code>${esc(r.action)}</code></td>
              <td>${esc(r.service || "—")}</td>
              <td>${esc(r.key || "—")}</td>
              <td class="muted">${esc(r.detail || "")}</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="6" class="muted">Нет записей аудита</td></tr>`;

    const incBody = document.getElementById("incidents-tbody");
    incBody.innerHTML = (incData.incidents || []).length
      ? incData.incidents
          .map((i) => {
            const sevCls = i.severity === "crit" ? "st-crit" : "st-warn";
            const status = i.resolved_at
              ? `<span class="status-pill st-ok">Решён</span>`
              : `<span class="status-pill st-crit">Активен</span>`;
            const ackBtn = i.acknowledged_at
              ? `<span class="muted">Подтверждён</span>`
              : `<button class="btn btn-sm ack-btn" data-id="${i.id}">Подтвердить</button>`;
            return `<tr>
              <td><span class="status-pill ${sevCls}">${esc(i.severity.toUpperCase())}</span></td>
              <td><b>${esc(i.title)}</b></td>
              <td>${esc(i.detail)}</td>
              <td>${new Date(i.started_at * 1000).toLocaleString("ru-RU")}</td>
              <td>${status}</td>
              <td>${ackBtn}</td>
            </tr>`;
          })
          .join("")
      : `<tr><td colspan="6" class="muted">Инцидентов нет</td></tr>`;

    incBody.querySelectorAll(".ack-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.getAttribute("data-id");
        await fetch(`/api/v1/incidents/${id}/ack`, { method: "POST", credentials: "same-origin" });
        refreshAll();
      });
    });

    await loadSelectedServiceHistory();
    if (state.activeTab === "logs") {
      await loadLogs(false);
    }
  }

  async function loadLogs(append) {
    const svc = document.getElementById("log-service").value || "all";
    const lvl = document.getElementById("log-level").value || "all";
    const q = (document.getElementById("log-search").value || "").trim();
    const limit = document.getElementById("log-limit").value || "200";
    const params = new URLSearchParams({ range: state.range, service: svc, level: lvl, limit });
    if (q) params.set("q", q);
    if (append && state.logsOldestId) params.set("before_id", String(state.logsOldestId));

    const data = await apiGet(`/api/v1/logs?${params.toString()}`);
    const sel = document.getElementById("log-service");
    const curVal = sel.value;
    const svcs = data.services || [];
    sel.innerHTML =
      `<option value="all">Все сервисы (${svcs.length})</option>` +
      svcs.map((s) => `<option value="${esc(s)}">${esc(s)}</option>`).join("");
    if (curVal && (curVal === "all" || svcs.includes(curVal))) sel.value = curVal;

    const st = data.stats;
    const bar = document.getElementById("log-stats-bar");
    if (st) {
      const s3Txt = st.s3_enabled
        ? `S3/R2 архив (<code>${esc(st.s3_bucket || "")}</code>): архивировано дней — <b>${(st.archived_days || []).length}</b> <button id="archive-now-btn" class="btn btn-sm" style="margin-left:8px">Архивировать</button>`
        : `S3/R2 архивация: не настроена (храним локально ${st.retention_days}д / макс. ${st.max_rows.toLocaleString("ru-RU")} строк)`;
      bar.innerHTML = `
        <div>Логи в БД: <b>${st.total_rows.toLocaleString("ru-RU")}</b> / ${st.max_rows.toLocaleString("ru-RU")} строк · <code>monitor.db</code>: <b>${fmtBytes(st.db_size_bytes)}</b></div>
        <div>${s3Txt}</div>
      `;
      const archBtn = document.getElementById("archive-now-btn");
      if (archBtn) {
        archBtn.addEventListener("click", async () => {
          archBtn.disabled = true;
          await fetch("/api/v1/logs/archive-now", { method: "POST", credentials: "same-origin" });
          await loadLogs(false);
        });
      }
    }

    const batch = data.logs || [];
    state.logs = append ? state.logs.concat(batch) : batch;
    state.logsOldestId = state.logs.length ? state.logs[state.logs.length - 1].id : null;

    const tbody = document.getElementById("logs-tbody");
    const lvlCls = (l) =>
      l === "CRIT" || l === "ERROR" ? "st-crit" : l === "WARN" ? "st-warn" : l === "DEBUG" ? "st-muted" : "st-info";
    tbody.innerHTML = state.logs.length
      ? state.logs
          .map(
            (r) => `<tr>
              <td>${new Date(r.ts_ms).toLocaleString("ru-RU")}</td>
              <td><b>${esc(r.service)}</b></td>
              <td><span class="status-pill ${lvlCls(r.level)}">${esc(r.level)}</span></td>
              <td class="log-msg">${esc(r.message)}</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="4" class="muted">Логов по фильтру не найдено</td></tr>`;

    const moreBtn = document.getElementById("log-more-btn");
    moreBtn.classList.toggle("hidden", batch.length < Number(limit));
  }

  function setupEvents() {
    document.querySelectorAll("#tabs .tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("#tabs .tab").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        const tab = btn.getAttribute("data-tab");
        state.activeTab = tab;
        document.getElementById(`tab-${tab}`).classList.add("active");
        if (tab === "logs") loadLogs(false).catch(() => {});
      });
    });

    let searchTimer = null;
    document.getElementById("log-service").addEventListener("change", () => loadLogs(false));
    document.getElementById("log-level").addEventListener("change", () => loadLogs(false));
    document.getElementById("log-limit").addEventListener("change", () => loadLogs(false));
    document.getElementById("log-refresh-btn").addEventListener("click", () => loadLogs(false));
    document.getElementById("log-more-btn").addEventListener("click", () => loadLogs(true));
    document.getElementById("log-search").addEventListener("input", () => {
      if (searchTimer) clearTimeout(searchTimer);
      searchTimer = setTimeout(() => loadLogs(false), 300);
    });
    document.getElementById("log-download-btn").addEventListener("click", () => {
      const text = state.logs.map((r) => JSON.stringify(r)).join("\n") + "\n";
      const blob = new Blob([text], { type: "application/x-ndjson" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `passi-logs-${new Date().toISOString().slice(0, 19).replace(/:/g, "-")}.jsonl`;
      a.click();
    });

    document.querySelectorAll("#range-group .range-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("#range-group .range-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.range = btn.getAttribute("data-range");
        refreshAll();
      });
    });

    document.getElementById("refresh-btn").addEventListener("click", () => refreshAll());
    document.getElementById("svc-filter").addEventListener("input", () => renderServicesTable());
    document.getElementById("svc-sort").addEventListener("change", () => renderServicesTable());

    document.getElementById("logout-btn").addEventListener("click", async () => {
      await fetch("/auth/logout", { method: "POST", credentials: "same-origin" });
      showLogin();
    });

    const autoCb = document.getElementById("auto-refresh");
    const syncTimer = () => {
      if (state.timer) clearInterval(state.timer);
      if (autoCb.checked) {
        state.timer = setInterval(() => refreshAll().catch(() => {}), 30000);
      }
    };
    autoCb.addEventListener("change", syncTimer);
    syncTimer();
  }

  async function boot() {
    setupEvents();
    try {
      const me = await apiGet("/api/v1/me");
      if (me && me.authenticated) {
        showApp(me.email);
        await refreshAll();
      } else {
        showLogin();
      }
    } catch {
      showLogin();
    }
  }

  boot();
})();
