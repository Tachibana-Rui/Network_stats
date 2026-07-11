const state = {
  activeTab: "ipTab",
  topItems: [],
  portItems: [],
  suspiciousItems: [],
  blockedIps: new Set(),
  blockItems: [],
  selectedIps: new Set(),
  blocksOpen: false,
};

const els = {
  subline: document.getElementById("subline"),
  activeConnections: document.getElementById("activeConnections"),
  connectionBreakdown: document.getElementById("connectionBreakdown"),
  logSize: document.getElementById("logSize"),
  logPath: document.getElementById("logPath"),
  dbSize: document.getElementById("dbSize"),
  bucketRows: document.getElementById("bucketRows"),
  blockedCount: document.getElementById("blockedCount"),
  collectorState: document.getElementById("collectorState"),
  budgetUsage: document.getElementById("budgetUsage"),
  budgetState: document.getElementById("budgetState"),
  budgetBar: document.getElementById("budgetBar"),
  budgetLimitGb: document.getElementById("budgetLimitGb"),
  saveBudgetButton: document.getElementById("saveBudgetButton"),
  topBody: document.getElementById("topBody"),
  portBody: document.getElementById("portBody"),
  suspiciousBody: document.getElementById("suspiciousBody"),
  ipLimit: document.getElementById("ipLimit"),
  ipMinutes: document.getElementById("ipMinutes"),
  ipDirection: document.getElementById("ipDirection"),
  ipVersion: document.getElementById("ipVersion"),
  filterExpr: document.getElementById("filterExpr"),
  portLimit: document.getElementById("portLimit"),
  portMinutes: document.getElementById("portMinutes"),
  portDirection: document.getElementById("portDirection"),
  portProtocol: document.getElementById("portProtocol"),
  suspiciousLimit: document.getElementById("suspiciousLimit"),
  refreshButton: document.getElementById("refreshButton"),
  toggleBlocksButton: document.getElementById("toggleBlocksButton"),
  blocksPanel: document.getElementById("blocksPanel"),
  refreshBlocksButton: document.getElementById("refreshBlocksButton"),
  refreshPortsButton: document.getElementById("refreshPortsButton"),
  refreshSuspiciousButton: document.getElementById("refreshSuspiciousButton"),
  blockTopButton: document.getElementById("blockTopButton"),
  blockSelectedButton: document.getElementById("blockSelectedButton"),
  blockManualButton: document.getElementById("blockManualButton"),
  manualIps: document.getElementById("manualIps"),
  selectAllRows: document.getElementById("selectAllRows"),
  topTable: document.getElementById("topTable"),
  portTable: document.getElementById("portTable"),
  suspiciousTable: document.getElementById("suspiciousTable"),
  blockList: document.getElementById("blockList"),
};

function headers() {
  return { "Content-Type": "application/json" };
}

function fmtBytes(value) {
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let number = Number(value || 0);
  for (const unit of units) {
    if (Math.abs(number) < 1000 || unit === units[units.length - 1]) {
      return unit === "B" ? `${Math.round(number)} ${unit}` : `${number.toFixed(2)} ${unit}`;
    }
    number /= 1000;
  }
  return `${value} B`;
}

function fmtTime(value) {
  if (!value) return "-";
  return new Date(value * 1000).toLocaleString();
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => {
    return {
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    }[char];
  });
}

function metadataCell(metadata) {
  const location = metadata?.location || "-";
  const isp = metadata?.isp || metadata?.org || "";
  const asn = metadata?.asn || "";
  const error = metadata?.error || "";
  const detail = [isp, asn].filter(Boolean).join(" / ") || error || "-";
  return `
    <div class="meta-cell">
      <strong>${escapeHtml(location)}</strong>
      <small>${escapeHtml(detail)}</small>
    </div>
  `;
}

async function getJson(url, options = {}) {
  const response = await fetch(url, options);
  if (response.status === 401 || response.status === 503) {
    window.location.href = "/login";
    throw new Error("authentication required");
  }
  if (!response.ok) {
    const text = await response.text();
    throw new Error(text || response.statusText);
  }
  return response.json();
}

async function refreshStatus() {
  const data = await getJson("/api/status");
  const conn = data.connections || {};
  const totals = data.totals || {};
  const collector = data.collector || {};

  els.activeConnections.textContent = conn.active ?? 0;
  els.connectionBreakdown.textContent = `EST ${conn.established ?? 0} / LISTEN ${conn.listen ?? 0}`;
  els.logSize.textContent = data.log_file?.human || "0 B";
  els.logPath.textContent = data.log_file?.path || "";
  els.dbSize.textContent = data.database_file?.human || "0 B";
  els.bucketRows.textContent = `${totals.bucket_rows || 0} IP / ${totals.port_bucket_rows || 0} port / ${totals.port_peer_bucket_rows || 0} peer`;
  els.blockedCount.textContent = totals.blocked_ips || 0;
  els.collectorState.textContent = collector.last_error
    ? "error"
    : `IP ${collector.last_rows ?? 0} / port ${collector.last_port_rows ?? 0} / peer ${collector.last_port_peer_rows ?? 0} / suspicious ${collector.last_suspicious_events ?? 0}`;
  renderBudget(data.budget || {});
  els.subline.textContent = `更新时间 ${fmtTime(data.time)} / nftables ${
    data.nftables?.available ? "ready" : "unavailable"
  }`;
}

function renderBudget(budget) {
  const unlimited = Boolean(budget.unlimited) || Number(budget.limit_bytes) < 0;
  const ratio = Number(budget.ratio || 0);
  const percent = Math.min(999, Math.max(0, ratio * 100));
  const levelText = {
    unlimited: "无限制",
    ok: "正常",
    warning: "告警",
    critical: "严重",
    protect: "保护阈值",
  }[budget.level] || "正常";

  els.budgetUsage.textContent = fmtBytes(budget.total_bytes || 0);
  els.budgetState.textContent = unlimited
    ? `${fmtBytes(budget.total_bytes || 0)} / 无限制`
    : `${percent.toFixed(2)}% / ${fmtBytes(budget.limit_bytes || 0)} / ${levelText}`;
  els.budgetBar.style.width = unlimited ? "0%" : `${Math.min(100, percent)}%`;
  els.budgetBar.className = budget.level || "";

  if (document.activeElement !== els.budgetLimitGb) {
    const nextValue = unlimited ? -1 : Number(budget.limit_gb || 0).toFixed(2).replace(/\.00$/, "");
    els.budgetLimitGb.value = nextValue;
  }
}

async function saveBudget() {
  const monthlyLimitGb = Number(els.budgetLimitGb.value);
  if (!Number.isFinite(monthlyLimitGb) || monthlyLimitGb < -1) {
    els.subline.textContent = "预算必须是 -1 或大于等于 0 的 GB 数值";
    return;
  }
  const budget = await getJson("/api/budget", {
    method: "PUT",
    headers: headers(),
    body: JSON.stringify({ monthly_limit_gb: monthlyLimitGb }),
  });
  renderBudget(budget);
}

async function refreshBlocks() {
  const data = await getJson("/api/blocks");
  state.blockItems = data.items || [];
  state.blockedIps = new Set(state.blockItems.map((item) => item.ip));
  renderBlocks();
  renderTop();
}

async function refreshTop() {
  const params = new URLSearchParams({
    k: String(Number(els.ipLimit.value || 20)),
    minutes: String(Number(els.ipMinutes.value || 60)),
    direction: els.ipDirection.value || "all",
    ip_version: els.ipVersion.value || "all",
    filter: els.filterExpr.value || "",
  });
  const data = await getJson(`/api/top?${params.toString()}`);
  state.topItems = (data.items || []).map((item) => ({
    ...item,
    blocked: Boolean(item.blocked) || state.blockedIps.has(item.ip),
  }));
  state.selectedIps = new Set(
    [...state.selectedIps].filter((ip) => state.topItems.some((item) => item.ip === ip)),
  );
  renderTop();
}

async function refreshPorts() {
  const params = new URLSearchParams({
    k: String(Number(els.portLimit.value || 20)),
    minutes: String(Number(els.portMinutes.value || 60)),
    direction: els.portDirection.value || "all",
    protocol: els.portProtocol.value || "all",
    peer: "true",
  });
  const data = await getJson(`/api/ports?${params.toString()}`);
  state.portItems = data.items || [];
  renderPorts();
}

async function refreshSuspicious() {
  const limit = Number(els.suspiciousLimit.value || 50);
  const data = await getJson(`/api/suspicious?limit=${encodeURIComponent(limit)}`);
  state.suspiciousItems = data.items || [];
  renderSuspicious();
}

function renderBlocks() {
  if (!state.blockItems.length) {
    els.blockList.innerHTML = `<div class="empty suspicious-empty">暂无封禁 IP</div>`;
    return;
  }

  els.blockList.innerHTML = state.blockItems
    .map((item) => {
      const reason = item.reason || "未填写原因";
      const expires = item.expires_at ? ` / 到期 ${fmtTime(item.expires_at)}` : "";
      return `
        <article class="block-card">
          <div>
            <strong>${escapeHtml(item.ip)}</strong>
            <small>IPv${item.ip_version} / ${escapeHtml(reason)} / ${fmtTime(item.created_at)}${expires}</small>
          </div>
          <button class="row-button warn" type="button" data-unblock="${escapeHtml(item.ip)}">恢复</button>
        </article>
      `;
    })
    .join("");

  for (const button of els.blockList.querySelectorAll("[data-unblock]")) {
    button.addEventListener("click", () => toggleBlock(button.dataset.unblock, true));
  }
}

function renderTop() {
  if (!state.topItems.length) {
    els.topBody.innerHTML = `<tr><td colspan="9" class="empty">暂无数据</td></tr>`;
    updateSelectAll();
    return;
  }

  els.topBody.innerHTML = state.topItems
    .map((item) => {
      const blocked = Boolean(item.blocked) || state.blockedIps.has(item.ip);
      const action = blocked ? "解封" : "封禁";
      const cls = blocked ? "warn" : "danger";
      const checked = state.selectedIps.has(item.ip) ? "checked" : "";
      return `
        <tr>
          <td class="ops-cell">
            <input class="row-check" type="checkbox" data-ip="${escapeHtml(item.ip)}" ${checked} />
            <button class="row-button ${cls}" type="button" data-ip="${escapeHtml(item.ip)}" data-blocked="${blocked}">${action}</button>
          </td>
          <td class="ip-cell">${escapeHtml(item.ip)}</td>
          <td class="host-cell">${escapeHtml(item.metadata?.hostname || "-")}</td>
          <td>${metadataCell(item.metadata || {})}</td>
          <td>${fmtBytes(item.in_bytes)}</td>
          <td>${fmtBytes(item.out_bytes)}</td>
          <td>${fmtBytes(item.total_bytes)}</td>
          <td>${fmtTime(item.last_seen)}</td>
          <td><span class="badge ${blocked ? "blocked" : "ok"}">${blocked ? "已封禁" : "正常"}</span></td>
        </tr>
      `;
    })
    .join("");

  for (const button of els.topBody.querySelectorAll("button[data-ip]")) {
    button.addEventListener("click", () => toggleBlock(button.dataset.ip, button.dataset.blocked === "true"));
  }
  for (const checkbox of els.topBody.querySelectorAll(".row-check")) {
    checkbox.addEventListener("change", () => {
      if (checkbox.checked) {
        state.selectedIps.add(checkbox.dataset.ip);
      } else {
        state.selectedIps.delete(checkbox.dataset.ip);
      }
      updateSelectAll();
    });
  }
  updateSelectAll();
}

function renderPorts() {
  if (!state.portItems.length) {
    els.portBody.innerHTML = `<tr><td colspan="11" class="empty">暂无端口数据</td></tr>`;
    return;
  }

  els.portBody.innerHTML = state.portItems
    .map((item) => {
      return `
        <tr>
          <td>${escapeHtml(String(item.protocol || "").toUpperCase())}</td>
          <td>${escapeHtml(item.port)}</td>
          <td class="ip-cell">${escapeHtml(item.peer_ip || "-")}</td>
          <td class="host-cell">${escapeHtml(item.metadata?.hostname || "-")}</td>
          <td>${metadataCell(item.metadata || {})}</td>
          <td>${fmtBytes(item.in_bytes)}</td>
          <td>${fmtBytes(item.out_bytes)}</td>
          <td>${fmtBytes(item.total_bytes)}</td>
          <td>${Number(item.in_packets || 0).toLocaleString()}</td>
          <td>${Number(item.out_packets || 0).toLocaleString()}</td>
          <td>${fmtTime(item.last_seen)}</td>
        </tr>
      `;
    })
    .join("");
}

function renderSuspicious() {
  if (!state.suspiciousItems.length) {
    els.suspiciousBody.innerHTML = `<tr><td colspan="8" class="empty">暂无可疑记录</td></tr>`;
    return;
  }

  els.suspiciousBody.innerHTML = state.suspiciousItems
    .map((item) => {
      const detail = item.detail || {};
      const ports = (detail.sample_ports || []).slice(0, 24).join(", ");
      return `
        <tr>
          <td><span class="severity ${escapeHtml(item.severity)}">${escapeHtml(item.severity)}</span></td>
          <td class="ip-cell">${escapeHtml(item.ip)}</td>
          <td>${escapeHtml(item.kind === "port_scan" ? "端口扫描" : item.kind)}</td>
          <td class="wrap-cell">${escapeHtml(item.summary)}</td>
          <td class="wrap-cell">${escapeHtml(ports || "-")}</td>
          <td>${fmtTime(item.last_seen)}</td>
          <td>${Number(item.count || 0).toLocaleString()}</td>
          <td class="ops-cell">
            <button class="row-button danger" type="button" data-suspicious-block="${escapeHtml(item.ip)}">封禁</button>
            <button class="row-button warn" type="button" data-suspicious-dismiss="${item.id}">忽略</button>
          </td>
        </tr>
      `;
    })
    .join("");

  for (const button of els.suspiciousBody.querySelectorAll("[data-suspicious-block]")) {
    button.addEventListener("click", () => blockIps([button.dataset.suspiciousBlock], "blocked suspicious event from web ui"));
  }
  for (const button of els.suspiciousBody.querySelectorAll("[data-suspicious-dismiss]")) {
    button.addEventListener("click", () => dismissSuspicious(button.dataset.suspiciousDismiss));
  }
}

async function dismissSuspicious(id) {
  await getJson(`/api/suspicious/${encodeURIComponent(id)}/dismiss`, {
    method: "POST",
    headers: headers(),
  });
  await refreshSuspicious();
}

async function toggleBlock(ip, blocked) {
  if (blocked) {
    await getJson(`/api/block/${encodeURIComponent(ip)}`, {
      method: "DELETE",
      headers: headers(),
    });
    state.blockedIps.delete(ip);
    state.blockItems = state.blockItems.filter((item) => item.ip !== ip);
  } else {
    await getJson("/api/block", {
      method: "POST",
      headers: headers(),
      body: JSON.stringify({ ips: [ip], reason: "blocked from web ui" }),
    });
    state.blockedIps.add(ip);
  }
  await refreshBlocks();
  if (state.activeTab === "ipTab") await refreshTop();
}

async function blockTop() {
  const ips = state.topItems.filter((item) => !item.blocked).map((item) => item.ip);
  await blockIps(ips, "blocked visible records from web ui");
}

async function blockSelected() {
  const blocked = new Set(state.topItems.filter((item) => item.blocked).map((item) => item.ip));
  const ips = [...state.selectedIps].filter((ip) => !blocked.has(ip));
  await blockIps(ips, "blocked selected rows from web ui");
}

async function blockManual() {
  const ips = parseIps(els.manualIps.value);
  await blockIps(ips, "blocked specified ips from web ui");
  if (ips.length) {
    els.manualIps.value = "";
  }
}

async function blockIps(ips, reason) {
  const uniqueIps = [...new Set(ips)].filter(Boolean);
  if (!uniqueIps.length) return;
  await getJson("/api/block", {
    method: "POST",
    headers: headers(),
    body: JSON.stringify({ ips: uniqueIps, reason }),
  });
  for (const ip of uniqueIps) {
    state.selectedIps.delete(ip);
    state.blockedIps.add(ip);
  }
  state.topItems = state.topItems.map((item) =>
    state.blockedIps.has(item.ip) ? { ...item, blocked: true } : item,
  );
  renderTop();
  await refreshBlocks();
}

function parseIps(value) {
  return String(value || "")
    .split(/[\s,;，；]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function updateSelectAll() {
  if (!els.selectAllRows) return;
  const selectable = state.topItems.map((item) => item.ip);
  const selectedCount = selectable.filter((ip) => state.selectedIps.has(ip)).length;
  els.selectAllRows.checked = selectable.length > 0 && selectedCount === selectable.length;
  els.selectAllRows.indeterminate = selectedCount > 0 && selectedCount < selectable.length;
}

function showTab(tabId) {
  state.activeTab = tabId;
  for (const button of document.querySelectorAll(".tab-button")) {
    button.classList.toggle("active", button.dataset.tab === tabId);
  }
  for (const panel of document.querySelectorAll(".tab-panel")) {
    panel.classList.toggle("active", panel.id === tabId);
  }
  refreshActiveTab();
}

async function refreshActiveTab() {
  if (state.activeTab === "portTab") {
    await refreshPorts();
  } else if (state.activeTab === "suspiciousTab") {
    await refreshSuspicious();
  } else {
    await refreshTop();
  }
}

function toggleBlocksPanel() {
  state.blocksOpen = !state.blocksOpen;
  els.blocksPanel.classList.toggle("is-collapsed", !state.blocksOpen);
  els.toggleBlocksButton.textContent = state.blocksOpen ? "隐藏已封禁 IP" : "查看已封禁 IP";
  if (state.blocksOpen) refreshBlocks();
}

function setupColumnResizing() {
  for (const table of [els.topTable, els.portTable, els.suspiciousTable]) {
    if (!table) continue;
    const colgroup = table.querySelector("colgroup");
    if (!colgroup) continue;
    const storageKey = `netstats.columnWidths.${table.id}.v2`;
    const saved = JSON.parse(localStorage.getItem(storageKey) || "{}");
    for (const col of colgroup.querySelectorAll("col[data-col]")) {
      if (saved[col.dataset.col]) {
        col.style.width = `${saved[col.dataset.col]}px`;
      }
    }

    for (const th of table.querySelectorAll("thead th[data-col]")) {
      if (th.querySelector(".resize-handle")) continue;
      const handle = document.createElement("span");
      handle.className = "resize-handle";
      handle.setAttribute("aria-hidden", "true");
      th.appendChild(handle);

      handle.addEventListener("mousedown", (event) => {
        event.preventDefault();
        const key = th.dataset.col;
        const col = colgroup.querySelector(`col[data-col="${key}"]`);
        const startX = event.clientX;
        const startWidth = col.getBoundingClientRect().width || th.getBoundingClientRect().width;

        function onMove(moveEvent) {
          const nextWidth = Math.max(64, Math.round(startWidth + moveEvent.clientX - startX));
          col.style.width = `${nextWidth}px`;
        }

        function onUp() {
          document.removeEventListener("mousemove", onMove);
          document.removeEventListener("mouseup", onUp);
          const widths = {};
          for (const item of colgroup.querySelectorAll("col[data-col]")) {
            widths[item.dataset.col] = Math.round(item.getBoundingClientRect().width);
          }
          localStorage.setItem(storageKey, JSON.stringify(widths));
        }

        document.addEventListener("mousemove", onMove);
        document.addEventListener("mouseup", onUp);
      });
    }
  }
}

async function refreshAll() {
  try {
    await refreshBlocks();
    await refreshStatus();
    await refreshActiveTab();
  } catch (error) {
    els.subline.textContent = `请求失败：${error.message}`;
  }
}

els.refreshButton.addEventListener("click", refreshAll);
els.toggleBlocksButton.addEventListener("click", toggleBlocksPanel);
els.refreshBlocksButton.addEventListener("click", refreshBlocks);
els.saveBudgetButton.addEventListener("click", saveBudget);
els.refreshPortsButton.addEventListener("click", refreshPorts);
els.refreshSuspiciousButton.addEventListener("click", refreshSuspicious);
els.blockTopButton.addEventListener("click", blockTop);
els.blockSelectedButton.addEventListener("click", blockSelected);
els.blockManualButton.addEventListener("click", blockManual);
els.selectAllRows.addEventListener("change", () => {
  if (els.selectAllRows.checked) {
    for (const item of state.topItems) state.selectedIps.add(item.ip);
  } else {
    state.selectedIps.clear();
  }
  renderTop();
});

for (const button of document.querySelectorAll(".tab-button")) {
  button.addEventListener("click", () => showTab(button.dataset.tab));
}

for (const input of [els.ipLimit, els.ipMinutes, els.ipDirection, els.ipVersion]) {
  input.addEventListener("change", refreshTop);
}
els.filterExpr.addEventListener("change", refreshTop);
els.filterExpr.addEventListener("keydown", (event) => {
  if (event.key === "Enter") refreshTop();
});

for (const input of [els.portLimit, els.portMinutes, els.portDirection, els.portProtocol]) {
  input.addEventListener("change", refreshPorts);
}
els.suspiciousLimit.addEventListener("change", refreshSuspicious);
els.budgetLimitGb.addEventListener("keydown", (event) => {
  if (event.key === "Enter") saveBudget();
});

refreshAll();
setupColumnResizing();
setInterval(refreshAll, Math.max(1, window.NETSTATS.refreshSeconds || 5) * 1000);
