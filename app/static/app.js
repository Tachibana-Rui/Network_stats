const state = {
  topItems: [],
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
  topBody: document.getElementById("topBody"),
  topK: document.getElementById("topK"),
  minutes: document.getElementById("minutes"),
  direction: document.getElementById("direction"),
  refreshButton: document.getElementById("refreshButton"),
  blockTopButton: document.getElementById("blockTopButton"),
};

function headers() {
  return { "Content-Type": "application/json" };
}

function fmtBytes(value) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let number = Number(value || 0);
  for (const unit of units) {
    if (number < 1024 || unit === units[units.length - 1]) {
      return unit === "B" ? `${number} ${unit}` : `${number.toFixed(2)} ${unit}`;
    }
    number /= 1024;
  }
  return `${value} B`;
}

function fmtTime(value) {
  if (!value) return "-";
  return new Date(value * 1000).toLocaleString();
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
  els.bucketRows.textContent = `${totals.bucket_rows || 0} rows`;
  els.blockedCount.textContent = totals.blocked_ips || 0;
  els.collectorState.textContent = collector.last_error
    ? "error"
    : `last ${collector.last_rows ?? 0} rows`;
  els.subline.textContent = `更新时间 ${fmtTime(data.time)} / nftables ${
    data.nftables?.available ? "ready" : "unavailable"
  }`;
}

async function refreshTop() {
  const k = Number(els.topK.value || 20);
  const minutes = Number(els.minutes.value || 60);
  const direction = els.direction.value || "all";
  const data = await getJson(`/api/top?k=${k}&minutes=${minutes}&direction=${direction}`);
  state.topItems = data.items || [];
  renderTop();
}

function renderTop() {
  if (!state.topItems.length) {
    els.topBody.innerHTML = `<tr><td colspan="7" class="empty">暂无数据</td></tr>`;
    return;
  }

  els.topBody.innerHTML = state.topItems
    .map((item) => {
      const blocked = Boolean(item.blocked);
      const action = blocked ? "解封" : "封禁";
      const cls = blocked ? "warn" : "danger";
      return `
        <tr>
          <td class="ip-cell">${item.ip}</td>
          <td>${fmtBytes(item.in_bytes)}</td>
          <td>${fmtBytes(item.out_bytes)}</td>
          <td>${fmtBytes(item.total_bytes)}</td>
          <td>${fmtTime(item.last_seen)}</td>
          <td><span class="badge ${blocked ? "blocked" : "ok"}">${blocked ? "已封禁" : "正常"}</span></td>
          <td><button class="row-button ${cls}" type="button" data-ip="${item.ip}" data-blocked="${blocked}">${action}</button></td>
        </tr>
      `;
    })
    .join("");

  for (const button of els.topBody.querySelectorAll("button[data-ip]")) {
    button.addEventListener("click", () => toggleBlock(button.dataset.ip, button.dataset.blocked === "true"));
  }
}

async function toggleBlock(ip, blocked) {
  if (blocked) {
    await getJson(`/api/block/${encodeURIComponent(ip)}`, {
      method: "DELETE",
      headers: headers(),
    });
  } else {
    await getJson("/api/block", {
      method: "POST",
      headers: headers(),
      body: JSON.stringify({ ips: [ip], reason: "blocked from web ui" }),
    });
  }
  await refreshAll();
}

async function blockTop() {
  const ips = state.topItems.filter((item) => !item.blocked).map((item) => item.ip);
  if (!ips.length) return;
  await getJson("/api/block", {
    method: "POST",
    headers: headers(),
    body: JSON.stringify({ ips, reason: "blocked top k from web ui" }),
  });
  await refreshAll();
}

async function refreshAll() {
  try {
    await Promise.all([refreshStatus(), refreshTop()]);
  } catch (error) {
    els.subline.textContent = `请求失败：${error.message}`;
  }
}

els.refreshButton.addEventListener("click", refreshAll);
els.blockTopButton.addEventListener("click", blockTop);
els.topK.addEventListener("change", refreshTop);
els.minutes.addEventListener("change", refreshTop);
els.direction.addEventListener("change", refreshTop);

refreshAll();
setInterval(refreshAll, Math.max(1, window.NETSTATS.refreshSeconds || 5) * 1000);
