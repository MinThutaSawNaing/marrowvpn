let token = localStorage.getItem("awg_jwt") || "";
let plansCache = [];
let keysCache = [];
let updaterPollTimer = null;
let confirmCallback = null;

// Auth captcha & 2FA state
let currentCaptchaId = "";
let currentTwoFaChallengeId = "";

// Pagination state for all 4 tables (scales to millions of rows)
const pagerState = {
  keys: { page: 1, pageSize: 25 },
  plans: { page: 1, pageSize: 25 },
  apikeys: { page: 1, pageSize: 25 },
  audit: { page: 1, pageSize: 50 },
};

const ICON_GAUGE = '<svg class="icon icon-sm" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 14l4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/></svg>';

function toast(msg, isError = false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.toggle("toast-error", !!isError);
  el.classList.remove("hidden");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.add("hidden"), 4000);
}

function fmtBytes(b) {
  if (!b || b <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let v = b;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return v.toFixed(i >= 2 ? 2 : 0) + " " + units[i];
}

function fmtDateShort(ts) {
  if (!ts || ts <= 0) return "Never";
  return new Date(ts * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

function fmtDate(ts) {
  if (!ts || ts <= 0) return "Never";
  return new Date(ts * 1000).toLocaleString();
}

function fmtRateNum(mbps) {
  if (!mbps || mbps <= 0) return "0";
  return Number.isInteger(mbps) ? String(mbps) : Number(mbps).toFixed(1).replace(/\.0$/, "");
}

function fmtPrice(amount, currency) {
  const num = Number(amount) || 0;
  const cur = String(currency || "USD").toUpperCase();
  if (cur === "MMK") {
    return `${Math.round(num).toLocaleString()} MMK`;
  }
  if (cur === "THB") {
    return `฿${num.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })} THB`;
  }
  return `$${num.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })} USD`;
}

function fmtBandwidth(dlKbps, ulKbps) {
  const dl = (dlKbps || 0) / 1000;
  const ul = (ulKbps || 0) / 1000;
  if (dl <= 0 && ul <= 0) return { label: "Unlimited", limited: false, aria: "Bandwidth unlimited. Edit limit" };
  if (dl > 0 && ul > 0 && Math.abs(dl - ul) < 0.01) {
    const v = fmtRateNum(dl);
    return { label: `${v} Mbps`, limited: true, aria: `Bandwidth limit ${v} Mbps down and up. Edit limit` };
  }
  const dStr = dl > 0 ? `${fmtRateNum(dl)}M` : "Unl";
  const uStr = ul > 0 ? `${fmtRateNum(ul)}M` : "Unl";
  return {
    label: `${dStr} / ${uStr}`,
    limited: true,
    aria: `Download ${dl > 0 ? fmtRateNum(dl) + " Mbps" : "unlimited"}, upload ${ul > 0 ? fmtRateNum(ul) + " Mbps" : "unlimited"}. Edit limit`,
  };
}

function escapeHtml(s) {
  return String(s || "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[c]));
}

async function api(path, opts = {}) {
  const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
  if (token) headers["Authorization"] = "Bearer " + token;
  const res = await fetch(path, { ...opts, headers });
  if (res.status === 401 || res.status === 403) {
    if (!path.startsWith("/api/v1/auth/")) {
      logout();
      throw new Error("Session expired");
    }
  }
  const data = await res.json().catch(() => ({}));
  if (res.status === 429) {
    throw new Error(data.error || "Rate limit exceeded. Wait a moment and try again.");
  }
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

// Reusable Pagination Bar Renderer
function renderPagination(containerId, pg, onPageChange, onPageSizeChange) {
  const el = document.getElementById(containerId);
  if (!el) return;
  const page = pg?.page || 1;
  const pageSize = pg?.page_size || 25;
  const total = pg?.total || 0;
  const totalPages = pg?.total_pages || 1;

  const start = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const end = Math.min(total, page * pageSize);

  el.innerHTML = `
    <div class="pager-info">
      Showing <strong>${start.toLocaleString()}</strong> to <strong>${end.toLocaleString()}</strong> of <strong>${total.toLocaleString()}</strong>
    </div>
    <div class="pager-controls">
      <label class="sr-only" for="${containerId}-size">Rows per page</label>
      <select id="${containerId}-size" class="pager-size" aria-label="Rows per page">
        ${[25, 50, 100, 200].map((n) => `<option value="${n}" ${n === pageSize ? "selected" : ""}>${n} / page</option>`).join("")}
      </select>
      <div class="btn-group" style="gap:4px;">
        <button type="button" class="btn btn-secondary btn-sm" data-act="first" ${page <= 1 ? "disabled" : ""} aria-label="First page">First</button>
        <button type="button" class="btn btn-secondary btn-sm" data-act="prev" ${page <= 1 ? "disabled" : ""} aria-label="Previous page">Prev</button>
        <span class="pager-jump">
          <span>Page</span>
          <input type="number" class="pager-page-input" min="1" max="${totalPages}" value="${page}" aria-label="Jump to page" />
          <span>of ${totalPages.toLocaleString()}</span>
        </span>
        <button type="button" class="btn btn-secondary btn-sm" data-act="next" ${page >= totalPages ? "disabled" : ""} aria-label="Next page">Next</button>
        <button type="button" class="btn btn-secondary btn-sm" data-act="last" ${page >= totalPages ? "disabled" : ""} aria-label="Last page">Last</button>
      </div>
    </div>`;

  el.querySelector(`#${containerId}-size`).addEventListener("change", (e) => {
    onPageSizeChange(parseInt(e.target.value, 10) || 25);
  });

  el.querySelector('[data-act="first"]').addEventListener("click", () => onPageChange(1));
  el.querySelector('[data-act="prev"]').addEventListener("click", () => onPageChange(Math.max(1, page - 1)));
  el.querySelector('[data-act="next"]').addEventListener("click", () => onPageChange(Math.min(totalPages, page + 1)));
  el.querySelector('[data-act="last"]').addEventListener("click", () => onPageChange(totalPages));

  const jumpInput = el.querySelector(".pager-page-input");
  const doJump = () => {
    const target = Math.max(1, Math.min(totalPages, parseInt(jumpInput.value, 10) || 1));
    if (target !== page) onPageChange(target);
    else jumpInput.value = page;
  };
  jumpInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      doJump();
    }
  });
  jumpInput.addEventListener("change", doJump);
}

// Modals
function openModal(id) {
  const el = document.getElementById(id);
  if (!el) return;
  el.classList.remove("hidden");
  const firstInput = el.querySelector("input:not([type=hidden]), select, button.btn-primary");
  if (firstInput) setTimeout(() => firstInput.focus(), 20);
}

function closeModal(id) {
  const el = document.getElementById(id);
  if (el) el.classList.add("hidden");
}

function askConfirm(title, message, confirmLabel, onConfirm) {
  document.getElementById("cf-title").textContent = title;
  document.getElementById("cf-message").textContent = message;
  const okBtn = document.getElementById("cf-ok-btn");
  okBtn.textContent = confirmLabel || "Confirm";
  confirmCallback = onConfirm;
  openModal("modal-confirm");
}

document.getElementById("cf-ok-btn").addEventListener("click", async () => {
  const cb = confirmCallback;
  confirmCallback = null;
  closeModal("modal-confirm");
  if (cb) await cb();
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    document.querySelectorAll(".modal-backdrop:not(.hidden)").forEach((m) => m.classList.add("hidden"));
  }
});

document.querySelectorAll(".modal-backdrop").forEach((backdrop) => {
  backdrop.addEventListener("click", (e) => {
    if (e.target === backdrop) backdrop.classList.add("hidden");
  });
});

// ---------------- Login, 5-Digit Captcha & Email 2FA ----------------

function showLoginStep1() {
  currentTwoFaChallengeId = "";
  document.getElementById("login-step-2").classList.add("hidden");
  document.getElementById("login-step-1").classList.remove("hidden");
  document.getElementById("login-captcha").value = "";
  loadCaptcha();
}

function showLoginStep2(challengeId, maskedEmail) {
  currentTwoFaChallengeId = challengeId;
  document.getElementById("twofa-sub").textContent = `Enter the 6-digit code sent to ${maskedEmail}.`;
  document.getElementById("twofa-code").value = "";
  document.getElementById("login-step-1").classList.add("hidden");
  document.getElementById("login-step-2").classList.remove("hidden");
  document.getElementById("twofa-code").focus();
}

async function loadCaptcha() {
  const box = document.getElementById("captcha-box");
  if (!box) return;
  box.textContent = "Loading...";
  try {
    const data = await api("/api/v1/auth/captcha");
    currentCaptchaId = data.captcha_id || "";
    box.innerHTML = data.image_svg || "";
  } catch (err) {
    box.textContent = "Reload captcha";
    toast(err.message, true);
  }
}

document.getElementById("btn-refresh-captcha").addEventListener("click", () => {
  document.getElementById("login-captcha").value = "";
  loadCaptcha();
});

document.getElementById("login-captcha").addEventListener("input", (e) => {
  e.target.value = e.target.value.replace(/\D/g, "").slice(0, 5);
});

document.getElementById("twofa-code").addEventListener("input", (e) => {
  e.target.value = e.target.value.replace(/\D/g, "").slice(0, 6);
});

function showApp() {
  document.getElementById("login-view").classList.add("hidden");
  document.getElementById("app-view").classList.remove("hidden");
  loadDashboard();
  loadPlans();
}

function logout() {
  token = "";
  localStorage.removeItem("awg_jwt");
  if (updaterPollTimer) {
    clearInterval(updaterPollTimer);
    updaterPollTimer = null;
  }
  document.getElementById("app-view").classList.add("hidden");
  document.getElementById("login-view").classList.remove("hidden");
  showLoginStep1();
}

document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const submitBtn = document.getElementById("login-submit");
  const captchaCode = document.getElementById("login-captcha").value.trim();
  if (captchaCode.length !== 5) {
    toast("Enter the 5-digit captcha code.", true);
    return;
  }
  submitBtn.disabled = true;
  submitBtn.textContent = "Signing in...";
  try {
    const res = await api("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({
        username: document.getElementById("login-user").value,
        password: document.getElementById("login-pass").value,
        captcha_id: currentCaptchaId,
        captcha_code: captchaCode,
      }),
    });
    if (res.requires_2fa) {
      showLoginStep2(res.challenge_id, res.masked_email || "your email");
      toast("Verification code sent to your email.");
    } else {
      token = res.token;
      localStorage.setItem("awg_jwt", token);
      showApp();
    }
  } catch (err) {
    toast("Sign in failed: " + err.message, true);
    document.getElementById("login-captcha").value = "";
    loadCaptcha();
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = "Sign in";
  }
});

document.getElementById("twofa-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = document.getElementById("twofa-submit");
  const code = document.getElementById("twofa-code").value.trim();
  if (code.length !== 6) {
    toast("Enter the 6-digit verification code.", true);
    return;
  }
  btn.disabled = true;
  btn.textContent = "Verifying...";
  try {
    const res = await api("/api/v1/auth/verify-2fa", {
      method: "POST",
      body: JSON.stringify({
        challenge_id: currentTwoFaChallengeId,
        code,
      }),
    });
    token = res.token;
    localStorage.setItem("awg_jwt", token);
    showApp();
  } catch (err) {
    toast(err.message, true);
    if (err.message.includes("Sign in again")) {
      showLoginStep1();
    }
  } finally {
    btn.disabled = false;
    btn.textContent = "Verify and sign in";
  }
});

document.getElementById("btn-back-login").addEventListener("click", showLoginStep1);

document.getElementById("btn-resend-2fa").addEventListener("click", async () => {
  const btn = document.getElementById("btn-resend-2fa");
  btn.disabled = true;
  try {
    const res = await api("/api/v1/auth/resend-2fa", {
      method: "POST",
      body: JSON.stringify({ challenge_id: currentTwoFaChallengeId }),
    });
    toast(`New verification code sent to ${res.masked_email || "your email"}.`);
  } catch (err) {
    toast(err.message, true);
    if (err.message.includes("Sign in again")) showLoginStep1();
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("logout-btn").addEventListener("click", logout);

// ---------------- Tab Navigation ----------------

document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    const tab = btn.dataset.tab;
    document.querySelectorAll(".tab-section").forEach((s) => s.classList.add("hidden"));
    document.getElementById("tab-" + tab).classList.remove("hidden");

    if (tab === "dashboard") loadDashboard();
    if (tab === "keys") loadKeys();
    if (tab === "plans") loadPlans();
    if (tab === "settings") {
      loadSettings();
      loadSmtpSettings();
    }
    if (tab === "apikeys") loadApiKeys();
    if (tab === "audit") loadAuditLogs();
  });
});

// Settings Sub-Tabs (Protocol vs SMTP & 2FA)
document.querySelectorAll(".subtab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".subtab-btn").forEach((b) => {
      b.classList.remove("active");
      b.setAttribute("aria-selected", "false");
    });
    btn.classList.add("active");
    btn.setAttribute("aria-selected", "true");
    const sub = btn.dataset.subtab;
    document.getElementById("subtab-protocol").classList.toggle("hidden", sub !== "protocol");
    document.getElementById("subtab-smtp").classList.toggle("hidden", sub !== "smtp");
    if (sub === "smtp") loadSmtpSettings();
  });
});

// ---------------- Dashboard & Updater ----------------

function renderUpdater(u) {
  document.getElementById("ver-inst-go").textContent = u.installed_go_version || "-";
  document.getElementById("ver-inst-tools").textContent = u.installed_tools_version || "-";
  if (u.latest_go_version) document.getElementById("ver-lat-go").textContent = u.latest_go_version;
  if (u.latest_tools_version) document.getElementById("ver-lat-tools").textContent = u.latest_tools_version;
  document.getElementById("ver-badge").classList.toggle("hidden", !u.update_available);
  if (u.log) {
    const logEl = document.getElementById("updater-log");
    logEl.textContent = u.log;
    logEl.scrollTop = logEl.scrollHeight;
  }
  const btn = document.getElementById("btn-run-update");
  btn.disabled = !!u.updating;
  btn.textContent = u.updating ? "Installing update..." : "Install update";

  if (u.updating && !updaterPollTimer) {
    updaterPollTimer = setInterval(async () => {
      try {
        const st = await api("/api/v1/system/amneziawg/status");
        renderUpdater(st);
        if (!st.updating) {
          clearInterval(updaterPollTimer);
          updaterPollTimer = null;
          toast(
            st.last_status === "success" ? "AmneziaWG updated and reloaded." : "Update failed. Previous binaries restored.",
            st.last_status !== "success"
          );
          loadDashboard();
        }
      } catch (_) {}
    }, 1500);
  }
}

async function loadDashboard() {
  try {
    const d = await api("/api/v1/dashboard");
    document.getElementById("stat-active").textContent = Number(d.active_keys || 0).toLocaleString();
    document.getElementById("stat-total").textContent =
      `Total ${Number(d.total_keys || 0).toLocaleString()}, suspended ${Number(d.suspended_keys || 0).toLocaleString()}, expired ${Number(d.expired_keys || 0).toLocaleString()}`;
    document.getElementById("stat-online").textContent = Number(d.online_keys || 0).toLocaleString();
    document.getElementById("stat-traffic").textContent = fmtBytes(d.total_rx_bytes + d.total_tx_bytes);
    document.getElementById("stat-traffic-sub").textContent = `Rx ${fmtBytes(d.total_rx_bytes)}, Tx ${fmtBytes(d.total_tx_bytes)}`;
    document.getElementById("stat-iface").textContent = d.interface_up ? `${d.interface_name} UP` : `${d.interface_name} DOWN`;
    const dot = document.getElementById("stat-iface-dot");
    dot.className = "status-dot " + (d.interface_up ? "status-dot-up" : "status-dot-down");
    const navDot = document.getElementById("nav-iface-dot");
    const navTxt = document.getElementById("nav-iface-text");
    if (navDot) navDot.className = "status-dot " + (d.interface_up ? "status-dot-up" : "status-dot-down");
    if (navTxt) navTxt.textContent = d.interface_up ? `${d.interface_name} UP` : `${d.interface_name} DOWN`;
    document.getElementById("stat-endpoint").textContent = d.endpoint + (d.mock_mode ? " (mock mode)" : "");
    if (d.amneziawg) renderUpdater(d.amneziawg);
  } catch (err) {
    toast("Dashboard load failed: " + err.message, true);
  }
}

document.getElementById("btn-refresh-dash").addEventListener("click", loadDashboard);
document.getElementById("btn-restart-tunnel").addEventListener("click", async () => {
  try {
    await api("/api/v1/system/restart-tunnel", { method: "POST" });
    toast("Tunnel restarted.");
    loadDashboard();
  } catch (err) {
    toast(err.message, true);
  }
});

document.getElementById("btn-check-update").addEventListener("click", async () => {
  try {
    toast("Checking GitHub commits...");
    const st = await api("/api/v1/system/amneziawg/status?check=1");
    renderUpdater(st);
    toast(st.update_available ? "Update available." : "Installed binaries match upstream.");
  } catch (err) {
    toast(err.message, true);
  }
});

document.getElementById("btn-run-update").addEventListener("click", () => {
  askConfirm(
    "Install AmneziaWG update",
    "Compile and swap the latest upstream binaries. Active peers will briefly reconnect when the interface reloads.",
    "Install update",
    async () => {
      try {
        const st = await api("/api/v1/system/amneziawg/update", { method: "POST" });
        renderUpdater(st);
        toast("Update started.");
      } catch (err) {
        toast(err.message, true);
      }
    }
  );
});

// ---------------- VPN Keys (Paginated) ----------------

let searchDebounce = null;
async function loadKeys() {
  const search = encodeURIComponent(document.getElementById("keys-search").value.trim());
  const status = encodeURIComponent(document.getElementById("keys-filter").value);
  const { page, pageSize } = pagerState.keys;
  try {
    const data = await api(`/api/v1/keys?status=${status}&search=${search}&page=${page}&page_size=${pageSize}`);
    keysCache = data.keys || [];
    const pg = data.pagination || { page: 1, page_size: pageSize, total: keysCache.length, total_pages: 1 };
    pagerState.keys.page = pg.page;

    document.getElementById("keys-count").textContent = `${pg.total.toLocaleString()} ${pg.total === 1 ? "key" : "keys"}`;
    const tbody = document.getElementById("keys-tbody");
    tbody.innerHTML = "";

    if (keysCache.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No VPN keys match the current filter.</td></tr>';
    } else {
      const frag = document.createDocumentFragment();
      for (const k of keysCache) {
        const cap = k.data_limit_bytes > 0 ? " / " + fmtBytes(k.data_limit_bytes) : "";
        const pct = k.data_limit_bytes > 0 ? Math.min(100, (k.total_bytes / k.data_limit_bytes) * 100) : 0;
        const bw = fmtBandwidth(k.download_limit_kbps, k.upload_limit_kbps);
        const statusLabel = String(k.status || "").replace("_", " ");
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td>
            <div class="cell-primary">${escapeHtml(k.name)}</div>
            <div class="cell-meta-row">
              <code class="mono">${escapeHtml(k.license_code)}</code>
              ${k.order_id ? `<span class="cell-sub">${escapeHtml(k.order_id)}</span>` : ""}
            </div>
          </td>
          <td>
            <code class="mono">${escapeHtml(k.allocated_ip)}</code>
            <div class="cell-meta-row">
              <span class="badge badge-${escapeHtml(k.status)}">${escapeHtml(statusLabel)}</span>
              ${k.online ? '<span class="badge badge-online">online</span>' : ""}
            </div>
          </td>
          <td class="nowrap">
            <div>${fmtBytes(k.total_bytes)}${cap}</div>
            ${k.data_limit_bytes > 0 ? `<div class="progress-bar" style="width:96px;height:4px;"><div class="progress-fill" style="width:${pct}%"></div></div>` : ""}
          </td>
          <td>
            <button
              type="button"
              class="bw-pill ${bw.limited ? "bw-pill-limited" : "bw-pill-unlimited"}"
              onclick="openBandwidthModal(${k.id})"
              aria-label="${escapeHtml(bw.aria)}"
              title="Adjust bandwidth limit"
            >
              ${ICON_GAUGE}
              <span>${escapeHtml(bw.label)}</span>
            </button>
          </td>
          <td class="nowrap" title="${escapeHtml(fmtDate(k.expires_at))}">${fmtDateShort(k.expires_at)}</td>
          <td>
            <div class="btn-group">
              <button type="button" class="btn btn-secondary btn-sm" onclick="viewKeyConfig(${k.id})">Config</button>
              <button type="button" class="btn btn-secondary btn-sm" onclick="openRenewModal(${k.id})">Renew</button>
              ${k.status === "active"
                ? `<button type="button" class="btn btn-warn btn-sm" onclick="toggleKey(${k.id}, 'suspend')">Suspend</button>`
                : `<button type="button" class="btn btn-ink btn-sm" onclick="toggleKey(${k.id}, 'resume')">Resume</button>`}
              <button type="button" class="btn btn-danger btn-sm" onclick="deleteKey(${k.id})">Revoke</button>
            </div>
          </td>`;
        frag.appendChild(tr);
      }
      tbody.appendChild(frag);
    }

    renderPagination(
      "keys-pager",
      pg,
      (nextPage) => {
        pagerState.keys.page = nextPage;
        loadKeys();
      },
      (nextSize) => {
        pagerState.keys.pageSize = nextSize;
        pagerState.keys.page = 1;
        loadKeys();
      }
    );
  } catch (err) {
    toast(err.message, true);
  }
}

document.getElementById("keys-search").addEventListener("input", () => {
  clearTimeout(searchDebounce);
  searchDebounce = setTimeout(() => {
    pagerState.keys.page = 1;
    loadKeys();
  }, 220);
});

document.querySelectorAll("#keys-filter-pills .filter-pill").forEach((pill) => {
  pill.addEventListener("click", () => {
    document.querySelectorAll("#keys-filter-pills .filter-pill").forEach((p) => p.classList.remove("active"));
    pill.classList.add("active");
    document.getElementById("keys-filter").value = pill.dataset.status || "all";
    pagerState.keys.page = 1;
    loadKeys();
  });
});

document.getElementById("btn-open-create-key").addEventListener("click", () => openModal("modal-create-key"));

document.getElementById("ck-plan").addEventListener("change", (e) => {
  const pid = parseInt(e.target.value, 10);
  const p = plansCache.find((x) => x.id === pid);
  if (p) {
    document.getElementById("ck-days").value = p.duration_days;
    document.getElementById("ck-gb").value = p.data_limit_gb ? p.data_limit_gb.toFixed(1) : 0;
    document.getElementById("ck-dl-mbps").value = p.download_limit_mbps ? fmtRateNum(p.download_limit_mbps) : 0;
    document.getElementById("ck-ul-mbps").value = p.upload_limit_mbps ? fmtRateNum(p.upload_limit_mbps) : 0;
  }
});

document.getElementById("create-key-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = document.getElementById("ck-submit-btn");
  btn.disabled = true;
  btn.textContent = "Generating...";
  try {
    const res = await api("/api/v1/keys", {
      method: "POST",
      body: JSON.stringify({
        name: document.getElementById("ck-name").value,
        order_id: document.getElementById("ck-order").value,
        count: parseInt(document.getElementById("ck-count").value, 10) || 1,
        plan_id: parseInt(document.getElementById("ck-plan").value, 10) || 0,
        duration_days: parseInt(document.getElementById("ck-days").value, 10) || 0,
        data_limit_gb: parseFloat(document.getElementById("ck-gb").value) || 0,
        download_limit_mbps: parseFloat(document.getElementById("ck-dl-mbps").value) || 0,
        upload_limit_mbps: parseFloat(document.getElementById("ck-ul-mbps").value) || 0,
      }),
    });
    closeModal("modal-create-key");
    e.target.reset();
    pagerState.keys.page = 1;
    loadKeys();
    if (res.id) {
      toast("Created key " + res.license_code + ".");
      showKeyConfigModal(res);
    } else {
      toast(`Created ${res.count} VPN keys.`);
    }
  } catch (err) {
    toast(err.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Generate keys";
  }
});

// ---------------- Per-Key Bandwidth Limiter Modal ----------------

const bwDlRange = document.getElementById("bw-dl-range");
const bwDlNum = document.getElementById("bw-dl-num");
const bwUlRange = document.getElementById("bw-ul-range");
const bwUlNum = document.getElementById("bw-ul-num");
const bwSync = document.getElementById("bw-sync");

function updatePresetHighlight() {
  const dl = parseFloat(bwDlNum.value) || 0;
  const ul = parseFloat(bwUlNum.value) || 0;
  document.querySelectorAll("#bw-presets .preset-chip").forEach((chip) => {
    const val = parseFloat(chip.dataset.mbps);
    chip.classList.toggle("active", Math.abs(dl - val) < 0.01 && Math.abs(ul - val) < 0.01);
  });
}

function setBwValues(dl, ul) {
  const safeDl = Math.max(0, Number(dl) || 0);
  const safeUl = Math.max(0, Number(ul) || 0);
  bwDlNum.value = fmtRateNum(safeDl);
  bwDlRange.value = Math.min(1000, safeDl);
  bwUlNum.value = fmtRateNum(safeUl);
  bwUlRange.value = Math.min(1000, safeUl);
  updatePresetHighlight();
}

bwDlRange.addEventListener("input", () => {
  const v = parseFloat(bwDlRange.value) || 0;
  bwDlNum.value = fmtRateNum(v);
  if (bwSync.checked) {
    bwUlNum.value = fmtRateNum(v);
    bwUlRange.value = Math.min(1000, v);
  }
  updatePresetHighlight();
});

bwDlNum.addEventListener("input", () => {
  const v = Math.max(0, parseFloat(bwDlNum.value) || 0);
  bwDlRange.value = Math.min(1000, v);
  if (bwSync.checked) {
    bwUlNum.value = fmtRateNum(v);
    bwUlRange.value = Math.min(1000, v);
  }
  updatePresetHighlight();
});

bwUlRange.addEventListener("input", () => {
  const v = parseFloat(bwUlRange.value) || 0;
  bwUlNum.value = fmtRateNum(v);
  if (bwSync.checked && Math.abs(v - (parseFloat(bwDlNum.value) || 0)) > 0.01) {
    bwSync.checked = false;
  }
  updatePresetHighlight();
});

bwUlNum.addEventListener("input", () => {
  const v = Math.max(0, parseFloat(bwUlNum.value) || 0);
  bwUlRange.value = Math.min(1000, v);
  if (bwSync.checked && Math.abs(v - (parseFloat(bwDlNum.value) || 0)) > 0.01) {
    bwSync.checked = false;
  }
  updatePresetHighlight();
});

bwSync.addEventListener("change", () => {
  if (bwSync.checked) {
    const v = parseFloat(bwDlNum.value) || 0;
    bwUlNum.value = fmtRateNum(v);
    bwUlRange.value = Math.min(1000, v);
    updatePresetHighlight();
  }
});

document.querySelectorAll("#bw-presets .preset-chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    const v = parseFloat(chip.dataset.mbps) || 0;
    bwSync.checked = true;
    setBwValues(v, v);
  });
});

function openBandwidthModal(id) {
  const k = keysCache.find((x) => x.id === id);
  if (!k) return;
  document.getElementById("bw-key-id").value = k.id;
  document.getElementById("bw-modal-sub").textContent = `${k.license_code}, ${k.name} (${k.allocated_ip})`;
  const dl = (k.download_limit_kbps || 0) / 1000;
  const ul = (k.upload_limit_kbps || 0) / 1000;
  bwSync.checked = Math.abs(dl - ul) < 0.01;
  setBwValues(dl, ul);
  openModal("modal-bandwidth");
}

document.getElementById("bandwidth-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const id = parseInt(document.getElementById("bw-key-id").value, 10);
  const dl = Math.max(0, parseFloat(bwDlNum.value) || 0);
  const ul = Math.max(0, parseFloat(bwUlNum.value) || 0);
  const btn = document.getElementById("bw-submit-btn");
  btn.disabled = true;
  btn.textContent = "Applying...";
  try {
    await api(`/api/v1/keys/${id}/bandwidth`, {
      method: "PUT",
      body: JSON.stringify({
        download_limit_mbps: dl,
        upload_limit_mbps: ul,
      }),
    });
    closeModal("modal-bandwidth");
    toast("Bandwidth limit updated.");
    loadKeys();
  } catch (err) {
    toast(err.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Apply bandwidth limit";
  }
});

// ---------------- Key Config, Renew, Toggle, Revoke ----------------

async function viewKeyConfig(id) {
  try {
    const k = await api("/api/v1/keys/" + id);
    showKeyConfigModal(k);
  } catch (err) {
    toast(err.message, true);
  }
}

function showKeyConfigModal(k) {
  document.getElementById("kc-title").textContent = `${k.license_code} (${k.name})`;
  const portalUrl = `${window.location.origin}/portal?code=${encodeURIComponent(k.license_code)}`;
  const linkEl = document.getElementById("kc-portal-link");
  linkEl.href = portalUrl;
  linkEl.textContent = portalUrl;
  document.getElementById("kc-conf").textContent = k.config || "";
  document.getElementById("kc-download-btn").href = `/api/v1/redeem/${encodeURIComponent(k.license_code)}/download`;
  document.getElementById("kc-copy-btn").onclick = () => {
    navigator.clipboard.writeText(k.config || "");
    toast("Configuration copied to clipboard.");
  };
  const canvas = document.getElementById("kc-qr");
  if (window.QRCode && k.config) {
    window.QRCode.toCanvas(canvas, k.config, { width: 210, margin: 1 });
  }
  openModal("modal-key-config");
}

async function toggleKey(id, action) {
  try {
    await api(`/api/v1/keys/${id}/${action}`, { method: "POST" });
    toast(action === "suspend" ? "Key suspended." : "Key resumed.");
    loadKeys();
  } catch (err) {
    toast(err.message, true);
  }
}

function openRenewModal(id) {
  const k = keysCache.find((x) => x.id === id);
  document.getElementById("rn-key-id").value = id;
  document.getElementById("rn-modal-sub").textContent = k ? `${k.license_code}, ${k.name}` : `Key #${id}`;
  document.getElementById("rn-days").value = 30;
  document.getElementById("rn-reset").checked = false;
  openModal("modal-renew-key");
}

document.getElementById("renew-key-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const id = parseInt(document.getElementById("rn-key-id").value, 10);
  const days = parseInt(document.getElementById("rn-days").value, 10) || 30;
  const reset = document.getElementById("rn-reset").checked;
  const btn = document.getElementById("rn-submit-btn");
  btn.disabled = true;
  try {
    await api(`/api/v1/keys/${id}/renew`, {
      method: "POST",
      body: JSON.stringify({ add_days: days, reset_traffic: reset }),
    });
    closeModal("modal-renew-key");
    toast("Key renewed.");
    loadKeys();
  } catch (err) {
    toast(err.message, true);
  } finally {
    btn.disabled = false;
  }
});

function deleteKey(id) {
  const k = keysCache.find((x) => x.id === id);
  const label = k ? `${k.license_code} (${k.name})` : `Key #${id}`;
  askConfirm(
    "Revoke VPN key",
    `Permanently revoke and delete ${label}. The peer will be removed from the interface immediately.`,
    "Revoke key",
    async () => {
      try {
        await api(`/api/v1/keys/${id}`, { method: "DELETE" });
        toast("Key revoked.");
        loadKeys();
      } catch (err) {
        toast(err.message, true);
      }
    }
  );
}

// ---------------- Commercial Plans (Paginated) ----------------

async function loadPlans() {
  const { page, pageSize } = pagerState.plans;
  try {
    const data = await api(`/api/v1/plans?page=${page}&page_size=${pageSize}`);
    plansCache = data.plans || [];
    const pg = data.pagination || { page: 1, page_size: pageSize, total: plansCache.length, total_pages: 1 };
    pagerState.plans.page = pg.page;

    const tbody = document.getElementById("plans-tbody");
    const sel = document.getElementById("ck-plan");
    tbody.innerHTML = "";
    sel.innerHTML = '<option value="0">Custom limits</option>';

    if (plansCache.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No commercial plans configured.</td></tr>';
    } else {
      const frag = document.createDocumentFragment();
      for (const p of plansCache) {
        const bw = fmtBandwidth(p.download_limit_kbps, p.upload_limit_kbps);
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td><code class="mono">${p.id}</code></td>
          <td>
            <div class="cell-primary">${escapeHtml(p.name)}</div>
            ${p.description ? `<div class="cell-sub">${escapeHtml(p.description)}</div>` : ""}
          </td>
          <td class="nowrap">${p.duration_days > 0 ? p.duration_days + " d" : "Lifetime"}</td>
          <td class="nowrap">${p.data_limit_bytes > 0 ? fmtBytes(p.data_limit_bytes) : "Unlimited"}</td>
          <td class="nowrap"><code class="mono">${escapeHtml(bw.label)}</code></td>
          <td class="nowrap">${fmtPrice(p.price ?? p.price_usd, p.currency)}</td>
          <td><button type="button" class="btn btn-danger btn-sm" onclick="deletePlan(${p.id})">Delete</button></td>`;
        frag.appendChild(tr);

        const opt = document.createElement("option");
        opt.value = p.id;
        opt.textContent = `${p.name} (${fmtPrice(p.price ?? p.price_usd, p.currency)})`;
        sel.appendChild(opt);
      }
      tbody.appendChild(frag);
    }

    renderPagination(
      "plans-pager",
      pg,
      (nextPage) => {
        pagerState.plans.page = nextPage;
        loadPlans();
      },
      (nextSize) => {
        pagerState.plans.pageSize = nextSize;
        pagerState.plans.page = 1;
        loadPlans();
      }
    );
  } catch (err) {
    toast(err.message, true);
  }
}

document.getElementById("plan-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/v1/plans", {
      method: "POST",
      body: JSON.stringify({
        name: document.getElementById("plan-name").value,
        description: document.getElementById("plan-desc").value,
        duration_days: parseInt(document.getElementById("plan-days").value, 10) || 0,
        data_limit_gb: parseFloat(document.getElementById("plan-gb").value) || 0,
        download_limit_mbps: parseFloat(document.getElementById("plan-dl-mbps").value) || 0,
        upload_limit_mbps: parseFloat(document.getElementById("plan-ul-mbps").value) || 0,
        price: parseFloat(document.getElementById("plan-price").value) || 0,
        currency: document.getElementById("plan-currency").value || "USD",
      }),
    });
    e.target.reset();
    document.getElementById("plan-days").value = 30;
    document.getElementById("plan-gb").value = 100;
    document.getElementById("plan-dl-mbps").value = 0;
    document.getElementById("plan-ul-mbps").value = 0;
    document.getElementById("plan-price").value = "5.99";
    document.getElementById("plan-currency").value = "USD";
    toast("Plan created.");
    loadPlans();
  } catch (err) {
    toast(err.message, true);
  }
});

function deletePlan(id) {
  askConfirm(
    "Delete commercial plan",
    `Remove plan #${id}. Existing keys created from this plan will not be affected.`,
    "Delete plan",
    async () => {
      try {
        await api("/api/v1/plans/" + id, { method: "DELETE" });
        toast("Plan deleted.");
        loadPlans();
      } catch (err) {
        toast(err.message, true);
      }
    }
  );
}

// ---------------- Protocol & SMTP / 2FA Settings ----------------

async function loadSettings() {
  try {
    const s = await api("/api/v1/settings");
    const map = {
      "set-endpoint": s.endpoint,
      "set-port": s.listen_port,
      "set-dns": s.dns,
      "set-mtu": s.mtu,
      "set-jc": s.jc,
      "set-jmin": s.jmin,
      "set-jmax": s.jmax,
      "set-s1": s.s1,
      "set-s2": s.s2,
      "set-s3": s.s3,
      "set-s4": s.s4,
      "set-h1": s.h1,
      "set-h2": s.h2,
      "set-h3": s.h3,
      "set-h4": s.h4,
      "set-i1": s.i1,
      "set-i2": s.i2,
      "set-i3": s.i3,
      "set-i4": s.i4,
      "set-i5": s.i5,
    };
    for (const [id, val] of Object.entries(map)) {
      document.getElementById(id).value = val ?? "";
    }
  } catch (err) {
    toast(err.message, true);
  }
}

document.getElementById("settings-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/v1/settings", {
      method: "PUT",
      body: JSON.stringify({
        endpoint: document.getElementById("set-endpoint").value,
        listen_port: parseInt(document.getElementById("set-port").value, 10),
        dns: document.getElementById("set-dns").value,
        mtu: parseInt(document.getElementById("set-mtu").value, 10),
        jc: parseInt(document.getElementById("set-jc").value, 10),
        jmin: parseInt(document.getElementById("set-jmin").value, 10),
        jmax: parseInt(document.getElementById("set-jmax").value, 10),
        s1: parseInt(document.getElementById("set-s1").value, 10),
        s2: parseInt(document.getElementById("set-s2").value, 10),
        s3: parseInt(document.getElementById("set-s3").value, 10),
        s4: parseInt(document.getElementById("set-s4").value, 10),
        h1: document.getElementById("set-h1").value,
        h2: document.getElementById("set-h2").value,
        h3: document.getElementById("set-h3").value,
        h4: document.getElementById("set-h4").value,
        i1: document.getElementById("set-i1").value,
        i2: document.getElementById("set-i2").value,
        i3: document.getElementById("set-i3").value,
        i4: document.getElementById("set-i4").value,
        i5: document.getElementById("set-i5").value,
        apply_now: true,
      }),
    });
    toast("Settings saved and tunnel restarted.");
  } catch (err) {
    toast(err.message, true);
  }
});

document.getElementById("btn-randomize-awg").addEventListener("click", () => {
  askConfirm(
    "Randomize obfuscation parameters",
    "Generate new S1 to S4 and H1 to H4 values and restart the tunnel. Existing clients will need updated configuration files.",
    "Randomize and apply",
    async () => {
      try {
        await api("/api/v1/settings/randomize", { method: "POST" });
        toast("Obfuscation randomized and tunnel restarted.");
        loadSettings();
      } catch (err) {
        toast(err.message, true);
      }
    }
  );
});

async function loadSmtpSettings() {
  try {
    const s = await api("/api/v1/settings/smtp");
    document.getElementById("smtp-twofa").checked = !!s.twofa_enabled;
    document.getElementById("smtp-admin-email").value = s.admin_email || "";
    document.getElementById("smtp-host").value = s.host || "";
    document.getElementById("smtp-port").value = s.port || 587;
    document.getElementById("smtp-security").value = s.security || "starttls";
    document.getElementById("smtp-user").value = s.username || "";
    const passEl = document.getElementById("smtp-pass");
    passEl.value = "";
    passEl.placeholder = s.password_set ? "Password saved (leave blank to keep)" : "SMTP password";
    document.getElementById("smtp-from-email").value = s.from_email || "";
    document.getElementById("smtp-from-name").value = s.from_name || "Marrow:VPN";
  } catch (err) {
    toast(err.message, true);
  }
}

document.getElementById("smtp-security").addEventListener("change", (e) => {
  const portEl = document.getElementById("smtp-port");
  if (e.target.value === "ssl" && (portEl.value === "587" || portEl.value === "25")) {
    portEl.value = "465";
  } else if (e.target.value === "starttls" && (portEl.value === "465" || portEl.value === "25")) {
    portEl.value = "587";
  }
});

function collectSmtpPayload() {
  return {
    twofa_enabled: document.getElementById("smtp-twofa").checked,
    admin_email: document.getElementById("smtp-admin-email").value.trim(),
    host: document.getElementById("smtp-host").value.trim(),
    port: parseInt(document.getElementById("smtp-port").value, 10) || 587,
    security: document.getElementById("smtp-security").value,
    username: document.getElementById("smtp-user").value.trim(),
    password: document.getElementById("smtp-pass").value,
    from_email: document.getElementById("smtp-from-email").value.trim(),
    from_name: document.getElementById("smtp-from-name").value.trim() || "Marrow:VPN",
  };
}

document.getElementById("smtp-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = document.getElementById("smtp-submit-btn");
  btn.disabled = true;
  btn.textContent = "Saving...";
  try {
    const res = await api("/api/v1/settings/smtp", {
      method: "PUT",
      body: JSON.stringify(collectSmtpPayload()),
    });
    toast(res.twofa_enabled ? "SMTP saved. Email 2FA is active." : "SMTP settings saved.");
    loadSmtpSettings();
  } catch (err) {
    toast(err.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Save SMTP and 2FA settings";
  }
});

document.getElementById("btn-test-smtp").addEventListener("click", async () => {
  const btn = document.getElementById("btn-test-smtp");
  btn.disabled = true;
  btn.textContent = "Sending...";
  try {
    const res = await api("/api/v1/settings/smtp/test", {
      method: "POST",
      body: JSON.stringify(collectSmtpPayload()),
    });
    toast(res.message || "Test email sent.");
  } catch (err) {
    toast("SMTP test failed: " + err.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Send test email";
  }
});

// ---------------- Storefront API Keys (Paginated) ----------------

async function loadApiKeys() {
  const { page, pageSize } = pagerState.apikeys;
  try {
    const data = await api(`/api/v1/api-keys?page=${page}&page_size=${pageSize}`);
    const list = data.api_keys || [];
    const pg = data.pagination || { page: 1, page_size: pageSize, total: list.length, total_pages: 1 };
    pagerState.apikeys.page = pg.page;

    const tbody = document.getElementById("apikeys-tbody");
    tbody.innerHTML = "";
    if (list.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No storefront API keys issued.</td></tr>';
    } else {
      const frag = document.createDocumentFragment();
      for (const k of list) {
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td class="cell-primary">${escapeHtml(k.name)}</td>
          <td><code class="mono">${escapeHtml(k.key_prefix)}...</code></td>
          <td><code class="mono">${escapeHtml(k.scopes)}</code></td>
          <td><span class="badge ${k.active ? "badge-active" : "badge-revoked"}">${k.active ? "active" : "revoked"}</span></td>
          <td class="nowrap">${fmtDate(k.last_used_at)}</td>
          <td>${k.active ? `<button type="button" class="btn btn-danger btn-sm" onclick="revokeApiKey(${k.id})">Revoke</button>` : ""}</td>`;
        frag.appendChild(tr);
      }
      tbody.appendChild(frag);
    }

    renderPagination(
      "apikeys-pager",
      pg,
      (nextPage) => {
        pagerState.apikeys.page = nextPage;
        loadApiKeys();
      },
      (nextSize) => {
        pagerState.apikeys.pageSize = nextSize;
        pagerState.apikeys.page = 1;
        loadApiKeys();
      }
    );
  } catch (err) {
    toast(err.message, true);
  }
}

document.getElementById("apikey-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const res = await api("/api/v1/api-keys", {
      method: "POST",
      body: JSON.stringify({ name: document.getElementById("apikey-name").value }),
    });
    document.getElementById("new-apikey-val").textContent = res.raw_key;
    document.getElementById("new-apikey-box").classList.remove("hidden");
    e.target.reset();
    pagerState.apikeys.page = 1;
    loadApiKeys();
  } catch (err) {
    toast(err.message, true);
  }
});

function revokeApiKey(id) {
  askConfirm(
    "Revoke API key",
    `Revoke API key #${id}. Integrations using this key will receive 401 errors immediately.`,
    "Revoke key",
    async () => {
      try {
        await api("/api/v1/api-keys/" + id, { method: "DELETE" });
        toast("API key revoked.");
        loadApiKeys();
      } catch (err) {
        toast(err.message, true);
      }
    }
  );
}

// ---------------- Audit Logs (Paginated & Searchable) ----------------

let auditDebounce = null;
async function loadAuditLogs() {
  const { page, pageSize } = pagerState.audit;
  const search = encodeURIComponent((document.getElementById("audit-search")?.value || "").trim());
  try {
    const data = await api(`/api/v1/audit-logs?search=${search}&page=${page}&page_size=${pageSize}`);
    const logs = data.logs || [];
    const pg = data.pagination || { page: 1, page_size: pageSize, total: logs.length, total_pages: 1 };
    pagerState.audit.page = pg.page;

    const countEl = document.getElementById("audit-count");
    if (countEl) countEl.textContent = `${pg.total.toLocaleString()} ${pg.total === 1 ? "entry" : "entries"}`;

    const tbody = document.getElementById("audit-tbody");
    tbody.innerHTML = "";
    if (logs.length === 0) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty-state">No audit entries match the current filter.</td></tr>';
    } else {
      const frag = document.createDocumentFragment();
      for (const l of logs) {
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td class="nowrap">${fmtDate(l.created_at)}</td>
          <td><code class="mono">${escapeHtml(l.actor)}</code></td>
          <td class="cell-primary nowrap">${escapeHtml(l.action)}</td>
          <td>${escapeHtml(l.details)}</td>`;
        frag.appendChild(tr);
      }
      tbody.appendChild(frag);
    }

    renderPagination(
      "audit-pager",
      pg,
      (nextPage) => {
        pagerState.audit.page = nextPage;
        loadAuditLogs();
      },
      (nextSize) => {
        pagerState.audit.pageSize = nextSize;
        pagerState.audit.page = 1;
        loadAuditLogs();
      }
    );
  } catch (err) {
    toast(err.message, true);
  }
}

document.getElementById("btn-refresh-audit").addEventListener("click", loadAuditLogs);
document.getElementById("audit-search").addEventListener("input", () => {
  clearTimeout(auditDebounce);
  auditDebounce = setTimeout(() => {
    pagerState.audit.page = 1;
    loadAuditLogs();
  }, 220);
});

// Boot
if (token) {
  showApp();
} else {
  loadCaptcha();
}
