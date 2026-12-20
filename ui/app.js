/* GSB APEX v10.0.10 — Developed by Kaan */
const state = {
  tab: "dashboard",
  dashboard: null,
  sessionStartedTs: null,
  pendingLoginAfterUnlock: null,
  radar: { interface: {}, aps: [], channels: { band_24: [], band_5: [] }, recommended: null, pinned_bssid: "" },
  radarFilter: "all", // Default ALL so 2.4 GHz, 5 GHz, GSB, and Mobile Hotspots all appear immediately!
  radarSearch: "",
  radarSort: "score",
  specBand: "24",
  radarAutoTimer: null,
  selectedBssid: null,
  radarAngle: 0,
  radarNodeCoords: [],
  booster: null,
  dns: null,
  dnsBench: {},
  logs: [],
  lastLogId: 0,
  logFilter: "ALL",
  pendingOtherDeviceAccId: null,
  diagRunning: false,
};

const TAB_TITLES = {
  dashboard: "Genel Bakış",
  radar: "Modem, RF Radar & Spektrum Analizörü",
  booster: "Evrensel Ağ Hızlandırma & Anlık Modlar",
  gamelab: "🎯 Oyun Bufferbloat & Ping Spike Arenası",
  cinemalab: "🎬 Film & Dizi Akış Bufferbloat Laboratuvarı",
  dns: "Evrensel DNS & Ağ Teşhisi",
  accounts: "Hesap Kasası (AES-256-GCM + DPAPI V2)",
  privacy: "🛡 Kod Bütünlüğü, Ağ Güvenliği & Gizlilik Merkezi",
  settings: "Ayarlar & Stil",
  logs: "Canlı Günlük",
};

const PROF_LABELS = {
  general_fast: "⚡ Genel Hızlı",
  cinema: "🎬 Sinema (BBR2)",
  gaming: "🎯 Oyun Modu",
  mobile: "📱 Mobil Hotspot",
  download: "🚀 İndirme",
  study: "🎓 Ders Modu",
  default: "↺ Varsayılan",
  balanced: "Standart",
};

const PROF_SHORT = {
  general_fast: "GENEL",
  cinema: "FİLM",
  gaming: "OYUN",
  mobile: "MOBİL",
  download: "HIZ",
  study: "DERS",
  default: "STD",
  balanced: "STD",
};

const QUICK_PROF_TITLES = {
  general_fast: "⚡ Genel Hızlı",
  cinema: "🎬 Sinema (BBR2)",
  gaming: "🎯 Oyun (Düşük Ping)",
  mobile: "📱 Mobil Hotspot",
  download: "🚀 İndirme",
};

const $ = (id) => document.getElementById(id);
const api = () => window.pywebview && window.pywebview.api;

/** Strict HTML entity escaper — prevents Wi-Fi SSID, process name, TLS CN, or log HTML/XSS injection. */
function esc(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Scales canvas backing store for Windows 125%/150%/200% HiDPI sharpness. */
function prepCanvas(canvas, logicalW, logicalH) {
  const dpr = Math.min(2, window.devicePixelRatio || 1);
  const targetW = Math.round(logicalW * dpr);
  const targetH = Math.round(logicalH * dpr);
  if (canvas.width !== targetW || canvas.height !== targetH) {
    canvas.width = targetW;
    canvas.height = targetH;
  }
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, logicalW, logicalH);
  return { ctx, w: logicalW, h: logicalH };
}

function toast(msg, type = "ok") {
  const stack = $("toastStack");
  const el = document.createElement("div");
  el.className = "toast" + (type === "warn" ? " warn" : type === "err" ? " err" : "");
  el.textContent = msg;
  stack.appendChild(el);
  setTimeout(() => { el.style.opacity = "0"; setTimeout(() => el.remove(), 220); }, 3600);
}

function fmtSpeed(kbps) {
  if (!kbps || kbps < 0.1) return "0 KB/s";
  if (kbps >= 1024) return (kbps / 1024).toFixed(2) + " MB/s";
  return Math.round(kbps) + " KB/s";
}

function fmtSec(sec) {
  if (!sec || sec <= 0) return "";
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

function fmtElapsedSession(sec) {
  const sTot = Math.max(0, Math.floor(Number(sec) || 0));
  const d = Math.floor(sTot / 86400);
  const h = Math.floor((sTot % 86400) / 3600);
  const m = Math.floor((sTot % 3600) / 60);
  const s = sTot % 60;
  if (d > 0) return `${d} gn ${String(h).padStart(2, "0")} sa ${String(m).padStart(2, "0")} dk ${String(s).padStart(2, "0")} sn`;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

function tickLiveSessionClock() {
  if (!state.sessionStartedTs) return;
  const elapsed = Math.max(0, Math.floor(Date.now() / 1000 - state.sessionStartedTs));
  const el = $("mSessionTime");
  if (el) el.textContent = fmtElapsedSession(elapsed);
}

function parseRemainingDaysFromStr(str) {
  if (!str) return null;
  let days = 0;
  const md = str.match(/(\d+)\s*(?:gn|gün|gun|day)/i);
  const mh = str.match(/(\d+)\s*(?:sa|saat|h\b)/i);
  if (md) days += Number(md[1]);
  if (mh) days += Number(mh[1]) / 24;
  return days > 0 ? days : null;
}

function computeRealQuotaForecast(quotaObj, fallbackSeries = []) {
  if (!quotaObj || quotaObj.remaining_gb == null) return null;
  const remGb = Number(quotaObj.remaining_gb) || 0;
  const usedGb = Number(quotaObj.used_gb) || 0;
  const pkgRemDays = parseRemainingDaysFromStr(quotaObj.remaining_time);
  let dailyGb = 0;
  if (quotaObj.start_date && usedGb > 0) {
    const m = quotaObj.start_date.match(/(\d{2})[.\/-](\d{2})[.\/-](\d{4})/);
    if (m) {
      const startDt = new Date(Number(m[3]), Number(m[2]) - 1, Number(m[1]));
      const elapsedDays = Math.max(1, (Date.now() - startDt.getTime()) / 86400000);
      dailyGb = usedGb / elapsedDays;
    }
  }
  if (dailyGb <= 0 && fallbackSeries.length) {
    dailyGb = fallbackSeries.reduce((a, b) => a + (b.gb || 0), 0) / fallbackSeries.length;
  }
  const budgetGb = (Number(quotaObj.daily_budget_mb) || 0) / 1024;
  if (remGb <= 0.01) {
    return { text: "Kota tükendi", badge: "✗ Tükendi", cls: "bad", pacePct: 100 };
  }
  if (dailyGb <= 0.005) {
    return { text: "Çok düşük kullanım • Ay sonuna rahat yeter", badge: "✓ Rahat Yeter", cls: "ok", pacePct: 12 };
  }
  const estDays = Math.min(999, remGb / dailyGb);
  const dailyStr = dailyGb >= 1 ? `${dailyGb.toFixed(2)} GB/gn` : `${Math.round(dailyGb * 1024)} MB/gn`;
  const pacePct = budgetGb > 0 ? Math.max(8, Math.min(100, Math.round((dailyGb / budgetGb) * 65))) : 40;
  if (pkgRemDays != null) {
    if (estDays >= pkgRemDays * 1.15) {
      return { text: `~${Math.round(estDays)} gün (Ort. ${dailyStr})`, badge: "✓ Ay Sonuna Yeter", cls: "ok", pacePct };
    }
    if (estDays >= pkgRemDays * 0.85) {
      return { text: `~${Math.round(estDays)} gün (Ort. ${dailyStr})`, badge: "⚠ Sınırda", cls: "warn", pacePct };
    }
    const shortDays = Math.max(1, Math.round(pkgRemDays - estDays));
    return { text: `~${Math.round(estDays)} gün (Ort. ${dailyStr}) • ~${shortDays} gn erken bitebilir`, badge: "⚠ Hızlı Tüketim", cls: "bad", pacePct: Math.min(100, Math.max(78, pacePct)) };
  }
  return { text: `~${Math.round(estDays)} gün (Ort. ${dailyStr})`, badge: `~${Math.round(estDays)} Gün`, cls: estDays >= 10 ? "ok" : "warn", pacePct };
}

function setRing(elId, pct) {
  const c = $(elId);
  if (!c) return;
  const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
  c.style.strokeDashoffset = (314.16 * (1 - clamped / 100)).toFixed(2);
}

function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme || "komuta");
  document.querySelectorAll("[data-theme-pick]").forEach((b) => b.classList.toggle("active", b.dataset.themePick === theme));
}

function applyViewMode(mode) {
  document.body.classList.toggle("simple-mode", mode === "simple");
  document.querySelectorAll("#viewModeSwitch .seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.mode === mode));
}

/* ============== ACTIVE MODE CHECKMARK SYNC (GLOBAL) ============== */
function syncActiveModeBadges(profileKey) {
  const pk = profileKey || "balanced";
  const lbl = PROF_LABELS[pk] || "Standart";

  // Topbar persistent active mode pill
  $("topActiveModePill").textContent = `✓ ${lbl}`;
  $("navModeShort").textContent = PROF_SHORT[pk] || "STD";
  $("dashBoostMeta").textContent = `✓ ${lbl}`;

  // Dashboard Quick Mode Strip buttons with live ✓ checkmark
  document.querySelectorAll("[data-quick-prof]").forEach((btn) => {
    const p = btn.dataset.quickProf;
    const isAct = p === pk;
    btn.classList.toggle("active", isAct);
    btn.textContent = (isAct ? "✓ " : "") + (QUICK_PROF_TITLES[p] || p);
  });

  // Booster 6 Profile Cards with ✓ AKTİF badge & ✓ Şu An Aktif button
  document.querySelectorAll(".profile-card").forEach((card) => {
    const isAct = card.dataset.profile === pk;
    card.classList.toggle("active", isAct);
    const btn = card.querySelector(".prof-btn");
    if (btn) btn.textContent = isAct ? "✓ Şu An Aktif" : (btn.dataset.defaultTxt || "Uygula");
  });

  // Dedicated Gaming & Cinema Bufferbloat Lab profile buttons
  const gBtn = $("btnGameApplyProf");
  if (gBtn) {
    const gAct = pk === "gaming";
    gBtn.textContent = gAct ? "✓ Oyun Profili Aktif" : "🎯 Oyun Profilini Uygula";
    gBtn.classList.toggle("active", gAct);
  }
  const cBtn = $("btnCinemaApplyProf");
  if (cBtn) {
    const cAct = pk === "cinema";
    cBtn.textContent = cAct ? "✓ Sinema (BBR2) Aktif" : "🎬 Sinema (BBR2) Uygula";
    cBtn.classList.toggle("active", cAct);
  }
}

async function applyProfileInstant(profileKey, triggerBtn = null) {
  const orig = triggerBtn ? triggerBtn.textContent : "";
  if (triggerBtn) { triggerBtn.disabled = true; triggerBtn.textContent = "⚡ Uygulanıyor..."; }
  let applied = false;
  try {
    const res = await api().apply_boost_profile(profileKey);
    if (res && res.ok) {
      applied = true;
      syncActiveModeBadges(profileKey);
      if (state.tab === "booster" && res.state) renderBooster({ state: res.state, active_apps: state.booster?.active_apps || [] });
      toast(`✓ ${PROF_LABELS[profileKey] || profileKey} aktif! (${res.elapsed_s ?? "0.6"} sn)`);
      pollDashboard();
    } else {
      toast((res && res.message) || "Profil uygulanamadı (Yönetici izni gerekir).", "err");
    }
  } catch (err) {
    toast("Profil uygulanırken beklenmeyen bir hata oluştu.", "err");
  } finally {
    if (triggerBtn) {
      triggerBtn.disabled = false;
      if (!applied) triggerBtn.textContent = orig;
    }
  }
}

/* ============== NAVIGATION ============== */
function switchTab(tab) {
  state.tab = tab;
  $("pageTitle").textContent = TAB_TITLES[tab] || "GSB APEX";
  document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".tab-view").forEach((v) => v.classList.toggle("active", v.id === "view-" + tab));

  if (tab === "radar") {
    const needActive = !state.radar.aps || state.radar.aps.length <= 1;
    loadRadar(needActive);
  }
  else if (tab === "booster") loadBooster();
  else if (tab === "gamelab") loadLabHistory("gaming");
  else if (tab === "cinemalab") loadLabHistory("cinema");
  else if (tab === "dns") loadDns();
  else if (tab === "accounts") loadAccounts();
  else if (tab === "privacy") loadSecurityReport();
  else if (tab === "logs") pollLogs();
}

function syncDemoButton(on) {
  const btn = $("btnDemoMode");
  if (!btn) return;
  btn.classList.toggle("active", !!on);
  btn.textContent = on ? "Anonim: AÇIK" : "Anonim";
}

function renderUpdateProgress(prog) {
  const wrap = $("updProgressWrap");
  if (!wrap) return;
  if (!prog || (!prog.active && prog.stage !== "swapping")) {
    wrap.style.display = "none";
    return;
  }
  wrap.style.display = "flex";
  const pct = Math.max(2, Math.min(100, Number(prog.pct) || 0));
  $("updProgressBar").style.width = `${pct}%`;
  $("updProgressTxt").textContent = prog.message || `İndiriliyor... %${pct}`;
}

function renderUpdateBanner(upd) {
  const box = $("globalUpdateBanner");
  if (!box) return;
  if (!upd || !upd.update_available || upd.dismissed) {
    box.style.display = "none";
    return;
  }
  $("updVerBadge").textContent = `Yeni Sürüm: ${upd.latest_version || ""}`;
  $("updSizeLabel").textContent = upd.size_mb ? `~${upd.size_mb} MB` : "SHA-256 Doğrulamalı";
  $("updNotesText").textContent = upd.notes || "Resmi GitHub sürümü mevcut (SHA-256 doğrulamalı).";
  if (upd.progress) renderUpdateProgress(upd.progress);
  box.style.display = "block";
}

/* ============== DASHBOARD ============== */
function renderDashboard(data) {
  if (!data) return;
  state.dashboard = data;
  const p = data.portal || {};
  const iface = data.interface || {};
  const ad = data.active_adapter || {};
  const tr = data.traffic || {};
  const st = data.stability || {};
  const set = data.settings || {};
  const accs = data.accounts || { accounts: [], active_id: null };

  applyTheme(set.theme || "komuta");
  applyViewMode(set.view_mode || "advanced");
  syncActiveModeBadges(set.active_boost_profile || "balanced");
  syncDemoButton(!!set.privacy_demo_mode);

  $("navApCount").textContent = data.total_ap_count || state.radar.total_count || data.gsb_ap_count || 0;
  $("navAccCount").textContent = (accs.accounts || []).length;
  $("sidebarAutoPilot").checked = !!set.auto_pilot;
  $("apDot").classList.toggle("on", !!set.auto_pilot);

  // Security badges & Global Anti-Tamper Banner
  const secScore = data.security_score ?? (data.integrity_ok ? 100 : 20);
  const secOk = !!data.integrity_ok;
  $("navSecBadge").textContent = secOk ? `${secScore}` : "!";
  $("topSecPill").textContent = secOk ? `✓ Güvenli ${secScore}/100` : "⚠ BÜTÜNLÜK İHLALİ";
  $("topSecPill").className = secOk ? "pill subtle mono" : "pill err mono";
  const tb = $("globalTamperBanner");
  if (tb) tb.style.display = secOk ? "none" : "block";
  renderUpdateBanner(data.update);

  const topConn = $("topConnBadge");
  if (p.connected) { topConn.textContent = "GSB Wi-Fi Bağlı"; topConn.className = "pill"; }
  else if (p.internet_ok || st.avg_ping != null) { topConn.textContent = ad.label || "İnternet Aktif"; topConn.className = "pill"; }
  else if (iface.state === "connected") { topConn.textContent = "Giriş Bekleniyor"; topConn.className = "pill warn"; }
  else { topConn.textContent = "Bağlantı Yok"; topConn.className = "pill err"; }

  const hs = data.health_score ?? 0;
  $("topHealthPill").textContent = `Sağlık: ${hs}/100`;
  $("topHealthPill").className = hs >= 75 ? "pill mono" : hs >= 45 ? "pill warn mono" : "pill err mono";

  const activeAcc = (accs.accounts || []).find((a) => a.is_active);
  if (accs.locked) {
    $("topAccountLabel").textContent = `🔒 Kasa Kilitli (${(accs.accounts || []).length} Hesap)`;
  } else {
    $("topAccountLabel").textContent = activeAcc ? `${activeAcc.label} (${activeAcc.masked_tc})` : "Hesap Ekle";
  }

  const hero = $("heroCard");
  const isOnline = !!(p.connected || p.internet_ok || st.avg_ping != null);
  hero.classList.toggle("offline", !isOnline);
  $("heroDot").classList.toggle("on", isOnline);
  $("heroTitle").textContent = p.connected ? "GSB Wi-Fi Oturumu Aktif" : isOnline ? `${ad.label || "İnternet"} Bağlantısı Aktif` : "İnternet / GSB Oturumu Kapalı";
  $("heroSub").textContent = p.connected
    ? `İnternet doğrulandı • Canlı kota & osiloskop izleniyor${p.portal_ip ? " (" + p.portal_ip + ")" : ""}`
    : isOnline
      ? `Tüm hızlandırma, Oyun/Film Bufferbloat ve RF araçları aktif${ad.gateway ? " • Gateway: " + ad.gateway : ""}`
      : "GSB Wi-Fi, Mobil Hotspot veya Ethernet bağlantısını kontrol edin";

  const portalRealUser = p.user_name || "";
  $("mUser").textContent = portalRealUser
    ? (activeAcc ? `${portalRealUser} (${activeAcc.label})` : portalRealUser)
    : (activeAcc ? activeAcc.full_name || activeAcc.label : ad.label || "--");
  if (p.connected && p.session_started_ts) {
    state.sessionStartedTs = Number(p.session_started_ts);
    tickLiveSessionClock();
  } else {
    state.sessionStartedTs = null;
    $("mSessionTime").textContent = p.session_time || "--:--:--";
  }
  $("mLoginTime").textContent = p.connected ? (p.login_time || "--") : (ad.label || "--");

  const latestPing = st.avg_ping != null ? `${st.avg_ping} ms` : (p.latency_ms != null ? `${p.latency_ms} ms` : "-- ms");
  const tmrText = data.logout_remaining_sec > 0 ? ` • ⏱ ${fmtSec(data.logout_remaining_sec)}` : "";
  $("mLatencyTimer").textContent = `${latestPing} • %${st.loss_pct ?? 0}${tmrText}`;

  document.querySelectorAll("#quickTimerGroup .seg-btn").forEach((b) => b.classList.toggle("active", Number(b.dataset.mins) === Number(set.auto_logout_minutes || 0)));

  const series = tr.daily_series || [];
  const gq = p.general_quota;
  if (gq) {
    $("gqDates").textContent = `${gq.start_date || "--"} - ${gq.end_date || "--"}`;
    $("gqPct").textContent = `${gq.percent_remaining}%`;
    $("gqRemVal").textContent = gq.remaining_gb.toFixed(2);
    $("gqTotal").textContent = `${gq.total_gb.toFixed(2)} GB`;
    $("gqUsed").textContent = `${gq.used_gb.toFixed(2)} GB`;
    $("gqBudget").textContent = `${gq.daily_budget_mb} MB/gün`;
    $("gqRemTime").textContent = gq.remaining_time || "--";
    setRing("gqRing", gq.percent_remaining);
    const gFc = computeRealQuotaForecast(gq, series);
    if (gFc) {
      $("gqForecast").textContent = gFc.text;
      $("gqVerdictBadge").textContent = gFc.badge;
      $("gqVerdictBadge").className = gFc.cls === "ok" ? "pill mono" : gFc.cls === "warn" ? "pill warn mono" : "pill err mono";
      $("gqPaceFill").className = `qf-fill ${gFc.cls}`;
      $("gqPaceFill").style.width = `${gFc.pacePct}%`;
    }
  } else {
    $("gqDates").textContent = "GSB Wi-Fi oturumunda otomatik eşitlenir";
    $("gqPct").textContent = "--%"; $("gqRemVal").textContent = "--";
    $("gqTotal").textContent = "-- GB"; $("gqUsed").textContent = "-- GB";
    $("gqBudget").textContent = "-- MB/gün"; $("gqRemTime").textContent = "--";
    $("gqForecast").textContent = "GSB oturumu bekleniyor";
    $("gqVerdictBadge").textContent = "--"; $("gqVerdictBadge").className = "pill subtle mono";
    $("gqPaceFill").style.width = "0%";
    setRing("gqRing", 0);
  }

  const sq = p.social_quota;
  if (sq) {
    $("sqDates").textContent = `${sq.start_date || "--"} - ${sq.end_date || "--"}`;
    $("sqPct").textContent = `${sq.percent_remaining}%`;
    $("sqRemVal").textContent = sq.remaining_gb.toFixed(2);
    $("sqTotal").textContent = `${sq.total_gb.toFixed(2)} GB`;
    $("sqUsed").textContent = sq.used_mb >= 1024 ? `${sq.used_gb.toFixed(2)} GB` : `${Math.round(sq.used_mb)} MB`;
    $("sqBudget").textContent = `${sq.daily_budget_mb} MB/gün`;
    const sFc = computeRealQuotaForecast(sq, []);
    $("sqForecast").textContent = sFc ? sFc.text : "--";
    setRing("sqRing", sq.percent_remaining);
  } else {
    $("sqDates").textContent = "PC günlük veri sayacı her ağda aktif";
    $("sqPct").textContent = "--%"; $("sqRemVal").textContent = "--";
    $("sqTotal").textContent = "-- GB"; $("sqUsed").textContent = "-- MB";
    $("sqBudget").textContent = "-- MB/gün"; $("sqForecast").textContent = "--";
    setRing("sqRing", 0);
  }

  $("localTodayGb").textContent = `${(tr.today_gb || 0).toFixed(2)} GB`;
  $("lastSyncTime").textContent = p.last_sync ? `Eşitlendi: ${p.last_sync}` : "Canlı";

  const barsBox = $("dailyBarsBox");
  if (barsBox) {
    const maxGb = Math.max(1.0, ...series.map((d) => d.gb || 0));
    barsBox.innerHTML = series.length
      ? series.map((d, idx) => {
          const pct = Math.max(10, Math.round(((d.gb || 0) / maxGb) * 100));
          const isToday = idx === series.length - 1;
          return `<div class="d-bar-col${isToday ? " today" : ""}" title="${esc(d.date)}: ${esc(d.gb)} GB"><div class="d-bar-fill" style="height:${pct}%"></div><span class="d-bar-lbl mono">${esc(d.label || d.date.slice(5))}</span></div>`;
        }).join("")
      : `<div class="muted" style="font-size:11px">Günlük kullanım verisi birikiyor...</div>`;
  }
  $("liveRx").textContent = fmtSpeed(tr.rx_kbps);
  $("liveTx").textContent = fmtSpeed(tr.tx_kbps);
  $("sessionMbPill").textContent = `Oturum: ${(tr.session_mb || 0).toFixed(1)} MB`;
  drawTrafficChart(tr.history || []);

  if (data.speed_test && data.speed_test.ok) {
    $("stDl").textContent = `${data.speed_test.download_mbps} Mbps`;
    $("stUl").textContent = `${data.speed_test.upload_mbps} Mbps`;
    $("stPing").textContent = `${data.speed_test.ping_ms} ms (±${data.speed_test.jitter_ms})`;
  }

  $("dashWifiMeta").textContent = iface.state === "connected"
    ? `${iface.ssid} (${iface.bssid}) • Sinyal %${iface.signal} • ${iface.band} Ch ${iface.channel} • ${iface.rx_rate} Mbps`
    : `${ad.label || "Bağlı değil"} • ${ad.link_speed || ""}`;
  $("stabAvgPing").textContent = st.avg_ping != null ? `${st.avg_ping} ms (±${st.jitter})` : "-- ms";
  $("dashPinStatus").textContent = data.detected_game ? `🎮 ${data.detected_game}` : set.pinned_bssid ? `📌 ${set.pinned_bssid.slice(-8)}` : "Serbest";
  drawStabilityChart(st.history || []);
  syncSettingsControls(set);
}

/* ============== TRAFFIC & STABILITY CHARTS ============== */
function drawTrafficChart(history) {
  const canvas = $("trafficCanvas");
  if (!canvas) return;
  const { ctx, w, h } = prepCanvas(canvas, 520, 100);
  const cs = getComputedStyle(document.documentElement);
  const accent = cs.getPropertyValue("--accent").trim() || "#34c785";
  const blue = cs.getPropertyValue("--blue").trim() || "#52a8ff";
  const border = cs.getPropertyValue("--border").trim() || "#28323f";
  ctx.strokeStyle = border; ctx.lineWidth = 1; ctx.setLineDash([4, 4]);
  for (let i = 1; i <= 2; i++) { const y = (h / 3) * i; ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke(); }
  ctx.setLineDash([]);
  if (!history.length) return;
  const maxVal = Math.max(64, ...history.map((p) => Math.max(p.rx, p.tx))) * 1.15;
  const stepX = w / 59, offset = 60 - history.length;
  function plot(key, color, fillAlpha) {
    ctx.beginPath();
    history.forEach((pt, idx) => { const x = (offset + idx) * stepX, y = h - 8 - (pt[key] / maxVal) * (h - 18); if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y); });
    ctx.strokeStyle = color; ctx.lineWidth = 2; ctx.stroke();
    if (fillAlpha) { ctx.lineTo((offset + history.length - 1) * stepX, h); ctx.lineTo(offset * stepX, h); ctx.closePath(); ctx.globalAlpha = fillAlpha; ctx.fillStyle = color; ctx.fill(); ctx.globalAlpha = 1; }
  }
  plot("tx", blue, 0.1); plot("rx", accent, 0.16);
  // Crisp Y-axis max scale & legend overlay
  ctx.fillStyle = cs.getPropertyValue("--text-muted").trim() || "#8a99ab";
  ctx.font = "10px Consolas";
  ctx.fillText(`Maks: ${fmtSpeed(maxVal)}`, 6, 13);
  ctx.fillStyle = accent; ctx.fillText("● ↓ İndirme", w - 134, 13);
  ctx.fillStyle = blue; ctx.fillText("● ↑ Yükleme", w - 66, 13);
}

function drawStabilityChart(history) {
  const canvas = $("stabilityCanvas");
  if (!canvas) return;
  const { ctx, w, h } = prepCanvas(canvas, 520, 100);
  const cs = getComputedStyle(document.documentElement);
  const gold = cs.getPropertyValue("--gold").trim() || "#e5b84b";
  const accent = cs.getPropertyValue("--accent").trim() || "#34c785";
  const danger = cs.getPropertyValue("--danger").trim() || "#e25858";
  const border = cs.getPropertyValue("--border").trim() || "#28323f";
  ctx.strokeStyle = border; ctx.lineWidth = 1; ctx.setLineDash([4, 4]);
  for (let i = 1; i <= 2; i++) { const y = (h / 3) * i; ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke(); }
  ctx.setLineDash([]);
  if (!history.length) return;
  const stepX = w / 44, offset = 45 - history.length;
  ctx.beginPath();
  history.forEach((pt, idx) => { const x = (offset + idx) * stepX, y = h - 8 - ((pt.signal || 0) / 100) * (h - 18); if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y); });
  ctx.strokeStyle = accent; ctx.lineWidth = 1.4; ctx.globalAlpha = 0.55; ctx.stroke(); ctx.globalAlpha = 1;
  const validPings = history.map((p) => p.ping).filter((v) => v != null);
  const maxPing = Math.max(120, ...validPings) * 1.15;
  ctx.beginPath();
  let started = false;
  history.forEach((pt, idx) => {
    const x = (offset + idx) * stepX;
    if (pt.ping == null) { ctx.fillStyle = danger; ctx.fillRect(x - 1.5, 6, 3, h - 12); started = false; return; }
    const y = h - 8 - (pt.ping / maxPing) * (h - 18);
    if (!started) { ctx.moveTo(x, y); started = true; } else ctx.lineTo(x, y);
  });
  ctx.strokeStyle = gold; ctx.lineWidth = 2; ctx.stroke();
  ctx.fillStyle = cs.getPropertyValue("--text-muted").trim() || "#8a99ab";
  ctx.font = "10px Consolas";
  ctx.fillText(`Ölçek: ${Math.round(maxPing)} ms`, 6, 13);
  ctx.fillStyle = gold; ctx.fillText("● Ping (ms)", w - 134, 13);
  ctx.fillStyle = accent; ctx.fillText("● Sinyal %", w - 64, 13);
}

/* ============== SUPERCHARGED RF RADAR & SPECTRUM ============== */
async function loadRadar(active = false, deep = false, autoTrigger = false) {
  if (!api()) return;
  if (deep) { $("btnDeepScan").disabled = true; $("btnDeepScan").textContent = "📡 Derin Taranıyor..."; }
  else if (active && !autoTrigger) { $("btnActiveScan").disabled = true; $("btnActiveScan").textContent = "Taranıyor..."; }
  try {
    const res = await api().scan_wifi(active, deep, autoTrigger);
    state.radar = res;
    $("navApCount").textContent = res.total_count || 0;
    $("cntAll").textContent = res.total_count || 0;
    $("cntGsb").textContent = res.gsb_count || 0;
    $("cnt5").textContent = res.count_5 || 0;
    $("cnt24").textContent = res.count_24 || 0;
    $("cntLte").textContent = res.lte_count || 0;
    $("cntHotspot").textContent = res.hotspot_count || 0;
    const locBox = $("radarLocationBanner");
    if (locBox) {
      if (res.location_denied) {
        locBox.style.display = "flex";
        $("radarLocationMsg").textContent = "⚠ " + (res.location_note || "Windows Konum İzni kapalı — Ayarlar → Gizlilik ve güvenlik → Konum'u açın.");
      } else {
        locBox.style.display = "none";
      }
    }
    const noteBox = $("band24NoteBox");
    if (res.band24_note) { noteBox.style.display = "block"; noteBox.textContent = "ℹ " + res.band24_note; }
    else { noteBox.style.display = "none"; }
    if (!state.selectedBssid && res.recommended) state.selectedBssid = res.recommended.bssid;
    renderRadarList();
    drawSpectrumCanvas();
  } catch (e) {
    toast(`RF tarama hatası: ${(e && e.message) || "Wi-Fi adaptörü okunamadı."}`, "err");
  } finally {
    $("btnActiveScan").disabled = false; $("btnActiveScan").textContent = "◎ Hızlı RF Tara";
    $("btnDeepScan").disabled = false; $("btnDeepScan").textContent = "📡 Derin Bina Taraması (Maks Menzil)";
  }
}

function getFilteredAps() {
  let aps = [...(state.radar.aps || [])];
  if (state.radarFilter === "gsb") aps = aps.filter((a) => a.is_gsb);
  else if (state.radarFilter === "5ghz") aps = aps.filter((a) => (a.band || "").includes("5") || (a.band || "").includes("6"));
  else if (state.radarFilter === "24ghz") aps = aps.filter((a) => (a.band || "").includes("2.4"));
  else if (state.radarFilter === "lte") aps = aps.filter((a) => a.is_lte_router);
  else if (state.radarFilter === "hotspot") aps = aps.filter((a) => a.is_hotspot);

  const q = (state.radarSearch || "").trim().toLowerCase();
  if (q) {
    aps = aps.filter((a) =>
      (a.ssid || "").toLowerCase().includes(q) ||
      (a.bssid || "").toLowerCase().includes(q) ||
      (a.vendor || "").toLowerCase().includes(q) ||
      String(a.channel || "").includes(q)
    );
  }

  if (state.radarSort === "signal") aps.sort((a, b) => b.signal - a.signal);
  else if (state.radarSort === "band5") aps.sort((a, b) => (((b.band || "").includes("5") ? 1 : 0) - ((a.band || "").includes("5") ? 1 : 0)) || (b.signal - a.signal));
  else if (state.radarSort === "dist") aps.sort((a, b) => (a.distance_m || 99) - (b.distance_m || 99));
  else aps.sort((a, b) => (b.score - a.score) || (b.signal - a.signal));
  return aps;
}

function renderRadarList() {
  const aps = getFilteredAps();
  const pinned = (state.radar.pinned_bssid || "").toLowerCase();
  $("radarApBadge").textContent = `${aps.length} AP`;
  const rec = state.radar.recommended;
  const ch24Str = state.radar.best_ch_24 != null ? `Ch ${state.radar.best_ch_24}` : "veri yok";
  const ch5Str = state.radar.best_ch_5 != null ? `Ch ${state.radar.best_ch_5}` : "veri yok";
  const chHint = (state.radar.best_ch_24 != null || state.radar.best_ch_5 != null) ? ` • En Boş: 2.4G ${ch24Str} / 5G ${ch5Str}` : "";
  const recRange = rec ? (rec.range_label ? `${rec.range_label} (tahmini)` : "yakınlık veri yok") : "";
  $("radarRecLine").textContent = rec
    ? `Önerilen: ${rec.ssid} (${rec.band}, %${rec.signal}, ${recRange}, Ch ${rec.channel}, Skor ${rec.score})${chHint}${pinned ? " • 📌 " + pinned : ""}`
    : "Önerilen modem bulunamadı";

  const list = $("apList");
  if (!aps.length) { list.innerHTML = `<div class="empty-msg">Bu filtre/aramaya uyan erişim noktası yok. "Aktif RF Tara" butonuna basın.</div>`; updateSelectedApCard(null); return; }
  if (!aps.some((a) => a.bssid === state.selectedBssid)) state.selectedBssid = aps[0].bssid;

  list.innerHTML = aps.map((ap) => {
    const bandCls = (ap.band || "").includes("5") ? "band5" : "band24";
    const utilStr = ap.utilization != null ? `Yoğunluk: %${ap.utilization}` : "Yoğunluk: --";
    const staStr = ap.stations != null ? `Cihaz: ${ap.stations}` : "Cihaz: --";
    const isPin = pinned && pinned === ap.bssid.toLowerCase();
    return `
      <div class="ap-item${ap.bssid === state.selectedBssid ? " selected" : ""}${ap.is_connected ? " connected" : ""}" data-bssid="${esc(ap.bssid)}">
        <div>
          <div class="ap-top">
            <span class="ap-ssid">${esc(ap.ssid)}</span>
            <span class="tag ${bandCls}">${esc(ap.band || "?")}</span>
            ${ap.is_lte_router ? '<span class="tag lte">📡 4.5G/5G MODEM</span>' : ""}
            ${ap.is_hotspot ? '<span class="tag hotspot">📱 HOTSPOT</span>' : ""}
            ${ap.is_cached ? `<span class="tag">Önbellek (${esc(ap.age_sec)}s)</span>` : ""}
            ${ap.is_recommended ? '<span class="tag rec">ÖNERİLEN</span>' : ""}
            ${ap.is_connected ? '<span class="tag conn">✓ BAĞLI</span>' : ""}
            ${isPin ? '<span class="tag rec">📌 KİLİTLİ</span>' : ""}
          </div>
          <div class="ap-meta-row mono">
            <span class="ap-meta-chip">${esc(ap.bssid)}</span>
            <span class="ap-meta-chip">${esc(ap.vendor || "AP")}</span>
            <span class="ap-meta-chip">Sinyal %${esc(ap.signal)} (${esc(ap.rssi)} dBm • ~SNR ${esc(ap.snr_db ?? "--")}dB (tahmini) • ${esc(ap.range_label || "yakınlık veri yok")})</span>
            <span class="ap-meta-chip">Ch ${esc(ap.channel)} (${esc(ap.radio || "?")})</span>
            <span class="ap-meta-chip">${esc(staStr)}</span>
            <span class="ap-meta-chip">${esc(utilStr)}</span>
          </div>
        </div>
        <div class="ap-right">
          <span class="score-pill">${esc(ap.score)}</span>
          <button class="btn-outline sm" data-connect-bssid="${esc(ap.bssid)}" data-connect-ssid="${esc(ap.ssid)}">${ap.is_connected ? "Yenile" : "Bağlan"}</button>
        </div>
      </div>`;
  }).join("");

  list.querySelectorAll(".ap-item").forEach((row) => row.addEventListener("click", (e) => { if (e.target.closest("button")) return; state.selectedBssid = row.dataset.bssid; renderRadarList(); }));
  list.querySelectorAll("[data-connect-bssid]").forEach((btn) => btn.addEventListener("click", () => connectSpecificBssid(btn.dataset.connectSsid, btn.dataset.connectBssid)));
  updateSelectedApCard(aps.find((a) => a.bssid === state.selectedBssid) || aps[0]);
}

function updateSelectedApCard(ap) {
  const btn = $("btnConnectSelected"), pinBtn = $("btnPinSelected");
  if (!ap) {
    $("selSsid").textContent = "Modem seçilmedi"; $("selMeta").textContent = "--"; $("selScore").textContent = "--";
    $("selStats").textContent = "Aktif RF taraması yaparak tüm 2.4/5 GHz ağları listeleyin.";
    btn.disabled = true; pinBtn.disabled = true; return;
  }
  const isPinned = (state.radar.pinned_bssid || "").toLowerCase() === ap.bssid.toLowerCase();
  $("selSsid").textContent = `${ap.ssid} ${ap.is_hotspot ? "(📱 Hotspot)" : ""}`;
  $("selMeta").textContent = `${ap.bssid} • ${ap.vendor || "AP"} • ${ap.band} • Ch ${ap.channel} • ${ap.range_label || "yakınlık veri yok"} (tahmini)`;
  $("selScore").textContent = `Skor ${ap.score}`;
  $("selStats").textContent = `Sinyal: %${ap.signal} (${ap.rssi} dBm) • Şifreleme: ${ap.auth || "Open"} • Bağlı: ${ap.stations ?? "?"} • Yoğunluk: ${ap.utilization != null ? "%" + ap.utilization : "--"}`;
  btn.disabled = false; pinBtn.disabled = false;
  pinBtn.textContent = isPinned ? "📌 Kilidi Kaldır" : "📌 Sabitle";
  btn.onclick = () => connectSpecificBssid(ap.ssid, ap.bssid);
  pinBtn.onclick = async () => {
    const res = await api().toggle_pin_bssid(ap.bssid);
    if (res.scan) state.radar = res.scan;
    renderRadarList();
    toast(res.pinned_bssid ? `Modem kilitlendi: ${res.pinned_bssid}` : "BSSID kilidi kaldırıldı.");
    pollDashboard();
  };
}

async function connectSpecificBssid(ssid, bssid) {
  toast(`${ssid} (${bssid}) modemine bağlanılıyor...`, "warn");
  const res = await api().connect_bssid(ssid, bssid);
  if (res.scan) state.radar = res.scan;
  renderRadarList(); drawSpectrumCanvas();
  toast(res.message || (res.ok ? "Bağlanıldı!" : "Bağlantı başarısız."), res.ok ? "ok" : "err");
  pollDashboard();
}

function drawSpectrumCanvas() {
  const canvas = $("spectrumCanvas");
  if (!canvas) return;
  const { ctx, w, h } = prepCanvas(canvas, 640, 175);

  const cs = getComputedStyle(document.documentElement);
  const accent = cs.getPropertyValue("--accent").trim() || "#34c785";
  const gold = cs.getPropertyValue("--gold").trim() || "#e5b84b";
  const blue = cs.getPropertyValue("--blue").trim() || "#52a8ff";
  const border = cs.getPropertyValue("--border").trim() || "#28323f";
  const muted = cs.getPropertyValue("--text-muted").trim() || "#8a99ab";

  const padL = 34, padR = 16, padT = 18, padB = 26;
  const plotW = w - padL - padR, plotH = h - padT - padB;

  // Horizontal dBm / % grid
  ctx.strokeStyle = border; ctx.lineWidth = 1; ctx.font = "10px Consolas"; ctx.fillStyle = muted;
  [100, 75, 50, 25].forEach((pct) => {
    const y = padT + plotH * (1 - pct / 100);
    ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
    ctx.fillText(`%${pct}`, 4, y + 3);
  });

  const aps = state.radar.aps || [];
  if (state.specBand === "24") {
    // Channels 1..13 axis
    const chToX = (ch) => padL + ((ch - 0.5) / 13.5) * plotW;
    for (let ch = 1; ch <= 13; ch++) {
      const x = chToX(ch);
      ctx.fillStyle = [1, 6, 11].includes(ch) ? gold : muted;
      ctx.fillText(String(ch), x - 4, h - 8);
    }
    const aps24 = aps.filter((a) => (a.band || "").includes("2.4") && a.channel >= 1 && a.channel <= 14);
    if (!aps24.length) { ctx.fillStyle = muted; ctx.fillText("2.4 GHz bandında erişim noktası algılanmadı.", padL + 20, padT + plotH / 2); return; }
    aps24.forEach((ap) => {
      const cx = chToX(ap.channel);
      const halfW = (2.1 / 13.5) * plotW; // 20 MHz overlaps ±2 channels on 2.4 GHz!
      const peakY = padT + plotH * (1 - Math.max(10, ap.signal) / 100);
      const baseY = padT + plotH;
      const color = ap.is_connected ? accent : ap.is_gsb ? gold : ap.is_hotspot ? "#c084fc" : blue;

      ctx.beginPath();
      ctx.moveTo(cx - halfW, baseY);
      ctx.quadraticCurveTo(cx - halfW * 0.5, peakY, cx, peakY);
      ctx.quadraticCurveTo(cx + halfW * 0.5, peakY, cx + halfW, baseY);
      ctx.closePath();
      ctx.fillStyle = color; ctx.globalAlpha = 0.16; ctx.fill();
      ctx.globalAlpha = 0.9; ctx.strokeStyle = color; ctx.lineWidth = ap.is_connected ? 2.4 : 1.5; ctx.stroke();
      ctx.globalAlpha = 1;
      ctx.fillStyle = color; ctx.font = "10px Segoe UI";
      ctx.fillText(`${ap.ssid.slice(0, 12)} (%${ap.signal})`, Math.max(padL, cx - 28), Math.max(12, peakY - 4));
    });
  } else {
    // 5 GHz discrete channels present + common UNII channels
    const aps5 = aps.filter((a) => ((a.band || "").includes("5") || (a.band || "").includes("6")) && a.channel > 14);
    const chSet = new Set([36, 40, 44, 48, 52, 64, 100, 116, 132, 149, 161]);
    aps5.forEach((a) => chSet.add(a.channel));
    const sortedCh = Array.from(chSet).sort((a, b) => a - b);
    const idxToX = (i) => padL + ((i + 0.5) / Math.max(1, sortedCh.length)) * plotW;
    sortedCh.forEach((ch, i) => {
      ctx.fillStyle = aps5.some((a) => a.channel === ch) ? accent : muted;
      ctx.fillText(String(ch), idxToX(i) - 8, h - 8);
    });
    if (!aps5.length) { ctx.fillStyle = muted; ctx.fillText("5 GHz bandında erişim noktası algılanmadı.", padL + 20, padT + plotH / 2); return; }
    aps5.forEach((ap) => {
      const idx = sortedCh.indexOf(ap.channel);
      const cx = idxToX(idx);
      const halfW = Math.min(34, plotW / Math.max(6, sortedCh.length) * 0.65);
      const peakY = padT + plotH * (1 - Math.max(10, ap.signal) / 100);
      const baseY = padT + plotH;
      const color = ap.is_connected ? accent : ap.is_gsb ? gold : ap.is_hotspot ? "#c084fc" : blue;

      ctx.beginPath();
      ctx.moveTo(cx - halfW, baseY);
      ctx.lineTo(cx - halfW * 0.65, peakY + 4);
      ctx.quadraticCurveTo(cx, peakY - 2, cx + halfW * 0.65, peakY + 4);
      ctx.lineTo(cx + halfW, baseY);
      ctx.closePath();
      ctx.fillStyle = color; ctx.globalAlpha = 0.2; ctx.fill();
      ctx.globalAlpha = 0.95; ctx.strokeStyle = color; ctx.lineWidth = ap.is_connected ? 2.4 : 1.6; ctx.stroke();
      ctx.globalAlpha = 1;
      ctx.fillStyle = color; ctx.font = "10px Segoe UI";
      ctx.fillText(`${ap.ssid.slice(0, 11)} (%${ap.signal})`, Math.max(padL, cx - 28), Math.max(12, peakY - 4));
    });
  }
}

function drawRadarFrame() {
  const canvas = $("radarCanvas");
  if (canvas && state.tab === "radar") {
    const { ctx, w, h } = prepCanvas(canvas, 320, 320);
    const cx = w / 2, cy = h / 2, R = Math.min(cx, cy) - 20;
    const cs = getComputedStyle(document.documentElement);
    const accent = cs.getPropertyValue("--accent").trim() || "#34c785";
    const gold = cs.getPropertyValue("--gold").trim() || "#e5b84b";
    const blue = cs.getPropertyValue("--blue").trim() || "#52a8ff";
    const border = cs.getPropertyValue("--border-hi").trim() || "#3a4859";
    const muted = cs.getPropertyValue("--text-muted").trim() || "#8a99ab";

    ctx.strokeStyle = border; ctx.lineWidth = 1;
    [0.25, 0.5, 0.75, 1.0].forEach((f, idx) => {
      ctx.beginPath(); ctx.arc(cx, cy, R * f, 0, Math.PI * 2); ctx.stroke();
      ctx.fillStyle = muted; ctx.font = "10px Segoe UI";
      ctx.fillText(["-50dBm", "-65dBm", "-80dBm", "-95dBm"][idx], cx + 4, cy - R * f + 12);
    });
    ctx.beginPath(); ctx.moveTo(cx - R, cy); ctx.lineTo(cx + R, cy); ctx.moveTo(cx, cy - R); ctx.lineTo(cx, cy + R); ctx.stroke();

    state.radarAngle = (state.radarAngle + 0.022) % (Math.PI * 2);
    ctx.save(); ctx.beginPath(); ctx.moveTo(cx, cy); ctx.arc(cx, cy, R, state.radarAngle - 0.5, state.radarAngle); ctx.closePath();
    ctx.fillStyle = accent; ctx.globalAlpha = 0.12; ctx.fill(); ctx.restore();
    ctx.beginPath(); ctx.arc(cx, cy, 4.5, 0, Math.PI * 2); ctx.fillStyle = accent; ctx.fill();

    const aps = getFilteredAps();
    state.radarNodeCoords = [];
    aps.forEach((ap, i) => {
      let hash = 0;
      for (let c = 0; c < ap.bssid.length; c++) hash = (hash * 31 + ap.bssid.charCodeAt(c)) % 360;
      const angle = ((hash + i * 33) % 360) * (Math.PI / 180);
      const dist = R * (1.0 - Math.max(2, Math.min(99, ap.signal)) / 104.0);
      const x = cx + Math.cos(angle) * dist, y = cy + Math.sin(angle) * dist;
      state.radarNodeCoords.push({ x, y, bssid: ap.bssid, ap });
      const color = ap.is_recommended ? gold : ap.is_hotspot ? "#c084fc" : ap.is_lte_router ? "#38bdf8" : (ap.band || "").includes("5") ? accent : blue;
      if (ap.bssid === state.selectedBssid) { ctx.beginPath(); ctx.arc(x, y, 13, 0, Math.PI * 2); ctx.strokeStyle = gold; ctx.lineWidth = 2; ctx.stroke(); }
      if (ap.is_connected) {
        const pulse = 9 + Math.sin(Date.now() / 320) * 2.5;
        ctx.beginPath(); ctx.arc(x, y, pulse, 0, Math.PI * 2); ctx.strokeStyle = "#fff"; ctx.lineWidth = 1.6; ctx.stroke();
      }
      ctx.beginPath(); ctx.arc(x, y, ap.is_recommended ? 6 : 5, 0, Math.PI * 2); ctx.fillStyle = color; ctx.fill();
      const lbl = ap.ssid.slice(0, 11);
      ctx.font = "9.5px Segoe UI";
      const tw = ctx.measureText(lbl).width;
      const lx = Math.min(w - tw - 8, x + 10);
      const ly = y - 7;
      ctx.fillStyle = "rgba(15,19,24,0.78)";
      ctx.fillRect(lx - 3, ly - 9, tw + 6, 13);
      ctx.fillStyle = color;
      ctx.fillText(lbl, lx, ly + 1);
    });
  }
  requestAnimationFrame(drawRadarFrame);
}

/* ============== TURBO BOOSTER ============== */
async function loadBooster() {
  if (!api()) return;
  const res = await api().get_booster_state();
  state.booster = res;
  renderBooster(res);
}

function renderBooster(res) {
  if (!res || !res.state) return;
  const st = res.state;
  syncActiveModeBadges(st.active_profile || "balanced");

  const sel = $("selActiveAdapter");
  const curVal = st.adapter_name || "";
  sel.innerHTML = `<option value="">Otomatik (${esc(st.adapter_label)})</option>` +
    (st.adapters || []).map((a) => `<option value="${esc(a.name)}"${a.name === curVal ? " selected" : ""}>${esc(a.label)} [${esc(a.name)}]</option>`).join("");

  $("boostAdapterLine").textContent = `${st.adapter_label} (${st.adapter_name}) • MTU: ${st.mtu} • TCP: ${(st.congestion_provider || "cubic").toUpperCase()}`;
  if ($("boostVendorPill")) {
    $("boostVendorPill").textContent = st.adapter_is_wifi
      ? `${st.driver_vendor || "Evrensel"} • ${st.supported_hw_props || 0} Donanım Ayarı`
      : `${st.driver_vendor || "Ethernet"} • Kablolu`;
  }
  $("boostAdminPill").textContent = st.is_admin ? "Yönetici: Açık" : "Yönetici: Kapalı";
  $("boostAdminPill").className = st.is_admin ? "pill" : "pill warn";

  document.querySelectorAll("[data-boost-toggle]").forEach((inp) => (inp.checked = !!st[inp.dataset.boostToggle]));
  $("meteredSsidDesc").textContent = `Aktif Wi-Fi (${st.active_ssid || "GSBWIFI"}) üzerinde Windows Update ve Store indirmelerini keser.`;
  const cong = (st.congestion_provider || "cubic").toLowerCase();
  const prof = (st.active_profile || "balanced").toLowerCase();
  const ecnOn = (st.tcp_ecn || "").toLowerCase().includes("enable") || (st.tcp_ecn || "").toLowerCase().includes("etkin");
  let selVal = "cubic";
  if (cong === "bbr2") {
    if (prof === "download" || ecnOn) selVal = "bbr2_download";
    else if (prof === "mobile") selVal = "bbr2_mobile";
    else if (prof === "cinema") selVal = "bbr2_cinema";
    else selVal = "bbr2_general";
  } else if (cong === "ctcp") {
    selVal = "ctcp";
  } else {
    if (prof === "gaming") selVal = "cubic_gaming";
    else if (prof === "study") selVal = "cubic_study";
    else selVal = "cubic";
  }
  $("selCongestion").value = selVal;
  $("selPrefBand").value = st.preferred_band_val ?? "2";
  $("selRoam").value = st.roam_aggressiveness_val ?? "0";
  $("valPrefBand").textContent = `Bant: ${st.preferred_band} • Dolaşım: ${st.roam_aggressiveness}`;
  $("mtuStatusLine").textContent = `Mevcut MTU: ${st.mtu} • Mobil veri için 1420, fiber/GSB için test sonucu önerilir`;
  $("inpMtu").value = st.mtu || 1500;
  $("stTcpCong").textContent = (st.congestion_provider || "cubic").toUpperCase();
  $("stTcpAuto").textContent = st.tcp_autotuning;
  $("stTcpRss").textContent = st.tcp_rss;
  $("stGatewayIp").textContent = st.gateway_ip || "--";
  $("stTxPower").textContent = st.tx_power || "--";
  renderActiveApps(res.active_apps || []);
}

function renderActiveApps(apps) {
  const box = $("activeAppsList");
  if (!apps.length) { box.innerHTML = `<div class="empty-msg">Şu an aktif dış ağ bağlantısı tespit edilmedi.</div>`; return; }
  box.innerHTML = apps.map((a) => `
    <div class="app-row${a.is_quota_risk ? " risk" : ""}">
      <div><div class="app-name">${esc(a.label)} ${a.is_quota_risk ? '<span class="tag rec">KOTA RİSKİ</span>' : ""}</div><div class="app-sub mono">${esc(a.name)} • RAM: ${esc(a.memory_mb)} MB • ${esc(a.connections)} bağlantı</div></div>
      ${a.can_stop ? `<button class="btn-danger-outline sm" data-stop-app="${esc(a.name)}">Durdur</button>` : `<span class="pill subtle mono">${esc(a.connections)}</span>`}
    </div>`).join("");
  box.querySelectorAll("[data-stop-app]").forEach((btn) => btn.addEventListener("click", async () => {
    const r = await api().stop_quota_hog(btn.dataset.stopApp);
    if (r.ok) { toast(`${btn.dataset.stopApp} durduruldu!`); renderActiveApps(r.active_apps || []); }
    else toast(r.message || "Durdurulamadı.", "warn");
  }));
}

/* ============== DEDICATED GAMING & CINEMA BUFFERBLOAT LABS ============== */
function renderBloatBars(containerId, items) {
  const box = $(containerId);
  if (!box) return;
  const maxMs = Math.max(80, ...items.map((x) => x.ms || 0)) * 1.1;
  box.innerHTML = items.map((x) => {
    const pct = Math.max(6, Math.min(100, Math.round(((x.ms || 0) / maxMs) * 100)));
    return `<div class="bb-row"><span class="bb-lbl">${esc(x.label)}</span><div class="bb-track"><div class="bb-fill ${esc(x.cls)}" style="width:${pct}%"></div></div><span class="bb-val mono">${esc(x.ms)} ms</span></div>`;
  }).join("");
}

function renderLabHistory(kind, rows) {
  const el = $(kind === "gaming" ? "gHistoryList" : "cHistoryList");
  if (!el) return;
  if (!rows || !rows.length) { el.innerHTML = `<div class="empty-msg" style="padding:10px">Henüz kayıtlı test yok.</div>`; return; }
  el.innerHTML = rows.map((h) => `
    <div class="ping-row" style="padding:6px 10px;font-size:11.5px">
      <div><span class="muted mono">${esc(h.time)}</span> • <b>${esc(PROF_LABELS[h.profile] || h.profile)}</b></div>
      <div class="mono"><span class="tag ${["A+", "A"].includes(h.grade) ? "band5" : "rec"}">${esc(h.grade)}</span> +${esc(h.bloat_ms)}ms • ${esc(h.mbps)} Mbps</div>
    </div>`).join("");
}

async function loadLabHistory(kind) {
  if (!api()) return;
  renderLabHistory(kind, await api().get_lab_history(kind));
}

async function runGameBloat() {
  const btn = $("btnRunGameBloat");
  state.diagRunning = true;
  btn.disabled = true; btn.textContent = "Oyun Testi Ölçülüyor...";
  toast("🎯 Oyun Bufferbloat & Upload Spike testi başlatıldı...");
  try {
    const r = await api().run_gaming_bufferbloat();
    if (!r.ok) { toast(r.message || "Test başarısız.", "err"); return; }
    const gv = $("gGrade");
    gv.textContent = r.grade;
    gv.className = "grade-val " + (["A+", "A"].includes(r.grade) ? "good" : ["B", "C"].includes(r.grade) ? "warn" : "bad");
    $("gScoreTxt").textContent = `Oyun Skoru: ${r.score}/100`;
    $("gUlBloat").textContent = `+${r.ul_bloat_ms} ms`;
    $("gUlSpeed").textContent = `Upload: ${r.upload_mbps} Mbps`;
    $("gPingRange").textContent = `${r.idle_ms} → ${r.ul_loaded_ms} ms`;
    $("gPeakPing").textContent = `P95: ${r.ul_p95_ms ?? r.ul_loaded_ms} ms • Pik: ${r.ul_max_ms} ms`;
    $("gJitterLoss").textContent = `±${r.idle_jitter} ms • %${r.loss_pct}`;
    $("gDataUsed").textContent = `${r.data_used_mb} MB kullanıldı`;
    $("gVerdict").textContent = r.verdict;
    $("gAdvice").textContent = `${r.advice} ${r.gateway_split?.verdict ? "| " + r.gateway_split.verdict : ""}`;
    $("gGwBadge").textContent = r.gateway_split?.gateway_ms != null ? `Modem: ${r.gateway_split.gateway_ms}ms → Net: ${r.gateway_split.internet_ms}ms` : `Net: ${r.idle_ms} ms`;
    $("gServersGrid").innerHTML = (r.servers || []).map((s) => `
      <div class="ping-row">
        <div><b>${esc(s.name)}</b> <span class="muted mono">${esc(s.host)}</span></div>
        <span class="pill ${s.ms != null ? "" : "err"} mono">${s.ms != null ? `${esc(s.ms)} ms (±${esc(s.jitter)})` : "Erişim Yok"}</span>
      </div>`).join("");
    renderBloatBars("gBloatBars", [
      { label: "Boşta Ping", ms: r.idle_ms, cls: "idle" },
      { label: "Upload Yükü", ms: r.ul_loaded_ms, cls: "loaded" },
      { label: "P95 Gecikme", ms: r.ul_p95_ms ?? r.ul_loaded_ms, cls: "peak" },
      { label: "Pik Gecikme", ms: r.ul_max_ms, cls: "peak" },
    ]);
    if (r.history) renderLabHistory("gaming", r.history);
    toast(`🎯 Oyun Bufferbloat: Not ${r.grade} (Skor ${r.score}/100)`);
  } catch (e) {
    toast(`Oyun Bufferbloat testi hata verdi: ${(e && e.message) || "Beklenmeyen bağlantı/sistem hatası."}`, "err");
  } finally {
    state.diagRunning = false;
    btn.disabled = false; btn.textContent = "▶ Oyun Bufferbloat Testini Başlat";
  }
}

async function runCinemaBloat() {
  const btn = $("btnRunCinemaBloat");
  state.diagRunning = true;
  btn.disabled = true; btn.textContent = "Film Testi Ölçülüyor...";
  toast("🎬 Film & Dizi Akış Bufferbloat testi başlatıldı...");
  try {
    const r = await api().run_cinema_bufferbloat();
    if (!r.ok) { toast(r.message || "Test başarısız.", "err"); return; }
    const gv = $("cGrade");
    gv.textContent = r.grade;
    gv.className = "grade-val " + (["A+", "A"].includes(r.grade) ? "good" : ["B", "C"].includes(r.grade) ? "warn" : "bad");
    $("cFreezeRisk").textContent = `Donma Riski: ${r.freeze_risk}`;
    $("cMaxQuality").textContent = r.max_video_quality;
    $("cDlSpeed").textContent = `İndirme: ${r.download_mbps} Mbps`;
    $("cDlBloat").textContent = `+${r.dl_bloat_ms} ms`;
    $("cPingRange").textContent = `Boşta ${r.idle_ms} → Yükte ${r.dl_loaded_ms} ms (P95: ${r.dl_p95_ms ?? r.dl_loaded_ms}ms)`;
    $("cStability").textContent = r.stability_pct != null ? `%${r.stability_pct}` : "Veri yok";
    $("cIdlePing").textContent = `${r.idle_ms} ms (±${r.idle_jitter})`;
    $("cDataUsed").textContent = `${r.data_used_mb} MB kullanıldı`;
    $("cAdvice").textContent = `${r.advice} ${r.gateway_split?.verdict ? "| " + r.gateway_split.verdict : ""}`;
    $("cGwBadge").textContent = r.gateway_split?.gateway_ms != null ? `Modem: ${r.gateway_split.gateway_ms}ms → Net: ${r.gateway_split.internet_ms}ms` : `Net: ${r.idle_ms} ms`;
    $("cServersGrid").innerHTML = (r.servers || []).map((s) => `
      <div class="ping-row">
        <div><b>${esc(s.name)}</b> <span class="muted mono">${esc(s.host)}</span></div>
        <span class="pill ${s.ms != null ? "" : "err"} mono">${s.ms != null ? `${esc(s.ms)} ms (±${esc(s.jitter)})` : "Erişim Yok"}</span>
      </div>`).join("");
    renderBloatBars("cBloatBars", [
      { label: "Boşta Ping", ms: r.idle_ms, cls: "idle" },
      { label: "Akış Yükü", ms: r.dl_loaded_ms, cls: "loaded" },
      { label: "P95 Gecikme", ms: r.dl_p95_ms ?? r.dl_loaded_ms, cls: "peak" },
    ]);
    if (r.history) renderLabHistory("cinema", r.history);
    toast(`🎬 Film Bufferbloat: Not ${r.grade} • ${r.max_video_quality}`);
  } catch (e) {
    toast(`Film Bufferbloat testi hata verdi: ${(e && e.message) || "Beklenmeyen bağlantı/sistem hatası."}`, "err");
  } finally {
    state.diagRunning = false;
    btn.disabled = false; btn.textContent = "▶ Film Bufferbloat Testini Başlat";
  }
}

/* ============== DNS ============== */
async function loadDns() {
  if (!api()) return;
  state.dns = await api().get_dns_state();
  renderDns(state.dns);
}

function renderDnsHijackBanner(info) {
  const box = $("dnsHijackBanner");
  if (!box) return;
  if (info && info.hijacked) {
    const reason = info.reason ? ` (${info.reason})` : "";
    box.style.display = "block";
    box.textContent = `⚠ ${info.warning || "Yurt ağı UDP 53 trafiğini yönlendiriyor — sonuçlar yerel proxy'yi yansıtır; gerçek özel DNS için DoH gerekir."}${reason}`;
  } else {
    box.style.display = "none";
    box.textContent = "";
  }
}

function renderDns(st) {
  if (!st) return;
  if (st.udp53_hijack) renderDnsHijackBanner(st.udp53_hijack);
  $("dnsAdapter").textContent = st.adapter_label || st.adapter || "Wi-Fi";
  $("dnsMode").textContent = st.is_dhcp ? "Otomatik (DHCP)" : "Özel Statik DNS";
  $("dnsServers").textContent = (st.servers || []).join(", ") || "Otomatik";
  $("dnsPortalRes").textContent = st.portal_resolved ? `${st.portal_ip} (Çözümlendi)` : "Çözümlenemedi";
  const grid = $("dnsPresetGrid");
  grid.innerHTML = (st.presets || []).map((p) => {
    const isAct = st.active_preset === p.id;
    const bench = state.dnsBench[p.id];
    const msTxt = bench ? (bench.reachable ? `${bench.avg_ms} ms (±${bench.jitter_ms ?? 0}) ${bench.fastest ? "★ EN HIZLI" : ""}` : "Yanıt Yok") : (isAct ? "✓ Şu an aktif" : "");
    return `
      <div class="dns-card${isAct ? " active" : ""}${bench && bench.fastest ? " fastest" : ""}">
        <div class="dns-head"><span class="dns-name">${esc(p.name)}</span><span class="tag">${esc(p.badge)}</span></div>
        <div class="dns-ips mono">${p.primary ? `${esc(p.primary)} / ${esc(p.secondary)}` : "Ağ / Modem Otomatik DNS"}</div>
        <div class="muted" style="flex:1">${esc(p.desc)}</div>
        <div class="dns-foot">
          <span class="dns-ms mono">${esc(msTxt)}</span>
          <button class="${isAct ? "btn-outline" : "btn-primary"} sm" data-dns-apply="${esc(p.id)}">${isAct ? "✓ Aktif" : "Uygula"}</button>
        </div>
      </div>`;
  }).join("");
  grid.querySelectorAll("[data-dns-apply]").forEach((btn) => btn.addEventListener("click", async () => {
    btn.disabled = true;
    try {
      const r = await api().apply_dns(btn.dataset.dnsApply, "", "");
      if (r.ok) { toast("DNS güncellendi!"); renderDns(r.status); } else toast(r.message || "Hata", "err");
    } finally { btn.disabled = false; }
  }));
}

/* ============== 7-LAYER CYBERSECURITY & ANTI-RAT CENTER ============== */
async function loadSecurityReport() {
  if (!api()) return;
  let rep;
  try {
    rep = await api().get_security_report();
  } catch (e) {
    $("secIntegrityTitle").textContent = "⚠ Güvenlik raporu alınırken hata oluştu";
    $("secIntegrityMsg").textContent = (e && e.message) || "Denetim servisi yanıt vermedi — tekrar deneyin.";
    $("secStatusPill").textContent = "HATA";
    $("secStatusPill").className = "pill warn";
    toast("Güvenlik raporu yüklenemedi — Canlı Günlük sekmesini kontrol edin.", "err");
    return;
  }
  if (!rep) return;
  const ig = rep.integrity || {};
  const ast = rep.code_scan || {};
  const drp = rep.dropper_scan || { clean: true, droppers: [] };
  const hst = rep.hosts_audit || { clean: true, hijacks: [] };
  const arp = rep.arp_audit || { clean: true, gateway_mac: "--", alerts: [] };
  const fw = rep.fw_audit || { ok: true, disabled_profiles: [] };
  const tls = rep.gsb_tls || { valid: false };
  const px = rep.proxy_audit || { clean: true };
  const dnh = rep.dns_hijack || { clean: true };
  const arpUnverified = arp.verified === false;
  const fwUnverified = fw.verified === false;
  const arpThreat = !arp.clean && !arpUnverified;
  const allClean = !!(ig.verified && ast.clean && drp.clean && hst.clean && !arpThreat && px.clean && dnh.clean);
  const hasUnverified = arpUnverified || fwUnverified;

  $("secHeroCard").classList.toggle("tamper", !allClean);
  $("secIntegrityTitle").textContent = !allClean
    ? "🚨 GÜVENLİK UYARISI: Bütünlük, Proxy/DNS Hijack, ARP MITM veya Kural İhlali!"
    : hasUnverified
      ? `ℹ Yerel Denetimler Tamamlandı (Bazı ağ komutları doğrulanamadı — v${ig.version || "10.0.10"})`
      : `✅ Yerel Güvenlik ve Ağ Denetimleri Geçti (v${ig.version || "10.0.10"})`;
  $("secIntegrityMsg").textContent = ig.message || "";
  $("secOverallScorePill").textContent = `SKOR: ${rep.overall_score ?? 0}/100`;
  $("secOverallScorePill").className = !allClean ? "pill err mono" : hasUnverified ? "pill warn mono" : "pill mono";
  $("secStatusPill").textContent = !allClean ? "TEHLİKE" : hasUnverified ? "KISMİ DOĞRULAMA" : "DOĞRULANDI";
  $("secStatusPill").className = !allClean ? "pill err" : hasUnverified ? "pill warn" : "pill";

  $("secShaTile").textContent = (ig.verified && drp.clean) ? `✓ ${ig.checked_count} Dosya • 0 Dropper` : `✗ İhlal!`;
  $("secAstTile").textContent = ast.clean ? `✓ ${ast.scanned_files} Dosya • 0 Tehdit` : `✗ ${(ast.findings || []).length} Bulgu!`;
  $("secArpFwTile").textContent = !px.clean
    ? "⚠ Gizli Proxy!"
    : arpThreat
      ? "🚨 ARP MITM!"
      : (arpUnverified && fwUnverified)
        ? "ℹ ARP & FW Doğrulanamadı"
        : arpUnverified
          ? "ℹ ARP Doğrulanamadı"
          : fwUnverified
            ? "ℹ FW Doğrulanamadı"
            : !fw.ok
              ? "⚠ FW Kapalı"
              : "✓ ARP • FW • 0 Proxy";
  $("secHostsTile").textContent = (hst.clean && dnh.clean && tls.valid) ? "✓ TLS • Hosts • DNS Temiz" : (!dnh.clean ? "🚨 DNS Hijack!" : !hst.clean ? "✗ Hosts Hijack!" : "ℹ GSB Dışı Ağ");
  $("secMasterHash").textContent = ig.master_sha256 || "--";
  $("secCertLine").innerHTML = tls.valid
    ? `<b>GSB Resmi TLS Sertifikası (Evil Twin Kontrolü):</b> <span style="color:var(--accent)">✓ Doğrulandı</span> (${esc(tls.cn)} • Yayıncı: ${esc(tls.issuer)} • Geçerlilik: ${esc(tls.expires)}) • Ağ Geçidi MAC: <span class="mono">${esc(arp.gateway_mac)}</span>`
    : `<b>GSB Resmi TLS Sertifikası:</b> Şu an GSB ağı dışında veya ulaşılamıyor • Ağ Geçidi MAC: <span class="mono">${esc(arp.gateway_mac)}</span>`;

  $("secAstBadge").textContent = ast.clean ? `✓ TEMİZ (${ast.score}/100)` : `🚨 ${(ast.findings || []).length} BULGU`;
  $("secAstBadge").className = ast.clean ? "pill" : "pill err";
  $("secAstFindings").innerHTML = (ast.findings || []).length
    ? ast.findings.map((f) => `<div class="ping-row"><div><b style="color:var(--danger)">[${esc(f.severity)}] ${esc(f.file)}:${esc(f.line)}</b> — ${esc(f.reason)}</div></div>`).join("")
    : `<div class="ping-row"><span>Taranan ${esc(ast.scanned_files || 0)} kaynak dosyada tanımlı statik AST/imza kurallarına takılan bulgu yok (shell=True, eval/exec, bilinen webhook/dropper desenleri).</span><span class="pill">✓ 0 Kural İhlali</span></div>`;

  $("privDataDir").textContent = `Klasör: ${rep.data_dir} (Toplam: ${rep.total_kb} KB)`;
  $("privEnc").textContent = rep.encryption;
  $("privTel").textContent = rep.telemetry;
  $("secPidLine").textContent = `GSB APEX Süreç PID: ${rep.self_pid} • Alt Süreç: ${(rep.self_children || []).length} • Canlı dış soketler`;

  $("privFileList").innerHTML = (rep.files || []).length
    ? rep.files.map((f) => `<div class="ping-row"><div><b class="mono">${esc(f.name)}</b> ${f.encrypted ? '<span class="tag rec">DPAPI ŞİFRELİ</span>' : '<span class="tag">YEREL</span>'}</div><span class="muted mono">${esc(f.size_kb)} KB</span></div>`).join("")
    : `<div class="empty-msg">Henüz yerel veri dosyası yok.</div>`;

  const socks = rep.self_sockets || [];
  $("secSelfSockets").innerHTML = socks.length
    ? socks.map((s) => `<div class="ping-row"><span class="mono">${esc(s.remote_ip)}:${esc(s.remote_port)}</span><span class="tag band5">${esc(s.status)}</span></div>`).join("")
    : `<div class="ping-row"><span>Şu an bu sürece ait açık dış TCP bağlantısı gözlemlenmedi (anlık görüntü).</span><span class="pill">✓ Açık Bağlantı Yok</span></div>`;

  $("privNetMap").innerHTML = (rep.network_map || []).map((n) => `
    <div class="ping-row" style="flex-direction:column;align-items:flex-start;gap:3px">
      <div style="display:flex;justify-content:space-between;width:100%"><b class="mono">${esc(n.host)}</b><span class="tag ${n.auto ? "band5" : ""}">${n.auto ? "Aktif İzleme" : "Yalnızca İstekle"}</span></div>
      <div class="muted">${esc(n.purpose)}</div>
    </div>`).join("");
}

/* ============== ACCOUNTS, SETTINGS & LOGS ============== */
async function loadAccounts() { if (api()) renderAccounts(await api().list_accounts()); }
function renderAccounts(data) {
  state.lastAccountsData = data || { accounts: [], pin_enabled: false, locked: false };
  const list = (data && data.accounts) || [];
  $("navAccCount").textContent = list.length;

  const pinOn = !!(data && data.pin_enabled);
  const locked = !!(data && data.locked);
  $("vaultProtTitle").textContent = locked
    ? "🔒 Kasa Kilitli — Giriş İçin Ana PIN Gerekli"
    : `🛡 Koruma Seviyesi: ${(data && data.protection_level) || "DPAPI + Donanım Entropisi (V2)"}`;
  $("btnVaultSetPin").style.display = pinOn ? "none" : "inline-block";
  $("btnVaultUnlock").style.display = (pinOn && locked) ? "inline-block" : "none";
  $("btnVaultLock").style.display = (pinOn && !locked) ? "inline-block" : "none";
  $("btnVaultRemovePin").style.display = (pinOn && !locked) ? "inline-block" : "none";
  $("btnVaultResetEmpty").style.display = (pinOn && locked && list.length === 0) ? "inline-block" : "none";

  const grid = $("accountsGrid");
  if (locked) {
    grid.innerHTML = `<div class="card empty-msg" style="grid-column:1/-1">🔒 Kasada <b>${esc(list.length)} kayıtlı hesap</b> <b>600.000 tur PBKDF2-HMAC-SHA256 Ana PIN</b> ile güvenle kilitli. Hesapları görmek, bağlanmak veya yeni hesap eklemek için yukarıdaki <b>🔓 Kasayı Aç</b> butonuna basın.</div>`;
    return;
  }
  if (!list.length) { grid.innerHTML = `<div class="card empty-msg" style="grid-column:1/-1">Henüz kayıtlı GSB hesabınız yok. <b>+ Hesap Ekle</b> ile güvenle kaydedin.</div>`; return; }
  grid.innerHTML = list.map((a) => {
    const pct = a.last_remaining_gb != null && a.last_total_gb ? Math.round((a.last_remaining_gb / a.last_total_gb) * 100) : 0;
    const quotaLine = a.last_remaining_gb != null
      ? (a.last_total_gb ? `${a.last_remaining_gb.toFixed(2)} GB / ${a.last_total_gb.toFixed(2)} GB (${pct}%)` : `${a.last_remaining_gb.toFixed(2)} GB kalan`)
      : "Veri yok (henüz eşitlenmedi)";
    return `<div class="acc-card${a.is_active ? " active" : ""}">
      <div class="acc-top"><div><div class="acc-label">${esc(a.label)}</div><div class="acc-tc mono">${esc(a.masked_tc)}</div></div>${a.is_active ? '<span class="pill">✓ AKTİF</span>' : ""}</div>
      <div class="acc-name">${esc(a.full_name || "Ad bilgisi ilk girişte alınır")}</div>
      <div><div class="muted mono" style="font-size:11.5px">${esc(quotaLine)}</div><div class="acc-bar"><div class="acc-bar-fill" style="width:${pct}%"></div></div></div>
      <div class="acc-actions">
        <button class="btn-primary sm" style="flex:1" data-acc-connect="${esc(a.id)}">${a.is_active ? "Bağlan" : "Geçiş Yap & Bağlan"}</button>
        <button class="btn-outline sm" data-acc-edit="${esc(a.id)}" data-acc-label="${esc(a.label)}" data-acc-tc="${esc(a.masked_tc)}">Düzenle</button>
        <button class="btn-danger-outline sm" data-acc-del="${esc(a.id)}">Sil</button>
      </div></div>`;
  }).join("");
  grid.querySelectorAll("[data-acc-connect]").forEach((b) => b.addEventListener("click", () => performLogin(b.dataset.accConnect, null, true, b)));
  grid.querySelectorAll("[data-acc-edit]").forEach((b) => b.addEventListener("click", () => openAccountModal({ id: b.dataset.accEdit, label: b.dataset.accLabel, masked_tc: b.dataset.accTc })));
  grid.querySelectorAll("[data-acc-del]").forEach((b) => b.addEventListener("click", async () => {
    const r = await api().delete_account(b.dataset.accDel);
    renderAccounts(r);
    toast(r && r.ok === false ? (r.message || "Silinemedi.") : "Hesap silindi.", r && r.ok === false ? "err" : "ok");
    pollDashboard();
  }));
}

function openAccountModal(editObj = null) {
  $("accEditId").value = editObj ? editObj.id : "";
  $("accModalTitle").textContent = editObj ? "GSB Hesabını Düzenle" : "Yeni GSB Hesabı Ekle";
  $("accLabel").value = editObj ? editObj.label : "";
  $("accTc").value = editObj ? editObj.masked_tc : "";
  $("accPass").value = "";
  $("accPass").placeholder = editObj ? "Değiştirmek istemiyorsanız boş bırakın" : "GSB Wi-Fi şifreniz";
  $("accountModal").classList.add("open");
}

function updatePinStrengthMeter() {
  const line = $("pinStrengthLine");
  if (!line) return;
  const act = $("pinModalAction").value;
  if (act !== "set" && act !== "export_backup") { line.textContent = ""; return; }
  const val = ($("inpVaultPin").value || "").trim();
  if (!val) { line.textContent = "ℹ GPU saldırılarına karşı scrypt (32 MB) + PBKDF2 koruması aktiftir."; line.style.color = "var(--text-muted)"; return; }
  const hasLet = /[a-zA-Z]/.test(val), hasDig = /\d/.test(val), hasSym = /[^a-zA-Z0-9]/.test(val);
  const score = (val.length >= 8 ? 2 : val.length >= 6 ? 1 : 0) + (hasLet ? 1 : 0) + (hasDig ? 1 : 0) + (hasSym ? 1 : 0);
  if (val.length < 6 || (score <= 1)) {
    line.textContent = "⚠ Zayıf PIN: Çevrimdışı GPU kırmaya karşı en az 6–8 karakter + harf önerilir.";
    line.style.color = "var(--gold)";
  } else if (score <= 3) {
    line.textContent = "⚡ Orta-İyi: scrypt (32 MB RAM) + PBKDF2 ile korunuyor.";
    line.style.color = "var(--blue)";
  } else {
    line.textContent = "🛡 Çok Güçlü: Kırılması pratikte imkânsız (scrypt 32MB + PBKDF2 + DPAPI V2).";
    line.style.color = "var(--accent)";
  }
}

function openPinModal(action, title, hint) {
  $("pinModalAction").value = action;
  $("pinModalTitle").textContent = title;
  $("pinModalHint").textContent = hint;
  $("inpVaultPin").value = "";
  updatePinStrengthMeter();
  $("pinModal").classList.add("open");
  setTimeout(() => $("inpVaultPin").focus(), 40);
}

let _loginBusy = false;
async function performLogin(accountId = null, forceKick = null, forceSwitch = false, triggerBtn = null) {
  if (_loginBusy) { toast("Bağlantı / hesap geçişi zaten devam ediyor, lütfen bekleyin...", "warn"); return; }
  _loginBusy = true;
  $("btnReconnect").disabled = true; $("btnReconnect").textContent = forceSwitch ? "Hesap Değiştiriliyor..." : "📡 Wi-Fi & Portal...";
  document.querySelectorAll("[data-acc-connect], [data-acc-del]").forEach((b) => (b.disabled = true));
  const origBtnTxt = triggerBtn ? triggerBtn.textContent : "";
  if (triggerBtn) { triggerBtn.textContent = "↻ Çıkış & Giriş..."; }
  try {
    const res = forceSwitch && accountId
      ? await api().login_gsb(accountId, forceKick, true)
      : await api().login_gsb(accountId, forceKick, false);
    if (res.dashboard) renderDashboard(res.dashboard);
    if (res.accounts) renderAccounts(res.accounts);
    if (res.ok) {
      if (res.wifi_switched) toast(`✓ GSB Wi-Fi'a doğrudan bağlanıldı ve oturum açıldı!${res.switched_account ? " (" + res.switched_account + ")" : ""}`);
      else toast(res.switched_account ? `✓ ${res.switched_account} hesabına geçildi ve bağlanıldı!` : "GSB Wi-Fi bağlantısı kuruldu!");
    }
    else if (res.vault_locked) {
      state.pendingLoginAfterUnlock = { accountId, forceKick, forceSwitch };
      toast("🔒 Hesap Kasası PIN ile kilitli — açmak için PIN girin.", "warn");
      openPinModal("unlock", "🔓 Hesap Kasasını Aç & GSB'ye Bağlan", "Kasa kilidini açtığınızda seçili GSB hesabınızla otomatik oturum açılacaktır.");
    }
    else if (res.other_device) {
      if ((state.dashboard?.settings?.other_device_policy || "ask") === "ask") { state.pendingOtherDeviceAccId = accountId; $("otherDeviceModal").classList.add("open"); }
      else toast(res.message || "Başka cihaz bağlı.", "warn");
    } else toast(res.message || "Giriş başarısız.", "err");
  } catch (e) {
    toast("Bağlantı işlemi sırasında beklenmeyen bir hata oluştu.", "err");
  } finally {
    _loginBusy = false;
    $("btnReconnect").disabled = false; $("btnReconnect").textContent = "↻ GSB Bağlan / Doğrula";
    document.querySelectorAll("[data-acc-connect], [data-acc-del]").forEach((b) => (b.disabled = false));
    if (triggerBtn) { triggerBtn.textContent = origBtnTxt; }
  }
}

async function performSmartRescue(forceKick = null) {
  const btn = $("btnSmartRescue");
  btn.disabled = true; btn.textContent = "⚡ Kurtarılıyor...";
  toast("⚡ 5 Adımlı Akıllı Portal Kurtarma & Yoğun Saat Turbo girişi başladı...");
  try {
    const res = await api().smart_rescue_and_login(forceKick);
    if (res.dashboard) renderDashboard(res.dashboard);
    if (res.accounts) renderAccounts(res.accounts);
    if (res.ok) {
      toast(`✓ Kurtarma & Turbo Giriş başarılı! (${(res.steps || []).length} adım tamamlandı)`);
    } else if (res.vault_locked) {
      state.pendingLoginAfterUnlock = { rescue: true, forceKick };
      toast("🔒 Hesap Kasası PIN ile kilitli — açmak için PIN girin.", "warn");
      openPinModal("unlock", "🔓 Hesap Kasasını Aç & Turbo Kurtar", "Kasa açıldığında 5 adımlı GSB kurtarma ve yoğun saat girişi otomatik başlatılacaktır.");
    } else if (res.other_device) {
      if ((state.dashboard?.settings?.other_device_policy || "ask") === "ask") {
        state.pendingOtherDeviceAccId = "__rescue__";
        $("otherDeviceModal").classList.add("open");
      } else toast(res.message || "Başka cihaz bağlı.", "warn");
    } else {
      toast(res.message || "Kurtarma tamamlanamadı — Canlı Günlük sekmesinden detaya bakın.", "err");
    }
  } finally {
    btn.disabled = false; btn.textContent = "⚡ Site Açılmıyor / Turbo Kurtar";
  }
}

async function loadLastActionsModal() {
  $("lastActionsModal").classList.add("open");
  const box = $("lastActionsList");
  box.innerHTML = `<div class="empty-msg">Resmi GSB Wi-Fi son işlemler tablosu çekiliyor...</div>`;
  try {
    const r = await api().get_gsb_last_actions();
    if (!r || !r.ok) {
      box.innerHTML = `<div class="empty-msg">${esc((r && r.message) || "Son işlemler alınamadı.")}</div>`;
      return;
    }
    const rows = r.rows || [];
    if (!rows.length) {
      box.innerHTML = `<div class="empty-msg">Kayıtlı oturum geçmişi bulunamadı.</div>`;
      return;
    }
    box.innerHTML = rows.map((row) => `
      <div class="ping-row" style="gap:10px">
        <div>
          <b>${esc(row.dormitory)}</b>
          <div class="muted mono" style="font-size:11px">🕒 ${esc(row.check_in)} • Süre: ${esc(row.duration_str)}</div>
        </div>
        <div class="mono" style="text-align:right;font-size:11.5px">
          <span class="pill subtle">↓ ${esc(row.download_mb)} MB • ↑ ${esc(row.upload_mb)} MB</span>
        </div>
      </div>`).join("");
  } catch (e) {
    box.innerHTML = `<div class="empty-msg">Bağlantı hatası nedeniyle son işlemler alınamadı.</div>`;
  }
}

function syncSettingsControls(s) {
  if (!s) return;
  $("setAutoPilot").checked = !!s.auto_pilot;
  $("setAutoGame").checked = !!s.auto_game_mode;
  $("chkAutoGameMode").checked = !!s.auto_game_mode;
  $("setAutoSsid").checked = !!s.auto_switch_gsb_ssid;
  $("setAutoBestAp").checked = !!s.auto_best_ap;
  if ($("setWakeRenew")) $("setWakeRenew").checked = s.wake_auto_renew !== false;
  if ($("setAutoFailover")) $("setAutoFailover").checked = !!s.auto_quota_failover;
  $("setPeakHour").checked = !!s.peak_hour_mode;
  $("setRetries").value = s.aggressive_retries || 6;
  $("setLowQuota").value = s.low_quota_warn_gb || 2;
  if ($("setVaultAutoLock")) $("setVaultAutoLock").value = String(s.vault_autolock_minutes || 5);
  if ($("setMobileWarn")) $("setMobileWarn").value = s.mobile_daily_warn_gb || 1.0;
  $("setTargetSsid").value = s.target_ssid || "GSBWIFI";
  $("setStartup").checked = !!s.start_with_windows;
  $("setMinTray").checked = !!s.minimize_to_tray;
  $("setNotif").checked = !!s.desktop_notifications;
  if ($("setAutoCheckUpdates")) $("setAutoCheckUpdates").checked = s.auto_check_updates !== false;
  $("chkSmartPortalDns").checked = !!s.smart_portal_dns;
  document.querySelectorAll('input[name="otherPolicy"]').forEach((r) => (r.checked = r.value === s.other_device_policy));
}

async function patchSetting(patch) {
  if (!api()) return;
  const res = await api().update_settings(patch);
  if (res.settings) {
    applyTheme(res.settings.theme); applyViewMode(res.settings.view_mode); syncSettingsControls(res.settings);
    $("sidebarAutoPilot").checked = !!res.settings.auto_pilot; $("apDot").classList.toggle("on", !!res.settings.auto_pilot);
  }
}

async function pollLogs() {
  if (!api()) return;
  const news = await api().get_logs(state.lastLogId);
  if (news && news.length) { state.logs.push(...news); if (state.logs.length > 600) state.logs = state.logs.slice(-600); state.lastLogId = news[news.length - 1].id; renderLogs(); }
}

function renderLogs() {
  const box = $("logContainer");
  const filtered = state.logFilter === "ALL" ? state.logs : state.logs.filter((l) => l.level === state.logFilter);
  box.innerHTML = filtered.map((l) => `<div class="log-line"><span class="log-t">${esc(l.time)}</span><span class="log-l ${esc(l.level)}">${esc(l.level)}</span><span class="log-m">${esc(l.message)}</span></div>`).join("");
  box.scrollTop = box.scrollHeight;
}

let _pollFailCount = 0;
async function pollDashboard() {
  if (!api()) return;
  try {
    renderDashboard(await api().get_dashboard_state());
    _pollFailCount = 0;
  } catch (e) {
    _pollFailCount++;
    if (_pollFailCount === 3) toast("Arka plan durum bağlantısı yeniden senkronize ediliyor...", "warn");
  }
}

/* ============== EVENTS ============== */
function bindEvents() {
  document.querySelectorAll(".nav-item").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  document.querySelectorAll("[data-goto]").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.goto)));
  $("topAccountChip").addEventListener("click", () => switchTab("accounts"));
  $("topSecPill").addEventListener("click", () => switchTab("privacy"));
  $("topActiveModePill").addEventListener("click", () => switchTab("booster"));
  $("sidebarAutoPilot").addEventListener("change", (e) => patchSetting({ auto_pilot: e.target.checked }));
  $("btnDemoMode").addEventListener("click", async () => {
    const r = await api().toggle_demo_mode(null);
    if (r && r.ok) {
      syncDemoButton(r.demo_mode);
      if (r.dashboard) renderDashboard(r.dashboard);
      if (state.tab === "radar") loadRadar(false);
      else if (state.tab === "booster") loadBooster();
      else if (state.tab === "dns") loadDns();
      else if (state.tab === "accounts") loadAccounts();
      else if (state.tab === "privacy") loadSecurityReport();
      toast(r.demo_mode ? "Anonim / Demo Modu AÇIK — kişisel bilgiler ekranda gizlendi." : "Anonim / Demo Modu kapatıldı.");
    }
  });
  $("btnOpenPortal").addEventListener("click", () => api().open_portal_browser());
  $("viewModeSwitch").querySelectorAll(".seg-btn").forEach((b) => b.addEventListener("click", () => patchSetting({ view_mode: b.dataset.mode })));
  $("btnGlobalRefresh").addEventListener("click", async () => { toast("Eşitleniyor..."); renderDashboard(await api().refresh_status()); toast("Güncellendi!"); });

  $("btnReconnect").addEventListener("click", () => performLogin(null, null));
  $("btnSmartRescue").addEventListener("click", () => performSmartRescue(null));
  $("btnLastActions").addEventListener("click", loadLastActionsModal);
  $("btnCloseLastActions").addEventListener("click", () => $("lastActionsModal").classList.remove("open"));
  $("btnDoneLastActions").addEventListener("click", () => $("lastActionsModal").classList.remove("open"));
  $("btnRefreshLastActions").addEventListener("click", loadLastActionsModal);
  $("btnLogout").addEventListener("click", async () => {
    const r = await api().logout_gsb();
    if (r.dashboard) renderDashboard(r.dashboard);
    if (r.verified_logged_out) toast("GSB Wi-Fi oturumu sonlandırıldı ve doğrulandı.", "warn");
    else toast("Oturum sunucu tarafından kapatılamadı — GSB Portal Sayfası'ndan çıkış yapabilirsiniz.", "err");
  });

  // Instant Quick Mode Buttons (Dashboard)
  document.querySelectorAll("[data-quick-prof]").forEach((btn) => btn.addEventListener("click", () => applyProfileInstant(btn.dataset.quickProf, btn)));
  $("btnQuickBestAp").addEventListener("click", async () => { toast("◎ En iyi modem taranıyor..."); const r = await api().connect_best_modem(); toast(r.ok ? `Bağlandı: ${r.recommended?.bssid} (Skor ${r.recommended?.score})` : (r.message || "Bulunamadı"), r.ok ? "ok" : "warn"); pollDashboard(); });
  $("quickTimerGroup").querySelectorAll(".seg-btn").forEach((b) => b.addEventListener("click", async () => { const m = Number(b.dataset.mins); await api().set_auto_logout_timer(m); toast(m > 0 ? `Otomatik çıkış: ${m} dk` : "Zamanlayıcı kapatıldı."); pollDashboard(); }));

  $("btnSpeedTest").addEventListener("click", async () => {
    state.diagRunning = true;
    $("btnSpeedTest").disabled = true; $("btnSpeedTest").textContent = "Ölçülüyor...";
    try {
      const r = await api().run_speed_test();
      if (r.ok) { $("stDl").textContent = `${r.download_mbps} Mbps`; $("stUl").textContent = `${r.upload_mbps} Mbps`; $("stPing").textContent = `${r.ping_ms} ms (±${r.jitter_ms})`; toast(`Hız: ↓ ${r.download_mbps} • ↑ ${r.upload_mbps} Mbps`); }
      else toast(r.message || "Başarısız.", "err");
    } finally {
      state.diagRunning = false;
      $("btnSpeedTest").disabled = false; $("btnSpeedTest").textContent = "Hız Testi";
    }
  });

  // Supercharged Radar
  $("radarFilterGroup").querySelectorAll(".seg-btn").forEach((b) => b.addEventListener("click", () => {
    state.radarFilter = b.dataset.filter; $("radarFilterGroup").querySelectorAll(".seg-btn").forEach((x) => x.classList.toggle("active", x === b)); renderRadarList();
  }));
  $("specBandSwitch").querySelectorAll(".seg-btn").forEach((b) => b.addEventListener("click", () => {
    state.specBand = b.dataset.spec; $("specBandSwitch").querySelectorAll(".seg-btn").forEach((x) => x.classList.toggle("active", x === b)); drawSpectrumCanvas();
  }));
  $("inpRadarSearch").addEventListener("input", (e) => { state.radarSearch = e.target.value; renderRadarList(); });
  $("selRadarSort").addEventListener("change", (e) => { state.radarSort = e.target.value; renderRadarList(); });
  $("chkAutoScanRadar").addEventListener("change", (e) => {
    if (state.radarAutoTimer) { clearInterval(state.radarAutoTimer); state.radarAutoTimer = null; }
    if (e.target.checked) state.radarAutoTimer = setInterval(() => {
      if (state.tab === "radar" && !state.diagRunning && !state.dashboard?.detected_game) loadRadar(true, false, true);
    }, 10000);
  });
  $("btnActiveScan").addEventListener("click", () => loadRadar(true, false));
  $("btnDeepScan").addEventListener("click", () => loadRadar(true, true));
  if ($("btnOpenLocationSettings")) $("btnOpenLocationSettings").addEventListener("click", async () => {
    const r = await api().open_windows_location_settings();
    if (r && r.ok) toast("Windows Konum Ayarları açıldı — Konum ve Masaüstü uygulamaları iznini açıp tekrar tarayın.");
    else toast("Ayarlar açılamadı — Windows Ayarlar → Gizlilik ve güvenlik → Konum'u manuel açın.", "warn");
  });
  $("btnConnectBest").addEventListener("click", async () => {
    $("btnConnectBest").disabled = true;
    try {
      const r = await api().connect_best_modem();
      if (r.scan) state.radar = r.scan; renderRadarList(); drawSpectrumCanvas();
      toast(r.ok ? `Bağlandı: ${r.recommended?.bssid}` : (r.message || "Başarısız"), r.ok ? "ok" : "err");
    } finally {
      $("btnConnectBest").disabled = false;
    }
  });
  $("radarCanvas").addEventListener("click", (e) => {
    const rect = e.target.getBoundingClientRect();
    const x = (e.clientX - rect.left) * (320 / rect.width), y = (e.clientY - rect.top) * (320 / rect.height);
    for (const n of state.radarNodeCoords) if (Math.hypot(n.x - x, n.y - y) < 16) { state.selectedBssid = n.bssid; renderRadarList(); break; }
  });
  $("radarCanvas").addEventListener("mousemove", (e) => {
    const tip = $("radarTooltip");
    const rect = e.target.getBoundingClientRect();
    const x = (e.clientX - rect.left) * (320 / rect.width), y = (e.clientY - rect.top) * (320 / rect.height);
    const hit = state.radarNodeCoords.find((n) => Math.hypot(n.x - x, n.y - y) < 14);
    if (hit && hit.ap) {
      tip.style.display = "block";
      tip.style.left = Math.min(rect.width - 170, Math.max(8, e.clientX - rect.left + 12)) + "px";
      tip.style.top = Math.max(8, e.clientY - rect.top - 28) + "px";
      tip.textContent = `${hit.ap.ssid} • ${hit.ap.band} • %${hit.ap.signal} (${hit.ap.rssi} dBm) • Skor ${hit.ap.score}`;
    } else { tip.style.display = "none"; }
  });
  $("radarCanvas").addEventListener("mouseleave", () => { $("radarTooltip").style.display = "none"; });

  // Turbo Booster
  $("selActiveAdapter").addEventListener("change", async (e) => { const r = await api().select_adapter(e.target.value); state.booster = r; renderBooster(r); toast("Hedef bağdaştırıcı güncellendi!"); });
  $("chkAutoGameMode").addEventListener("change", (e) => patchSetting({ auto_game_mode: e.target.checked }));
  document.querySelectorAll(".profile-card").forEach((card) => {
    const btn = card.querySelector(".prof-btn");
    btn.addEventListener("click", () => applyProfileInstant(card.dataset.profile, btn));
  });
  document.querySelectorAll("[data-boost-toggle]").forEach((inp) => inp.addEventListener("change", async (e) => {
    const r = await api().toggle_boost_setting(inp.dataset.boostToggle, e.target.checked);
    if (r.ok) { renderBooster({ state: r.state, active_apps: state.booster?.active_apps || [] }); toast("Ayar güncellendi!"); }
    else { e.target.checked = !e.target.checked; toast(r.message || "Hata", "err"); }
  }));
  $("selCongestion").addEventListener("change", async (e) => {
    const sel = e.target;
    const lbl = sel.options[sel.selectedIndex]?.textContent || sel.value.toUpperCase();
    const r = await api().toggle_boost_setting("congestion_provider", sel.value);
    if (r.ok) {
      renderBooster({ state: r.state, active_apps: state.booster?.active_apps || [] });
      toast(`TCP motoru uygulandı: ${lbl}`);
    } else {
      toast(r.message || "TCP motoru değiştirilemedi.", "warn");
    }
  });
  $("selPrefBand").addEventListener("change", async (e) => { const r = await api().toggle_boost_setting("RoamingPreferredBandType", e.target.value); if (r.ok) { renderBooster({ state: r.state, active_apps: state.booster?.active_apps || [] }); toast("Bant güncellendi!"); } });
  $("selRoam").addEventListener("change", async (e) => { const r = await api().toggle_boost_setting("RoamAggressiveness", e.target.value); if (r.ok) { renderBooster({ state: r.state, active_apps: state.booster?.active_apps || [] }); toast("Dolaşım güncellendi!"); } });
  $("btnFindMtu").addEventListener("click", async () => {
    $("btnFindMtu").disabled = true; $("btnFindMtu").textContent = "Taranıyor...";
    try {
      const r = await api().find_optimal_mtu();
      if (r.ok) {
        $("inpMtu").value = r.optimal_mtu;
        $("mtuStatusLine").textContent = `Bulunan En İyi MTU: ${r.optimal_mtu} • ${r.note || r.method || "Doğrulandı"}`;
        toast(`✓ Optimal MTU: ${r.optimal_mtu} (${r.method || "Doğrulandı"})`);
      } else {
        toast(r.message || "Ölçülemedi", "err");
      }
    } finally {
      $("btnFindMtu").disabled = false; $("btnFindMtu").textContent = "◎ Optimal MTU Bul";
    }
  });
  $("btnApplyMtu").addEventListener("click", async () => { const v = Number($("inpMtu").value); const r = await api().apply_mtu(v); if (r.ok) { renderBooster({ state: r.state, active_apps: state.booster?.active_apps || [] }); toast(`MTU ${v} uygulandı!`); } else toast(r.message || "Hata", "err"); });
  $("btnFlushNet").addEventListener("click", async () => toast((await api().flush_network()).message || "Temizlendi!"));
  $("btnRefreshApps").addEventListener("click", async () => { const a = await api().get_active_network_apps(); if (state.booster) state.booster.active_apps = a; renderActiveApps(a); });

  // Dedicated Gaming & Cinema Bufferbloat Labs
  $("btnRunGameBloat").addEventListener("click", runGameBloat);
  $("btnGameApplyProf").addEventListener("click", (e) => applyProfileInstant("gaming", e.currentTarget));
  $("btnGameGwCheck").addEventListener("click", async () => {
    const r = await api().run_gateway_check();
    $("gAdvice").textContent = r.verdict || "";
    $("gGwBadge").textContent = `Modem: ${r.gateway_ms ?? "--"}ms → Net: ${r.internet_ms ?? "--"}ms`;
    toast(r.verdict || "Tamamlandı");
  });
  $("btnRunCinemaBloat").addEventListener("click", runCinemaBloat);
  $("btnCinemaApplyProf").addEventListener("click", (e) => applyProfileInstant("cinema", e.currentTarget));

  // DNS
  $("chkSmartPortalDns").addEventListener("change", (e) => patchSetting({ smart_portal_dns: e.target.checked }));
  $("btnFlushDns").addEventListener("click", async () => { await api().flush_dns(); toast("DNS önbelleği temizlendi!"); });
  $("btnBenchDns").addEventListener("click", async () => {
    $("btnBenchDns").disabled = true; $("btnBenchDns").textContent = "Test Ediliyor...";
    try {
      const res = await api().benchmark_dns();
      state.dnsBench = {}; res.forEach((r) => (state.dnsBench[r.id] = r));
      const first = res[0] || {};
      const hj = { hijacked: !!first.udp53_hijacked, warning: first.udp53_warning || "", reason: first.udp53_reason || "" };
      if (state.dns) state.dns.udp53_hijack = hj;
      renderDnsHijackBanner(hj);
      renderDns(state.dns);
      const best = res.find((r) => r.fastest);
      if (hj.hijacked) toast("⚠ Yurt ağı UDP 53'ü yönlendiriyor — sonuçlar yerel proxy'yi yansıtır (DoH gerekir).", "warn");
      else if (best) toast(`En hızlı DNS: ${best.name} (${best.avg_ms} ms ±${best.jitter_ms ?? 0})`);
    } finally {
      $("btnBenchDns").disabled = false; $("btnBenchDns").textContent = "⚡ DNS Hız Testi Yap";
    }
  });
  $("btnAutoFastestDns").addEventListener("click", async () => {
    const btn = $("btnAutoFastestDns");
    btn.disabled = true; btn.textContent = "🏆 En Hızlısı Ölçülüyor...";
    try {
      const r = await api().apply_fastest_dns();
      if (r.results) {
        state.dnsBench = {}; r.results.forEach((x) => (state.dnsBench[x.id] = x));
        const f0 = r.results[0] || {};
        const hj = { hijacked: !!f0.udp53_hijacked, warning: f0.udp53_warning || "", reason: f0.udp53_reason || "" };
        renderDnsHijackBanner(hj);
      }
      if (r.status) renderDns(r.status);
      if (r.ok && r.fastest) {
        if (r.fastest.udp53_hijacked) toast("⚠ Yurt ağı UDP 53 yönlendiriyor (yerel proxy); yine de en düşük gecikmeli profil uygulandı.", "warn");
        else toast(`🏆 En hızlı DNS uygulandı: ${r.fastest.name} (${r.fastest.avg_ms} ms)`);
      } else toast(r.message || "En hızlı DNS uygulanamadı.", "err");
    } finally {
      btn.disabled = false; btn.textContent = "🏆 En Hızlı DNS'i Bul & Uygula";
    }
  });
  $("btnApplyCustomDns").addEventListener("click", async () => { const r = await api().apply_dns("custom", $("inpDns1").value, $("inpDns2").value); if (r.ok) { renderDns(r.status); toast("Özel DNS uygulandı!"); } else toast(r.message || "Hata", "err"); });
  $("btnRunPing").addEventListener("click", async () => {
    $("btnRunPing").disabled = true; $("pingResultsList").innerHTML = `<div class="empty-msg">Ölçüm yapılıyor...</div>`;
    try {
      const rows = await api().run_ping_diagnostics();
      $("pingResultsList").innerHTML = rows.map((r) => `<div class="ping-row"><div><b>${esc(r.label)}</b> <span class="muted mono">${esc(r.host)}</span></div><span class="pill ${r.ok ? "" : "err"} mono">${r.ok ? `${esc(r.avg_ms)} ms (±${esc(r.jitter_ms)})` : "Erişim Yok"}</span></div>`).join("");
    } finally {
      $("btnRunPing").disabled = false;
    }
  });

  // Security & Diagnostic Report Copy
  $("btnCopyDiag").addEventListener("click", async () => {
    const r = await api().get_diagnostic_report_text();
    if (r.ok && r.text) {
      try { await navigator.clipboard.writeText(r.text); toast("📋 Maskeli tanılama raporu panoya kopyalandı!"); }
      catch (e) { toast("Rapor oluşturuldu (panoya erişilemedi).", "warn"); }
    }
  });
  $("btnReverifySec").addEventListener("click", async () => { await loadSecurityReport(); toast("🛡 Yerel güvenlik ve ağ denetimi tamamlandı!"); });
  $("btnOpenDataDir").addEventListener("click", () => api().open_data_folder());
  $("btnWipeData").addEventListener("click", async () => { if (!confirm("Tüm kayıtlı GSB hesapları, ayarlar ve yerel veriler silinsin mi?")) return; const r = await api().wipe_all_local_data(); if (r.ok) { toast("Tüm yerel veriler silindi.", "warn"); loadSecurityReport(); if (r.dashboard) renderDashboard(r.dashboard); } });

  // Fortress Vault PIN Modal
  $("btnVaultSetPin").addEventListener("click", () => openPinModal("set", "🔒 Kasa Ana Şifresi (PIN) Belirle", "En az 4 karakter girin. 600.000 tur PBKDF2 + Donanım Entropili DPAPI ile tüm hesaplarınız ikinci kez şifrelenir."));
  $("btnVaultUnlock").addEventListener("click", () => openPinModal("unlock", "🔓 Hesap Kasasını Aç", "Kayıtlı hesaplarınızı kullanmak için Kasa Ana Şifrenizi girin."));
  $("btnVaultRemovePin").addEventListener("click", () => openPinModal("remove", "Ana PIN Kilidini Kaldır", "Onaylamak için mevcut Kasa Ana Şifrenizi girin (Donanım Entropili DPAPI V2 aktif kalacaktır)."));
  $("btnVaultResetEmpty").addEventListener("click", async () => {
    const r = await api().reset_empty_vault_pin();
    if (r && r.ok) { renderAccounts(r); toast("Boş kasa PIN kilidi sıfırlandı!"); }
    else toast((r && r.message) || "Sıfırlanamadı.", "err");
  });
  $("btnVaultLock").addEventListener("click", async () => { renderAccounts(await api().lock_vault()); toast("🔒 Kasa kilitlendi — anahtar bellekten silindi."); pollDashboard(); });
  $("btnExportVault").addEventListener("click", () => {
    if (state.lastAccountsData && state.lastAccountsData.locked) {
      toast("Önce Kasa Ana PIN'ini açın.", "warn");
      openPinModal("unlock", "🔓 Hesap Kasasını Aç", "Şifreli yedek alabilmek için önce Kasa Ana PIN'inizi girin.");
      return;
    }
    openPinModal("export_backup", "📦 Şifreli Kasa Yedeği Al (.gsbvault)", "Yeni bilgisayarda açmak için en az 6 karakterlik güçlü bir yedekleme parolası belirleyin (600K PBKDF2-HMAC-SHA256).");
  });
  $("btnImportVault").addEventListener("click", () => {
    if (state.lastAccountsData && state.lastAccountsData.locked) {
      toast("Önce Kasa Ana PIN'ini açın.", "warn");
      openPinModal("unlock", "🔓 Hesap Kasasını Aç", "Yedeği içe aktarmak için önce Kasa Ana PIN'inizi girin.");
      return;
    }
    openPinModal("import_backup", "📥 Şifreli Kasa Yedeği Geri Yükle (.gsbvault)", "Yedek alırken belirlediğiniz yedekleme parolasını girin, ardından .gsbvault dosyasını seçin.");
  });
  $("btnClosePinModal").addEventListener("click", () => { state.pendingLoginAfterUnlock = null; $("pinModal").classList.remove("open"); });
  $("btnCancelPin").addEventListener("click", () => { state.pendingLoginAfterUnlock = null; $("pinModal").classList.remove("open"); });
  async function submitPinModal() {
    const act = $("pinModalAction").value;
    const pin = $("inpVaultPin").value;
    const minLen = (act === "export_backup" || act === "import_backup") ? 6 : 4;
    if (!pin || pin.trim().length < minLen) { toast(`Parola/PIN en az ${minLen} karakter olmalıdır.`, "warn"); return; }
    const btn = $("btnConfirmPin");
    btn.disabled = true; btn.textContent = "İşleniyor...";
    try {
      let r;
      if (act === "set") r = await api().set_vault_pin(pin, "");
      else if (act === "unlock") r = await api().unlock_vault(pin);
      else if (act === "export_backup") {
        $("pinModal").classList.remove("open");
        r = await api().export_vault_backup_dialog(pin);
        if (r && r.cancelled) return;
        if (r && r.ok) toast(`📦 ${r.count} hesap şifreli .gsbvault olarak yedeklendi!`);
        else toast((r && r.message) || "Yedekleme başarısız.", "err");
        return;
      }
      else if (act === "import_backup") {
        $("pinModal").classList.remove("open");
        r = await api().import_vault_backup_dialog(pin);
        if (r && r.cancelled) return;
        if (r && r.ok) { renderAccounts(r); pollDashboard(); toast(`📥 ${r.imported} hesap şifreli yedekten kurtarıldı!`); }
        else toast((r && r.message) || "Geri yükleme başarısız.", "err");
        return;
      }
      else r = await api().remove_vault_pin(pin);
      if (r && r.ok) {
        $("pinModal").classList.remove("open");
        renderAccounts(r);
        pollDashboard();
        toast(act === "set" ? "🔒 Kasa Ana PIN (600K PBKDF2) aktif!" : act === "unlock" ? "🔓 Kasa açıldı!" : "PIN kilidi kaldırıldı.");
        if (act === "unlock" && state.pendingLoginAfterUnlock) {
          const pend = state.pendingLoginAfterUnlock;
          state.pendingLoginAfterUnlock = null;
          if (pend.rescue) performSmartRescue(pend.forceKick);
          else performLogin(pend.accountId, pend.forceKick, !!pend.forceSwitch);
        }
      } else toast((r && r.message) || "İşlem başarısız.", "err");
    } finally {
      btn.disabled = false; btn.textContent = "Onayla";
    }
  }
  $("btnConfirmPin").addEventListener("click", submitPinModal);
  $("inpVaultPin").addEventListener("input", updatePinStrengthMeter);
  $("inpVaultPin").addEventListener("keydown", (e) => { if (e.key === "Enter") submitPinModal(); });

  // Accounts & Settings & Logs
  $("btnAddAccount").addEventListener("click", () => {
    if (state.lastAccountsData && state.lastAccountsData.locked) {
      toast("Önce Kasa Ana Şifresini (PIN) açın.", "warn");
      openPinModal("unlock", "🔓 Hesap Kasasını Aç", "Yeni hesap eklemek için önce Kasa Ana Şifrenizi girin.");
      return;
    }
    openAccountModal(null);
  });
  $("btnCloseAccModal").addEventListener("click", () => $("accountModal").classList.remove("open"));
  $("btnCancelAcc").addEventListener("click", () => $("accountModal").classList.remove("open"));
  async function submitAccountModal() {
    const lbl = $("accLabel").value.trim() || "Ana Hesap";
    const tc = $("accTc").value.trim();
    const pw = $("accPass").value;
    const editId = $("accEditId").value;
    if (!editId && (!/^\d{11}$/.test(tc) || tc.startsWith("0"))) {
      toast("Geçerli 11 haneli T.C. Kimlik Numarası girin.", "warn"); return;
    }
    if (editId && tc && !tc.includes("*") && (!/^\d{11}$/.test(tc) || tc.startsWith("0"))) {
      toast("T.C. Kimlik Numarasını değiştirecekseniz geçerli 11 haneli numara girin.", "warn"); return;
    }
    if (!editId && !pw) { toast("GSB Wi-Fi şifresi zorunludur.", "warn"); return; }
    const btn = $("btnSaveAcc");
    btn.disabled = true; btn.textContent = "Şifreleniyor...";
    try {
      const r = await api().save_account(lbl, tc, pw, editId, $("accSetActive").checked);
      if (r && r.ok) { $("accountModal").classList.remove("open"); renderAccounts(r); toast("✓ Hesap Donanım DPAPI ile şifrelenerek kaydedildi!"); pollDashboard(); }
      else toast((r && r.message) || "Hesap kaydedilemedi.", "err");
    } finally {
      btn.disabled = false; btn.textContent = "DPAPI Şifrele & Kaydet";
    }
  }
  $("btnSaveAcc").addEventListener("click", submitAccountModal);
  $("accPass").addEventListener("keydown", (e) => { if (e.key === "Enter") submitAccountModal(); });
  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      $("accountModal").classList.remove("open");
      $("pinModal").classList.remove("open");
      $("otherDeviceModal").classList.remove("open");
      $("lastActionsModal").classList.remove("open");
    }
  });
  $("btnImportIni").addEventListener("click", async () => { const r = await api().import_config_ini_dialog(); if (r.cancelled) return; if (r.ok) { renderAccounts(r); toast(`${r.imported} hesap içe aktarıldı!`); pollDashboard(); } else toast(r.message || "Hata", "err"); });
  $("btnCloseOtherModal").addEventListener("click", () => $("otherDeviceModal").classList.remove("open"));
  $("btnOtherCancel").addEventListener("click", () => $("otherDeviceModal").classList.remove("open"));
  $("btnOtherKick").addEventListener("click", async () => {
    $("otherDeviceModal").classList.remove("open");
    if (state.pendingOtherDeviceAccId === "__rescue__") await performSmartRescue(true);
    else await performLogin(state.pendingOtherDeviceAccId, true, true);
  });

  document.querySelectorAll("[data-theme-pick]").forEach((b) => b.addEventListener("click", () => patchSetting({ theme: b.dataset.themePick })));
  document.querySelectorAll('input[name="otherPolicy"]').forEach((r) => r.addEventListener("change", () => patchSetting({ other_device_policy: r.value })));
  $("setAutoPilot").addEventListener("change", (e) => patchSetting({ auto_pilot: e.target.checked }));
  $("setAutoGame").addEventListener("change", (e) => patchSetting({ auto_game_mode: e.target.checked }));
  $("setAutoSsid").addEventListener("change", (e) => patchSetting({ auto_switch_gsb_ssid: e.target.checked }));
  $("setAutoBestAp").addEventListener("change", (e) => patchSetting({ auto_best_ap: e.target.checked }));
  if ($("setWakeRenew")) $("setWakeRenew").addEventListener("change", (e) => patchSetting({ wake_auto_renew: e.target.checked, proactive_8h_renew: e.target.checked }));
  if ($("setAutoFailover")) $("setAutoFailover").addEventListener("change", (e) => patchSetting({ auto_quota_failover: e.target.checked }));
  $("setPeakHour").addEventListener("change", (e) => patchSetting({ peak_hour_mode: e.target.checked }));
  $("setRetries").addEventListener("change", (e) => patchSetting({ aggressive_retries: Number(e.target.value) }));
  $("setLowQuota").addEventListener("change", (e) => patchSetting({ low_quota_warn_gb: Number(e.target.value) }));
  if ($("setVaultAutoLock")) $("setVaultAutoLock").addEventListener("change", (e) => patchSetting({ vault_autolock_minutes: Number(e.target.value) }));
  if ($("setMobileWarn")) $("setMobileWarn").addEventListener("change", (e) => patchSetting({ mobile_daily_warn_gb: Number(e.target.value) }));
  // Keyboard Shortcuts: Ctrl+1..9 for tabs, F5 for refresh
  window.addEventListener("keydown", (e) => {
    if (e.ctrlKey && e.key >= "1" && e.key <= "9") {
      const tabs = ["dashboard", "radar", "booster", "gamelab", "cinemalab", "dns", "accounts", "privacy", "settings"];
      const idx = Number(e.key) - 1;
      if (tabs[idx]) { e.preventDefault(); switchTab(tabs[idx]); }
    } else if (e.key === "F5") {
      e.preventDefault();
      if (state.tab === "radar") loadRadar(true);
      else pollDashboard();
    }
  });
  $("setTargetSsid").addEventListener("change", (e) => patchSetting({ target_ssid: e.target.value.trim() || "GSBWIFI" }));
  $("setStartup").addEventListener("change", (e) => patchSetting({ start_with_windows: e.target.checked }));
  $("setMinTray").addEventListener("change", (e) => patchSetting({ minimize_to_tray: e.target.checked }));
  $("setNotif").addEventListener("change", (e) => patchSetting({ desktop_notifications: e.target.checked }));
  if ($("setAutoCheckUpdates")) $("setAutoCheckUpdates").addEventListener("change", (e) => patchSetting({ auto_check_updates: e.target.checked }));
  if ($("btnCheckUpdatesNow")) $("btnCheckUpdatesNow").addEventListener("click", async () => {
    const b = $("btnCheckUpdatesNow");
    b.disabled = true; b.textContent = "Bakılıyor...";
    try {
      const r = await api().check_updates_now();
      renderUpdateBanner(r);
      if (r && r.update_available) toast("Yeni sürüm bulundu — üst çubuktan Güncelle'ye tıklayın");
      else if (r && r.ok) toast(`Uygulamanız güncel (v${r.current_version}).`);
      else toast("Sürüm bilgisi alınamadı (ağ veya portal erişimi kapalı olabilir).", "warn");
    } finally {
      b.disabled = false; b.textContent = "Kontrol Et";
    }
  });
  if ($("btnUpdLater")) $("btnUpdLater").addEventListener("click", async () => {
    await api().dismiss_update_banner();
    $("globalUpdateBanner").style.display = "none";
  });
  if ($("btnUpdGithub")) $("btnUpdGithub").addEventListener("click", async () => {
    await api().open_release_page();
  });
  if ($("btnUpdInstall")) $("btnUpdInstall").addEventListener("click", async () => {
    const b = $("btnUpdInstall");
    b.disabled = true; b.textContent = "İndiriliyor...";
    renderUpdateProgress({ active: true, stage: "downloading", pct: 4, message: "Güncelleme başlatılıyor..." });
    const progTimer = setInterval(async () => {
      try {
        const p = await api().get_update_progress();
        renderUpdateProgress(p);
        if (p && p.stage === "verifying") b.textContent = "Doğrulanıyor...";
        else if (p && p.stage === "swapping") b.textContent = "Yeniden Başlatılıyor...";
      } catch (_) {}
    }, 250);
    try {
      const r = await api().apply_app_update();
      if (r && r.ok) {
        renderUpdateProgress({ active: true, stage: "swapping", pct: 100, message: "Güncelleme doğrulandı — uygulama kapatılıp yeni sürüm başlatılıyor..." });
        toast(r.message || "Güncelleme doğrulandı, yeniden başlatılıyor...");
      } else {
        renderUpdateProgress({ active: false, stage: "error" });
        toast((r && r.message) || "Güncelleme uygulanamadı.", r && r.source_mode ? "warn" : "err");
        b.disabled = false; b.textContent = "Güncelle";
      }
    } catch (e) {
      renderUpdateProgress({ active: false, stage: "error" });
      toast(`Güncelleme hatası: ${(e && e.message) || "Bağlantı hatası."}`, "err");
      b.disabled = false; b.textContent = "Güncelle";
    } finally {
      clearInterval(progTimer);
    }
  });

  $("logFilterGroup").querySelectorAll(".seg-btn").forEach((b) => b.addEventListener("click", () => { state.logFilter = b.dataset.lvl; $("logFilterGroup").querySelectorAll(".seg-btn").forEach((x) => x.classList.toggle("active", x === b)); renderLogs(); }));
  $("btnClearLogs").addEventListener("click", async () => { await api().clear_logs(); state.logs = []; state.lastLogId = 0; pollLogs(); });
  $("btnExportLogs").addEventListener("click", async () => { if ((await api().export_logs()).ok) toast("Günlük masaüstüne kaydedildi!"); });
}

window.addEventListener("pywebviewready", async () => {
  bindEvents();
  await pollDashboard();
  await pollLogs();
  requestAnimationFrame(drawRadarFrame);
  setInterval(tickLiveSessionClock, 1000);
  setInterval(() => { pollDashboard(); if (state.tab === "logs") pollLogs(); }, 1500);
});
