(function () {
  const CLASSES = ["Benign", "DoS/DDoS", "Brute Force-Web", "SQL Injection"];
  const CLASS_COLORS = {
    "Benign": "var(--benign-fg)",
    "DoS/DDoS": "var(--dos-color)",
    "Brute Force-Web": "var(--bf-color)",
    "SQL Injection": "var(--sqli-color)"
  };
  const VIEW_TITLES = {
    dashboard: "Dashboard",
    logs: "Logs & Raw Data",
    analytics: "Attack Analytics",
    "sim-bruteforce": "Simulasi: Brute Force-Web",
    "sim-sqli": "Simulasi: SQL Injection",
    "sim-dos": "Simulasi: DoS / DDoS",
    "sim-benign": "Simulasi: Normal Baseline"
  };
  const SIM_SCENARIOS = {
    "sim-bruteforce": {
      label: "Brute Force-Web",
      title: "Brute Force-Web (Login)",
      target: "POST http://192.168.56.101:8000/login.php",
      desc: "Menguji percobaan login berulang terhadap form autentikasi website target dari Kali Linux.",
      cmd: "python3 /home/rogue8/ips-lab-tests/test_lab_login_attempts.py"
    },
    "sim-sqli": {
      label: "SQL Injection",
      title: "SQL Injection (Search / Detail)",
      target: "GET http://192.168.56.101:8000/search.php?q=...",
      desc: "Menguji payload SQL Injection pada parameter pencarian atau detail produk.",
      cmd: "curl -s \"http://192.168.56.101:8000/search.php?q=%27%20OR%201%3D1--\""
    },
    "sim-dos": {
      label: "DoS/DDoS",
      title: "DoS / DDoS (HTTP Flood)",
      target: "GET http://192.168.56.101:8000/",
      desc: "Menguji lonjakan trafik HTTP paralel dalam batas aman lab VirtualBox.",
      cmd: "python3 goldeneye.py http://192.168.56.101:8000 -w 10 -s 200 -m get"
    },
    "sim-benign": {
      label: "Benign",
      title: "Normal Traffic Baseline",
      target: "GET http://192.168.56.101:8000/products.php",
      desc: "Aktivitas browsing normal untuk memverifikasi False Positive Rate tetap rendah.",
      cmd: "curl -s http://192.168.56.101:8000/products.php"
    }
  };

  const state = {
    view: "dashboard",
    polling: true,
    timerId: null,
    tab: "all",
    sourceMode: "",
    runId: "",
    ipQuery: "",
    simFilterLabel: "",
    events: [],
    lastOverview: null,
    lastAnalytics: null
  };

  const el = {
    sidebar: document.getElementById("sidebar"),
    backdrop: document.getElementById("sidebar-backdrop"),
    menuToggle: document.getElementById("menu-toggle-btn"),
    viewTitle: document.getElementById("view-title"),
    dbPath: document.getElementById("db-path-label"),
    statusDot: document.getElementById("live-status-dot"),
    statusText: document.getElementById("live-status-text"),
    togglePolling: document.getElementById("toggle-polling-btn"),
    refreshNow: document.getElementById("refresh-now-btn"),
    toggleTheme: document.getElementById("toggle-theme-btn"),
    errorBox: document.getElementById("global-error-box"),
    errorMsg: document.getElementById("global-error-msg"),
    retryBtn: document.getElementById("retry-btn"),
    kpiTotal: document.getElementById("kpi-total"),
    kpiAttacks: document.getElementById("kpi-attacks"),
    kpiAttackCard: document.getElementById("kpi-attack-card"),
    kpiAnomaly: document.getElementById("kpi-anomaly"),
    kpiLatency: document.getElementById("kpi-latency"),
    kpiCpu: document.getElementById("kpi-cpu"),
    donut: document.getElementById("donut-container"),
    timeline: document.getElementById("timeline-container"),
    dashState: document.getElementById("dash-events-state"),
    dashTableWrap: document.getElementById("dash-table-wrap"),
    dashTbody: document.getElementById("dash-tbody"),
    gotoLogsBtn: document.getElementById("goto-logs-btn"),
    logsSubtitle: document.getElementById("logs-subtitle"),
    logsLoading: document.getElementById("logs-loading"),
    logsEmpty: document.getElementById("logs-empty"),
    logsEmptyTitle: document.getElementById("logs-empty-title"),
    logsEmptyDesc: document.getElementById("logs-empty-desc"),
    logsTableWrap: document.getElementById("logs-table-wrap"),
    logsTbody: document.getElementById("logs-tbody"),
    exportCsvBtn: document.getElementById("export-csv-btn"),
    topAttackIpsWrap: document.getElementById("top-attack-ips-wrap"),
    classBreakdownWrap: document.getElementById("class-breakdown-wrap"),
    runsTableWrap: document.getElementById("runs-table-wrap"),
    simDetailTitle: document.getElementById("sim-detail-title"),
    simDetailDesc: document.getElementById("sim-detail-desc"),
    simDetailTarget: document.getElementById("sim-detail-target"),
    simDetailCmd: document.getElementById("sim-detail-cmd"),
    simLogTitle: document.getElementById("sim-log-title"),
    simLogSub: document.getElementById("sim-log-sub"),
    simLogsWrap: document.getElementById("sim-logs-wrap"),
    dialog: document.getElementById("detail-dialog"),
    dialogKv: document.getElementById("dialog-kv"),
    dialogProbs: document.getElementById("dialog-probs"),
    closeDialog: document.getElementById("close-dialog-btn")
  };

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    el.toggleTheme.textContent = theme === "dark" ? "Mode Terang" : "Mode Gelap";
    try { localStorage.setItem("ips_monitor_theme", theme); } catch (_) {}
  }

  const savedTheme = (() => {
    try { return localStorage.getItem("ips_monitor_theme"); } catch (_) { return null; }
  })();
  applyTheme(savedTheme === "dark" ? "dark" : "light");

  el.toggleTheme.addEventListener("click", () => {
    const current = document.documentElement.getAttribute("data-theme");
    applyTheme(current === "dark" ? "light" : "dark");
  });

  function closeMobileMenu() {
    el.sidebar.classList.remove("open");
    el.backdrop.classList.remove("open");
    el.menuToggle.setAttribute("aria-expanded", "false");
  }

  el.menuToggle.addEventListener("click", () => {
    const isOpen = el.sidebar.classList.toggle("open");
    el.backdrop.classList.toggle("open", isOpen);
    el.menuToggle.setAttribute("aria-expanded", String(isOpen));
  });

  el.backdrop.addEventListener("click", closeMobileMenu);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeMobileMenu();
  });

  function switchView(viewName) {
    state.view = viewName;
    el.viewTitle.textContent = VIEW_TITLES[viewName] || "Dashboard";
    const isSim = viewName.startsWith("sim-");
    ["dashboard", "logs", "analytics"].forEach((v) => {
      const sec = document.getElementById(`view-${v}`);
      if (sec) sec.hidden = v !== viewName;
    });
    const simSec = document.getElementById("view-simulation");
    if (simSec) simSec.hidden = !isSim;

    if (isSim && SIM_SCENARIOS[viewName]) {
      const sc = SIM_SCENARIOS[viewName];
      state.simFilterLabel = sc.label;
      el.simDetailTitle.textContent = sc.title;
      el.simDetailDesc.textContent = sc.desc;
      el.simDetailTarget.textContent = sc.target;
      el.simDetailCmd.textContent = sc.cmd;
      el.simLogTitle.textContent = `Log Deteksi: ${sc.label}`;
      el.simLogSub.textContent = `Menampilkan event terbaru untuk kelas ${sc.label} secara live (auto-polling 3 detik).`;
    } else {
      state.simFilterLabel = "";
    }

    document.querySelectorAll(".nav-btn").forEach((btn) => {
      const active = btn.getAttribute("data-view") === viewName;
      if (active) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    });
    closeMobileMenu();
    loadData();
  }

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.getAttribute("data-view")));
  });
  el.gotoLogsBtn.addEventListener("click", () => switchView("logs"));

  function updatePollingUi(errorState) {
    el.statusDot.classList.remove("paused", "error");
    if (errorState) {
      el.statusDot.classList.add("error");
      el.statusText.textContent = "Koneksi gagal";
    } else if (state.polling) {
      el.statusText.textContent = "Polling aktif (3 dtk)";
      el.togglePolling.textContent = "Jeda Polling";
    } else {
      el.statusDot.classList.add("paused");
      el.statusText.textContent = "Polling dijeda";
      el.togglePolling.textContent = "Lanjut Polling";
    }
  }

  function buildQuery(extra) {
    const p = new URLSearchParams();
    if (state.sourceMode) p.set("source_mode", state.sourceMode);
    if (state.runId) p.set("run_id", state.runId);
    if (extra) {
      Object.entries(extra).forEach(([k, v]) => {
        if (v !== undefined && v !== null && v !== "") p.set(k, v);
      });
    }
    return p.toString();
  }

  function renderDonut(counts, total) {
    el.donut.textContent = "";
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 120 120");
    svg.setAttribute("class", "donut-svg");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Grafik donat distribusi 4 kelas prediksi");

    const r = 44;
    const c = 2 * Math.PI * r;
    const bgCircle = document.createElementNS(ns, "circle");
    bgCircle.setAttribute("cx", "60");
    bgCircle.setAttribute("cy", "60");
    bgCircle.setAttribute("r", String(r));
    bgCircle.setAttribute("fill", "none");
    bgCircle.setAttribute("stroke", "var(--border)");
    bgCircle.setAttribute("stroke-width", "16");
    svg.appendChild(bgCircle);

    if (total > 0) {
      let offset = 0;
      CLASSES.forEach((cls) => {
        const val = Number(counts[cls] || 0);
        if (val <= 0) return;
        const segLen = (val / total) * c;
        const seg = document.createElementNS(ns, "circle");
        seg.setAttribute("cx", "60");
        seg.setAttribute("cy", "60");
        seg.setAttribute("r", String(r));
        seg.setAttribute("fill", "none");
        seg.setAttribute("stroke", CLASS_COLORS[cls]);
        seg.setAttribute("stroke-width", "16");
        seg.setAttribute("stroke-dasharray", `${segLen} ${c - segLen}`);
        seg.setAttribute("stroke-dashoffset", String(-offset));
        seg.setAttribute("transform", "rotate(-90 60 60)");
        svg.appendChild(seg);
        offset += segLen;
      });
    }

    const centerTxt = document.createElementNS(ns, "text");
    centerTxt.setAttribute("x", "60");
    centerTxt.setAttribute("y", "58");
    centerTxt.setAttribute("text-anchor", "middle");
    centerTxt.setAttribute("fill", "var(--text-primary)");
    centerTxt.setAttribute("font-size", "16");
    centerTxt.setAttribute("font-weight", "700");
    centerTxt.textContent = String(total);
    svg.appendChild(centerTxt);

    const subTxt = document.createElementNS(ns, "text");
    subTxt.setAttribute("x", "60");
    subTxt.setAttribute("y", "73");
    subTxt.setAttribute("text-anchor", "middle");
    subTxt.setAttribute("fill", "var(--text-secondary)");
    subTxt.setAttribute("font-size", "9");
    subTxt.textContent = "flow";
    svg.appendChild(subTxt);

    const ul = document.createElement("ul");
    ul.className = "legend-list";
    CLASSES.forEach((cls) => {
      const val = Number(counts[cls] || 0);
      const pct = total > 0 ? ((val / total) * 100).toFixed(1) : "0.0";
      const li = document.createElement("li");
      li.className = "legend-item";

      const left = document.createElement("span");
      left.className = "legend-left";
      const sw = document.createElement("span");
      sw.className = "legend-swatch";
      sw.style.backgroundColor = CLASS_COLORS[cls];
      const lbl = document.createElement("span");
      lbl.textContent = cls;
      left.append(sw, lbl);

      const right = document.createElement("span");
      right.className = "legend-val";
      right.textContent = `${val} (${pct}%)`;

      li.append(left, right);
      ul.appendChild(li);
    });

    el.donut.append(svg, ul);
  }

  function renderTimeline(timeline) {
    el.timeline.textContent = "";
    if (!timeline || timeline.length === 0) {
      const box = document.createElement("div");
      box.className = "state-box";
      const h3 = document.createElement("h3");
      h3.textContent = "Belum ada data timeline";
      const p = document.createElement("p");
      p.textContent = "Grafik muncul otomatis setelah ada flow deteksi yang tersimpan.";
      box.append(h3, p);
      el.timeline.appendChild(box);
      return;
    }

    const w = 620, h = 196, padL = 36, padR = 12, padT = 14, padB = 32;
    const plotW = w - padL - padR, plotH = h - padT - padB;
    const maxVal = Math.max(1, ...timeline.map((d) => d.total));
    const barSlot = plotW / timeline.length;
    const barW = Math.max(8, Math.min(34, barSlot * 0.65));

    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
    svg.setAttribute("class", "timeline-svg");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Grafik batang aktivitas flow normal dan serangan per menit");

    const axis = document.createElementNS(ns, "line");
    axis.setAttribute("x1", String(padL));
    axis.setAttribute("y1", String(padT + plotH));
    axis.setAttribute("x2", String(w - padR));
    axis.setAttribute("y2", String(padT + plotH));
    axis.setAttribute("stroke", "var(--border-strong)");
    svg.appendChild(axis);

    [[padT + 10, String(maxVal)], [padT + plotH, "0"]].forEach(([y, txt]) => {
      const lbl = document.createElementNS(ns, "text");
      lbl.setAttribute("x", String(padL - 6));
      lbl.setAttribute("y", String(y));
      lbl.setAttribute("text-anchor", "end");
      lbl.setAttribute("fill", "var(--text-secondary)");
      lbl.setAttribute("font-size", "11");
      lbl.textContent = txt;
      svg.appendChild(lbl);
    });

    timeline.forEach((bucket, idx) => {
      const x = padL + idx * barSlot + (barSlot - barW) / 2;
      const benignH = (bucket.benign / maxVal) * plotH;
      const attackH = (bucket.attacks / maxVal) * plotH;

      if (benignH > 0) {
        const rb = document.createElementNS(ns, "rect");
        rb.setAttribute("x", String(x));
        rb.setAttribute("y", String(padT + plotH - benignH));
        rb.setAttribute("width", String(barW));
        rb.setAttribute("height", String(benignH));
        rb.setAttribute("fill", "var(--accent)");
        svg.appendChild(rb);
      }
      if (attackH > 0) {
        const ra = document.createElementNS(ns, "rect");
        ra.setAttribute("x", String(x));
        ra.setAttribute("y", String(padT + plotH - benignH - attackH));
        ra.setAttribute("width", String(barW));
        ra.setAttribute("height", String(attackH));
        ra.setAttribute("fill", "var(--dos-color)");
        svg.appendChild(ra);
      }

      if (timeline.length <= 10 || idx === 0 || idx === timeline.length - 1 || idx % Math.ceil(timeline.length / 5) === 0) {
        const t = document.createElementNS(ns, "text");
        t.setAttribute("x", String(x + barW / 2));
        t.setAttribute("y", String(h - 10));
        t.setAttribute("text-anchor", "middle");
        t.setAttribute("fill", "var(--text-secondary)");
        t.setAttribute("font-size", "10");
        t.textContent = bucket.bucket_utc.slice(11, 16);
        svg.appendChild(t);
      }
    });

    el.timeline.appendChild(svg);
  }

  function renderProbBars(container, probs) {
    container.textContent = "";
    CLASSES.forEach((cls) => {
      const pct = Number(probs[cls] || 0) * 100;
      const row = document.createElement("div");
      row.className = "class-row";
      const head = document.createElement("div");
      head.className = "class-row-head";
      const n = document.createElement("span");
      n.textContent = cls;
      const v = document.createElement("span");
      v.className = "mono";
      v.textContent = `${pct.toFixed(2)}%`;
      head.append(n, v);

      const track = document.createElement("div");
      track.className = "bar-track";
      const fill = document.createElement("div");
      fill.className = "bar-fill " + (cls === "Benign" ? "bar-benign" : "bar-attack");
      fill.style.width = `${Math.max(0, Math.min(100, pct))}%`;
      track.appendChild(fill);
      row.append(head, track);
      container.appendChild(row);
    });
  }

  function openDetail(item) {
    el.dialogKv.textContent = "";
    const pairs = [
      ["Event ID", item.event_id],
      ["Run ID", item.run_id],
      ["Mode Sumber", item.source_mode],
      ["Waktu (UTC)", item.timestamp],
      ["Flow", `${item.source_ip}:${item.source_port} -> ${item.destination_ip}:${item.destination_port}`],
      ["Prediksi", `${item.predicted_label} (${(item.confidence * 100).toFixed(2)}%)`],
      ["Aksi Tercatat", item.recorded_action],
      ["Paket / Durasi", `${item.packets} pkt / ${Math.round(item.flow_duration_us)} us`],
      ["Latensi Inferensi", `${Number(item.inference_latency_ms).toFixed(3)} ms`],
      ["Alasan Selesai", item.completion_reason || "-"],
      ["SHA256 Model", item.model_sha256 || "-"]
    ];
    pairs.forEach(([k, v]) => {
      const dt = document.createElement("dt");
      dt.textContent = k;
      const dd = document.createElement("dd");
      dd.className = "mono";
      dd.textContent = String(v);
      el.dialogKv.append(dt, dd);
    });
    renderProbBars(el.dialogProbs, item.probabilities || {});
    if (typeof el.dialog.showModal === "function") el.dialog.showModal();
  }

  function makeEventRow(ev, includeMetrics) {
    const tr = document.createElement("tr");

    const tdTime = document.createElement("td");
    tdTime.className = "mono";
    tdTime.textContent = ev.timestamp.replace("T", " ").slice(0, 19);

    const tdSrc = document.createElement("td");
    tdSrc.className = "mono";
    tdSrc.textContent = `${ev.source_ip}:${ev.source_port}`;

    const tdDst = document.createElement("td");
    tdDst.className = "mono";
    tdDst.textContent = `${ev.destination_ip}:${ev.destination_port}`;

    const tdPred = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = "label-tag " + (ev.predicted_class === 0 ? "tag-benign" : "tag-attack");
    badge.textContent = ev.predicted_label;
    tdPred.appendChild(badge);

    const tdConf = document.createElement("td");
    tdConf.className = "mono";
    tdConf.textContent = `${(ev.confidence * 100).toFixed(2)}%`;

    const tdMode = document.createElement("td");
    const m = document.createElement("span");
    m.className = "label-tag tag-mode";
    m.textContent = ev.source_mode;
    tdMode.appendChild(m);

    tr.append(tdTime, tdSrc, tdDst, tdPred, tdConf, tdMode);

    if (includeMetrics) {
      const tdPkt = document.createElement("td");
      tdPkt.className = "mono";
      tdPkt.textContent = String(ev.packets);

      const tdDur = document.createElement("td");
      tdDur.className = "mono";
      tdDur.textContent = String(Math.round(ev.flow_duration_us));
      tr.append(tdPkt, tdDur);
    }

    const tdAct = document.createElement("td");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn";
    btn.textContent = "Lihat";
    btn.setAttribute("aria-label", `Lihat probabilitas flow dari ${ev.source_ip}`);
    btn.addEventListener("click", () => openDetail(ev));
    tdAct.appendChild(btn);
    tr.appendChild(tdAct);
    return tr;
  }

  function renderDashboardEvents(events) {
    el.dashState.textContent = "";
    if (!events || events.length === 0) {
      el.dashTableWrap.hidden = true;
      const box = document.createElement("div");
      box.className = "state-box";
      const h3 = document.createElement("h3");
      h3.textContent = "Belum ada event pada filter ini";
      const p = document.createElement("p");
      p.textContent = "Jalankan engine IPS atau ubah filter untuk melihat aktivitas flow.";
      box.append(h3, p);
      el.dashState.appendChild(box);
      return;
    }
    el.dashTableWrap.hidden = false;
    el.dashTbody.textContent = "";
    events.slice(0, 10).forEach((ev) => {
      el.dashTbody.appendChild(makeEventRow(ev, false));
    });
  }

  function renderLogsEvents(events, dbExists) {
    el.logsLoading.hidden = true;
    if (!events || events.length === 0) {
      el.logsTableWrap.hidden = true;
      el.logsEmpty.hidden = false;
      if (!dbExists) {
        el.logsEmptyTitle.textContent = "Database SQLite belum ditemukan";
        el.logsEmptyDesc.textContent = "Jalankan engine IPS atau importer JSONL agar ips-monitoring.sqlite3 terbuat.";
      } else if (state.tab === "attacks") {
        el.logsEmptyTitle.textContent = "Tidak ada serangan terdeteksi pada filter ini";
        el.logsEmptyDesc.textContent = "Semua flow berlabel Benign atau tidak cocok dengan pencarian IP.";
      } else {
        el.logsEmptyTitle.textContent = "Belum ada event flow yang cocok";
        el.logsEmptyDesc.textContent = "Ubah filter atau mulai capture traffic di Ubuntu.";
      }
      return;
    }
    el.logsEmpty.hidden = true;
    el.logsTableWrap.hidden = false;
    el.logsTbody.textContent = "";
    events.forEach((ev) => {
      el.logsTbody.appendChild(makeEventRow(ev, true));
    });
    el.logsSubtitle.textContent = `Menampilkan ${events.length} event terbaru dari database.`;
  }

  function renderAnalytics(an, ov) {
    el.topAttackIpsWrap.textContent = "";
    const atkIps = (an && an.top_attack_ips) || [];
    if (atkIps.length === 0) {
      const box = document.createElement("div");
      box.className = "state-box";
      const h3 = document.createElement("h3");
      h3.textContent = "Belum ada IP penyerang tercatat";
      const p = document.createElement("p");
      p.textContent = "Belum ada flow berlabel DoS/DDoS, Brute Force-Web, atau SQL Injection pada filter ini.";
      box.append(h3, p);
      el.topAttackIpsWrap.appendChild(box);
    } else {
      const wrap = document.createElement("div");
      wrap.className = "table-scroll";
      const tbl = document.createElement("table");
      tbl.innerHTML = "<thead><tr><th>IP Sumber</th><th>Total Serangan</th><th>Jenis Serangan</th><th>Confidence Rata-rata</th></tr></thead>";
      const tb = document.createElement("tbody");
      atkIps.forEach((row) => {
        const tr = document.createElement("tr");
        const td1 = document.createElement("td"); td1.className = "mono"; td1.textContent = row.source_ip;
        const td2 = document.createElement("td"); td2.className = "mono"; td2.textContent = String(row.total_flows);
        const td3 = document.createElement("td"); td3.textContent = row.labels || "-";
        const td4 = document.createElement("td"); td4.className = "mono"; td4.textContent = `${(Number(row.avg_confidence || 0) * 100).toFixed(2)}%`;
        tr.append(td1, td2, td3, td4);
        tb.appendChild(tr);
      });
      tbl.appendChild(tb);
      wrap.appendChild(tbl);
      el.topAttackIpsWrap.appendChild(wrap);
    }

    el.classBreakdownWrap.textContent = "";
    const cb = (an && an.class_breakdown) || [];
    if (cb.length === 0) {
      const box = document.createElement("div");
      box.className = "state-box";
      box.innerHTML = "<h3>Belum ada statistik kelas</h3><p>Statistik muncul setelah ada event deteksi.</p>";
      el.classBreakdownWrap.appendChild(box);
    } else {
      const wrap = document.createElement("div");
      wrap.className = "table-scroll";
      const tbl = document.createElement("table");
      tbl.innerHTML = "<thead><tr><th>Kelas</th><th>Jumlah Flow</th><th>Avg Confidence</th><th>Avg Paket</th></tr></thead>";
      const tb = document.createElement("tbody");
      cb.forEach((row) => {
        const tr = document.createElement("tr");
        const td1 = document.createElement("td"); td1.textContent = row.label;
        const td2 = document.createElement("td"); td2.className = "mono"; td2.textContent = String(row.flows);
        const td3 = document.createElement("td"); td3.className = "mono"; td3.textContent = `${(Number(row.avg_confidence || 0) * 100).toFixed(2)}%`;
        const td4 = document.createElement("td"); td4.className = "mono"; td4.textContent = Number(row.avg_packets || 0).toFixed(1);
        tr.append(td1, td2, td3, td4);
        tb.appendChild(tr);
      });
      tbl.appendChild(tb);
      wrap.appendChild(tbl);
      el.classBreakdownWrap.appendChild(wrap);
    }

    el.runsTableWrap.textContent = "";
    const runs = (ov && ov.runs) || [];
    if (runs.length === 0) {
      const box = document.createElement("div");
      box.className = "state-box";
      box.innerHTML = "<h3>Belum ada sesi run</h3><p>Belum ada sesi capture atau replay di database.</p>";
      el.runsTableWrap.appendChild(box);
    } else {
      const wrap = document.createElement("div");
      wrap.className = "table-scroll";
      const tbl = document.createElement("table");
      tbl.innerHTML = "<thead><tr><th>Run ID</th><th>Mode</th><th>Total Flow</th><th>Serangan</th><th>Mulai (UTC)</th></tr></thead>";
      const tb = document.createElement("tbody");
      runs.forEach((r) => {
        const tr = document.createElement("tr");
        const td1 = document.createElement("td"); td1.className = "mono"; td1.textContent = r.run_id.slice(0, 13) + "...";
        const td2 = document.createElement("td"); td2.textContent = r.source_mode;
        const td3 = document.createElement("td"); td3.className = "mono"; td3.textContent = String(r.detections);
        const td4 = document.createElement("td"); td4.className = "mono"; td4.textContent = String(r.attacks || 0);
        const td5 = document.createElement("td"); td5.className = "mono"; td5.textContent = (r.started_at || "-").replace("T", " ").slice(0, 19);
        tr.append(td1, td2, td3, td4, td5);
        tb.appendChild(tr);
      });
      tbl.appendChild(tb);
      wrap.appendChild(tbl);
      el.runsTableWrap.appendChild(wrap);
    }
  }

  function renderSimulationLogs(events) {
    el.simLogsWrap.textContent = "";
    if (!events || events.length === 0) {
      const box = document.createElement("div");
      box.className = "state-box";
      const h3 = document.createElement("h3");
      h3.textContent = state.simFilterLabel
        ? `Belum ada log terdeteksi untuk kelas ${state.simFilterLabel}`
        : "Belum ada log simulasi";
      const p = document.createElement("p");
      p.textContent = "Jalankan perintah lab dari Kali Linux saat ips_engine aktif di Ubuntu, log akan muncul otomatis di sini.";
      box.append(h3, p);
      el.simLogsWrap.appendChild(box);
      return;
    }
    const wrap = document.createElement("div");
    wrap.className = "table-scroll";
    const tbl = document.createElement("table");
    tbl.innerHTML = "<thead><tr><th>Waktu (UTC)</th><th>Sumber</th><th>Tujuan</th><th>Prediksi</th><th>Confidence</th><th>Mode</th><th>Detail</th></tr></thead>";
    const tb = document.createElement("tbody");
    events.slice(0, 25).forEach((ev) => tb.appendChild(makeEventRow(ev, false)));
    tbl.appendChild(tb);
    wrap.appendChild(tbl);
    el.simLogsWrap.appendChild(wrap);
  }

  function syncRunSelect(runs) {
    if (!el.filterRun) return;
    const prev = state.runId;
    el.filterRun.textContent = "";
    const optAll = document.createElement("option");
    optAll.value = "";
    optAll.textContent = "Semua Sesi Run";
    el.filterRun.appendChild(optAll);

    runs.forEach((r) => {
      const opt = document.createElement("option");
      opt.value = r.run_id;
      opt.textContent = `${r.run_id.slice(0, 8)} (${r.source_mode}, ${r.detections} flow, ${r.attacks || 0} serangan)`;
      el.filterRun.appendChild(opt);
    });
    el.filterRun.value = prev;
    if (el.filterRun.value !== prev) state.runId = "";
  }

  async function loadData() {
    try {
      const evParams = { limit: 100 };
      if (state.view.startsWith("sim-") && state.simFilterLabel) {
        evParams.label = state.simFilterLabel;
      } else {
        if (state.tab === "attacks") evParams.only_attacks = "1";
        if (state.tab === "benign") evParams.label = "Benign";
      }
      if (state.ipQuery.trim()) evParams.ip = state.ipQuery.trim();

      const requests = [
        fetch(`/api/overview?${buildQuery()}`),
        fetch(`/api/events?${buildQuery(evParams)}`)
      ];
      if (state.view === "analytics") {
        requests.push(fetch(`/api/analytics?${buildQuery()}`));
      }

      const responses = await Promise.all(requests);
      if (responses.some((r) => !r.ok)) {
        throw new Error("Gagal membaca endpoint API dashboard");
      }

      const ov = await responses[0].json();
      const evData = await responses[1].json();
      const an = responses[2] ? await responses[2].json() : state.lastAnalytics;

      state.lastOverview = ov;
      state.lastAnalytics = an;
      state.events = evData.events || [];

      el.errorBox.hidden = true;
      updatePollingUi(false);

      el.dbPath.textContent = `${ov.database_path} (${ov.database_exists ? "tersedia" : "belum ada"})`;
      syncRunSelect(ov.runs || []);

      if (state.view === "dashboard") {
        const counts = ov.class_counts || {};
        el.kpiTotal.textContent = String(ov.total_detections);
        el.kpiAttacks.textContent = String(ov.attack_count);
        el.kpiAttackCard.classList.toggle("alert-active", ov.attack_count > 0);
        el.kpiAnomaly.textContent = ov.anomaly_score_pct !== null && ov.anomaly_score_pct !== undefined
          ? `${ov.anomaly_score_pct}%`
          : "-";
        el.kpiLatency.textContent = ov.avg_inference_latency_ms !== null ? `${ov.avg_inference_latency_ms} ms` : "-";
        el.kpiCpu.textContent = ov.cpu_usage_percent !== null && ov.cpu_usage_percent !== undefined
          ? `${ov.cpu_usage_percent}%`
          : "-";
        renderDonut(counts, ov.total_detections || 0);
        renderTimeline(ov.timeline || []);
        renderDashboardEvents(state.events);
      } else if (state.view === "logs") {
        renderLogsEvents(state.events, ov.database_exists);
      } else if (state.view === "analytics") {
        renderAnalytics(an, ov);
      } else if (state.view.startsWith("sim-")) {
        renderSimulationLogs(state.events);
      }
    } catch (err) {
      el.logsLoading.hidden = true;
      el.errorBox.hidden = false;
      el.errorMsg.textContent = `Detail: ${err.message}`;
      updatePollingUi(true);
    }
  }

  function exportCsv() {
    if (!state.events || state.events.length === 0) return;
    const headers = ["timestamp", "source_ip", "source_port", "destination_ip", "destination_port", "predicted_label", "confidence", "source_mode", "packets", "flow_duration_us"];
    const lines = [headers.join(",")];
    state.events.forEach((ev) => {
      lines.push(headers.map((h) => JSON.stringify(ev[h] ?? "")).join(","));
    });
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "ips-monitoring-events.csv";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function schedulePolling() {
    if (state.timerId) clearInterval(state.timerId);
    if (state.polling) state.timerId = setInterval(loadData, 3000);
  }

  el.togglePolling.addEventListener("click", () => {
    state.polling = !state.polling;
    updatePollingUi(false);
    schedulePolling();
  });

  el.refreshNow.addEventListener("click", loadData);
  el.retryBtn.addEventListener("click", loadData);
  el.closeDialog.addEventListener("click", () => el.dialog.close());
  el.exportCsvBtn.addEventListener("click", exportCsv);

  if (el.filterMode) {
    el.filterMode.addEventListener("change", () => {
      state.sourceMode = el.filterMode.value;
      loadData();
    });
  }

  if (el.filterRun) {
    el.filterRun.addEventListener("change", () => {
      state.runId = el.filterRun.value;
      loadData();
    });
  }

  if (el.filterIp) {
    let ipDebounce = null;
    el.filterIp.addEventListener("input", () => {
      clearTimeout(ipDebounce);
      ipDebounce = setTimeout(() => {
        state.ipQuery = el.filterIp.value;
        loadData();
      }, 250);
    });
  }

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.tab = btn.getAttribute("data-tab");
      document.querySelectorAll(".tab-btn").forEach((b) => {
        b.setAttribute("aria-pressed", String(b === btn));
      });
      loadData();
    });
  });

  loadData();
  schedulePolling();
})();
