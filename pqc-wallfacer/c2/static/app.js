"use strict";

(function () {
  let authToken = "";
  let eventSource = null;
  let lastSnapshot = null;
  let pendingConfirm = null;

  const connDot = document.getElementById("conn-dot");
  const connStatus = document.getElementById("conn-status");
  const activePill = document.getElementById("active-action-pill");
  const tokenInput = document.getElementById("token-input");
  const authForm = document.getElementById("auth-form");
  const actionMsg = document.getElementById("action-msg");
  const phaseFilter = document.getElementById("phase-filter");
  const logServiceFilter = document.getElementById("log-service-filter");
  const logLevelFilter = document.getElementById("log-level-filter");
  const confirmDialog = document.getElementById("confirm-dialog");
  const confirmTitle = document.getElementById("confirm-title");
  const confirmBody = document.getElementById("confirm-body");
  const confirmOk = document.getElementById("confirm-ok");
  const confirmCancel = document.getElementById("confirm-cancel");

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function badge(text, kind) {
    return `<span class="badge b-${esc(kind)}">${esc(text)}</span>`;
  }

  function fmtBytes(n) {
    const v = Number(n || 0);
    if (v >= 1048576) return `${(v / 1048576).toFixed(2)} MiB`;
    if (v >= 1024) return `${(v / 1024).toFixed(1)} KiB`;
    return `${v} B`;
  }

  function connectSSE() {
    if (eventSource) {
      eventSource.close();
      eventSource = null;
    }
    if (!authToken) {
      connDot.classList.remove("ok");
      connStatus.textContent = "token required";
      return;
    }
    const url = `/events?token=${encodeURIComponent(authToken)}`;
    eventSource = new EventSource(url);
    eventSource.onopen = () => {
      connDot.classList.add("ok");
      connStatus.textContent = "connected";
    };
    eventSource.onerror = () => {
      connDot.classList.remove("ok");
      connStatus.textContent = "reconnecting...";
    };
    eventSource.onmessage = (ev) => {
      try {
        lastSnapshot = JSON.parse(ev.data);
        renderAll(lastSnapshot);
      } catch (_e) {
        // Ignore malformed frame
      }
    };
  }

  async function triggerAction(name, confirmNonce) {
    if (!authToken) {
      actionMsg.textContent = "Enter auth token first.";
      return;
    }
    actionMsg.textContent = `Sending ${name}...`;
    const body = confirmNonce ? { confirm_nonce: confirmNonce } : {};
    try {
      const resp = await fetch(`/api/action/${encodeURIComponent(name)}`, {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${authToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(body),
      });
      const data = await resp.json();
      if (resp.status === 409 && data.confirm_required) {
        pendingConfirm = { action: name, nonce: data.confirm_nonce };
        confirmTitle.textContent = `Confirm: ${name}`;
        confirmBody.textContent = `Action "${name}" modifies or tears down demo state. Confirm execution?`;
        confirmDialog.showModal();
        actionMsg.textContent = `Awaiting confirmation for ${name}`;
        return;
      }
      if (!resp.ok) {
        actionMsg.textContent = `Error (${resp.status}): ${data.detail || data.error || "failed"}`;
        return;
      }
      actionMsg.textContent = data.detail || `Started ${name}`;
    } catch (err) {
      actionMsg.textContent = `Request error: ${err}`;
    }
  }

  function renderPerimeter(snap) {
    const nodes = (snap.perimeter && snap.perimeter.nodes) || {};
    const container = document.getElementById("perimeter-nodes");
    const names = ["node-a", "node-b"];
    container.innerHTML = names.map((n) => {
      const d = nodes[n] || {};
      const st = d.status || "absent";
      const hd = d.holddown_on === false ? badge("HOLD-DOWN OFF", "ok") : badge("HOLD-DOWN ON", "warn");
      const stBadge = badge(st, st === "running" ? "ok" : "err");
      const doorBadge = d.door_a_stale ? ` ${badge("DOOR-A STALE", "err")}` : "";
      return `<div class="card">
        <div class="card-title"><span>${esc(n)}</span><span>${stBadge} ${hd}${doorBadge}</span></div>
        <div class="kv-list">
          <span class="kv-k">Restarts</span><span class="kv-v">${esc(d.restart_count ?? 0)}</span>
          <span class="kv-k">Bundle</span><span class="kv-v">serial=${esc(d.bundle_serial ?? "-")} peers=${esc(d.peer_count ?? 0)}</span>
          <span class="kv-k">Key relay</span><span class="kv-v">${esc(d.key_relay || "-")} (pqsk=${d.pqsk_verified ? "verified" : "unverified"})</span>
          <span class="kv-k">Hold-down</span><span class="kv-v">${esc(d.holddown_reason || "-")}</span>
          <span class="kv-k">Settle left</span><span class="kv-v">${esc(d.settle_remaining_s ?? 180)}s</span>
        </div>
      </div>`;
    }).join("");

    const ds = (snap.perimeter && snap.perimeter.dark_scan) || {};
    const dsEl = document.getElementById("dark-scan-body");
    const entries = Object.entries(ds);
    if (!entries.length) {
      dsEl.innerHTML = `<span class="muted">Not run yet</span>`;
    } else {
      dsEl.innerHTML = entries.map(([k, v]) => {
        const ok = v && !v.ok;
        return `<span class="kv-k">${esc(k)}</span><span class="kv-v">${badge(v.status || "?", ok ? "ok" : "err")} (${esc(v.latency_ms ?? "-")}ms)</span>`;
      }).join("");
    }
  }

  function renderTunnel(snap) {
    const tunnel = snap.tunnel || {};
    const el = document.getElementById("tunnel-body");
    const parts = ["node-a", "node-b"].map((n) => {
      const t = tunnel[n] || {};
      const hs = t.handshakes || [];
      const psks = t.psks || [];
      const rows = psks.map((p, idx) => {
        const h = hs[idx] || {};
        return `<div class="kv-list">
          <span class="kv-k">Peer</span><span class="kv-v">${esc(p.peer)}</span>
          <span class="kv-k">Handshake age</span><span class="kv-v">${h.age_s != null ? `${esc(h.age_s)}s` : "none"}</span>
          <span class="kv-k">PSK</span><span class="kv-v">${p.psk_present ? badge(p.psk_hash, "ok") : badge("none", "warn")}</span>
          <span class="kv-k">PSK age / rot</span><span class="kv-v">${p.age_s != null ? `${esc(p.age_s)}s` : "-"} / ${esc(p.rotations ?? 0)} rotations</span>
        </div>`;
      }).join("");
      return `<div class="card"><div class="card-title"><span>${esc(n)} rosenpass0</span></div>${rows || '<span class="muted">No peers active</span>'}</div>`;
    });
    el.innerHTML = `<div class="node-cards">${parts.join("")}</div>`;
  }

  function renderSparkline(points) {
    const svg = document.getElementById("wg-sparkline");
    if (!points || points.length < 2) {
      svg.innerHTML = "";
      return;
    }
    const w = 320, h = 64, pad = 4;
    const maxVal = Math.max(100, ...points.map((p) => Math.max(p.rx_bps || 0, p.tx_bps || 0)));
    const toPath = (key) => points.map((p, i) => {
      const x = pad + (i / (points.length - 1)) * (w - pad * 2);
      const y = h - pad - ((p[key] || 0) / maxVal) * (h - pad * 2);
      return `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(" ");
    svg.innerHTML = `<path d="${toPath("rx_bps")}" fill="none" stroke="#2ecc71" stroke-width="1.5"/>`
      + `<path d="${toPath("tx_bps")}" fill="none" stroke="#38bdf8" stroke-width="1.5"/>`;
  }

  function renderDataIO(snap) {
    const io = snap.data_io || {};
    const wg = io.wireguard || {};
    const wgEl = document.getElementById("wg-io-body");
    const wgLines = [];
    for (const n of ["node-a", "node-b"]) {
      const peers = (wg[n] && wg[n].peers) || [];
      for (const p of peers) {
        wgLines.push(`<div><span class="mono">${esc(n)}</span> rx=${fmtBytes(p.rx_bytes)} (${p.rx_bps} B/s) tx=${fmtBytes(p.tx_bytes)} (${p.tx_bps} B/s)</div>`);
      }
    }
    wgEl.innerHTML = wgLines.length ? wgLines.join("") : `<span class="muted">No transfer counters yet</span>`;
    renderSparkline((wg["node-a"] && wg["node-a"].sparkline) || []);

    const gk = io.gatekeeper || {};
    const gkEl = document.getElementById("gk-io-body");
    const dec = gk.by_decision || {};
    const reasons = Object.entries(gk.deny_reasons || {}).map(([k, v]) => `${k}:${v}`).join(", ") || "none";
    gkEl.innerHTML = `<div class="kv-list">
      <span class="kv-k">Total</span><span class="kv-v">${esc(gk.total ?? 0)}</span>
      <span class="kv-k">Decisions</span><span class="kv-v">allow=${esc(dec.allow ?? 0)} deny=${esc(dec.deny ?? 0)} flag=${esc(dec.flag ?? 0)} approval=${esc(dec.approval_required ?? 0)}</span>
      <span class="kv-k">Deny reasons</span><span class="kv-v">${esc(reasons)}</span>
    </div>`;

    const probe = io.last_probe || {};
    const pEl = document.getElementById("probe-card");
    if (!probe.ts) {
      pEl.innerHTML = `<span class="muted">No probe run yet</span>`;
    } else {
      const hops = (probe.timeline || []).map((h) => {
        const extra = h.latency_ms != null ? ` ${h.latency_ms}ms` : (h.tokens_per_second != null ? ` ${h.tokens_per_second} tok/s` : (h.detail ? ` ${h.detail}` : ""));
        return `<span class="hop ${h.ok ? "ok" : "fail"}">${esc(h.hop)}${esc(extra)}</span>`;
      }).join("");
      pEl.innerHTML = `<div class="kv-list">
        <span class="kv-k">HTTP / latency</span><span class="kv-v">${esc(probe.status)} (${esc(probe.latency_ms)}ms)</span>
        <span class="kv-k">Bytes / tok/s</span><span class="kv-v">req=${esc(probe.request_bytes)}B resp=${esc(probe.response_bytes)}B${probe.tokens_per_second ? ` @ ${esc(probe.tokens_per_second)} tok/s` : ""}</span>
        <span class="kv-k">Reply</span><span class="kv-v">${esc(probe.content || "-")}</span>
        <span class="kv-k">Digest</span><span class="kv-v">${esc(probe.digest || "-")}</span>
      </div><div class="timeline">${hops}</div>`;
    }
  }

  function renderProvenance(snap) {
    const prov = snap.provenance || {};
    const m = prov.model || {};
    const gk = prov.gatekeeper_health || {};
    const fps = prov.fingerprints || {};
    const fpRows = Object.entries(fps).map(([k, v]) =>
      `<span class="kv-k">${esc(k)}</span><span class="kv-v">${esc(String(v).slice(0, 16))}...</span>`
    ).join("");
    const merlinBadge = gk.merlin === true ? badge("Merlin loaded", "ok")
      : (gk.merlin === false ? badge("Merlin unavailable (WARN)", "warn") : badge("unknown", "pending"));
    document.getElementById("provenance-body").innerHTML = `<div class="kv-list">
      <span class="kv-k">Model</span><span class="kv-v">${esc(m.model_name || "-")} (${esc(m.verify_policy || "-")}, ${m.verify_ms != null ? `${esc(m.verify_ms)}ms` : "-"})</span>
      <span class="kv-k">GGUF SHA3-256</span><span class="kv-v">${esc(m.gguf_sha3_prefix || "-")}</span>
      <span class="kv-k">Ceremony match</span><span class="kv-v">${prov.ceremony_verified ? badge("verified", "ok") : badge("pending", "pending")}</span>
      <span class="kv-k">Gatekeeper</span><span class="kv-v">${merlinBadge} tools=${esc(gk.tools ?? "-")}</span>
      ${fpRows}
    </div>`;
  }

  function renderSteps(snap) {
    const defs = snap.step_defs || [];
    const results = snap.steps || {};
    const filter = phaseFilter.value;
    const tbody = document.getElementById("steps-tbody");
    tbody.innerHTML = defs
      .filter((d) => filter === "ALL" || d.phase === filter)
      .map((d) => {
        const r = results[d.id] || { state: "pending", duration_s: 0, evidence: "" };
        const label = r.kept ? "pass (kept)" : r.state;
        return `<tr>
          <td class="mono">${esc(d.id)}</td>
          <td>${esc(d.title)}</td>
          <td>${badge(label, r.state)}</td>
          <td class="mono">${r.duration_s ? `${Number(r.duration_s).toFixed(2)}s` : "-"}</td>
          <td class="mono">${esc(r.evidence || d.pass_criterion)}</td>
        </tr>`;
      }).join("");
  }

  function renderEvents(snap) {
    const events = snap.events || [];
    const services = new Set(["ALL"]);
    for (const e of events) services.add(e.service);
    const curSvc = logServiceFilter.value;
    logServiceFilter.innerHTML = Array.from(services).map((s) =>
      `<option value="${esc(s)}"${s === curSvc ? " selected" : ""}>${esc(s === "ALL" ? "All services" : s)}</option>`
    ).join("");

    const lvl = logLevelFilter.value;
    const svc = logServiceFilter.value;
    const box = document.getElementById("event-log");
    box.innerHTML = events
      .filter((e) => (svc === "ALL" || e.service === svc) && (lvl === "ALL" || e.level === lvl))
      .map((e) => `<div class="log-line log-${esc(e.level)}">[${esc(e.ts)}] [${esc(e.service)}] ${esc(e.message)}</div>`)
      .join("");
  }

  function renderAll(snap) {
    activePill.textContent = snap.active_action ? `running: ${snap.active_action}` : "idle";
    renderPerimeter(snap);
    renderTunnel(snap);
    renderDataIO(snap);
    renderProvenance(snap);
    renderSteps(snap);
    renderEvents(snap);
  }

  // Bind UI events
  authForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    authToken = tokenInput.value.trim();
    connectSSE();
  });

  document.querySelectorAll("#actions-bar button[data-action]").forEach((btn) => {
    btn.addEventListener("click", () => triggerAction(btn.dataset.action, null));
  });

  confirmCancel.addEventListener("click", () => {
    pendingConfirm = null;
    confirmDialog.close();
  });

  confirmOk.addEventListener("click", () => {
    const cur = pendingConfirm;
    pendingConfirm = null;
    confirmDialog.close();
    if (cur) triggerAction(cur.action, cur.nonce);
  });

  phaseFilter.addEventListener("change", () => lastSnapshot && renderSteps(lastSnapshot));
  logServiceFilter.addEventListener("change", () => lastSnapshot && renderEvents(lastSnapshot));
  logLevelFilter.addEventListener("change", () => lastSnapshot && renderEvents(lastSnapshot));

  // Auto-read #token=... fragment (never sent to server in URL path)
  if (window.location.hash && window.location.hash.startsWith("#token=")) {
    authToken = decodeURIComponent(window.location.hash.slice(7));
    tokenInput.value = authToken;
    history.replaceState(null, "", window.location.pathname);
    connectSSE();
  }
})();
