// Live decisions: poll /api/events and prepend new rows. No framework, no inline script (strict CSP).
(function () {
  const table = document.querySelector("[data-live-events]");
  const status = document.querySelector("[data-live-status]");
  if (!table || !status) return;
  const body = table.tBodies[0];
  const KLASS = { allowed: "ok", approved: "ok", pinned: "ok", approval_required: "hold", rate_limited: "hold", tool_error: "hold" };
  let after = Math.max(0, ...Array.from(body.rows, (r) => Number(r.dataset.seq) || 0));
  const cell = (text, cls) => { const td = document.createElement("td"); if (cls) td.className = cls; td.textContent = text; return td; };
  function row(e) {
    const tr = document.createElement("tr");
    tr.dataset.seq = e.seq; tr.className = "fresh";
    tr.append(cell(String(e.seq), "mono dim"), cell(e.at.slice(11, 19), "mono"));
    const agent = cell(e.agent); agent.className = "mono"; agent.className = "mono agent"; tr.append(agent, cell(e.tool, "mono"));
    const sig = document.createElement("span"); sig.className = "sig sig-" + (KLASS[e.outcome] || (e.outcome ? "stop" : "hold"));
    const dot = document.createElement("i"); dot.setAttribute("aria-hidden", "true"); sig.append(dot, e.outcome.replaceAll("_", " "));
    const td = document.createElement("td"); td.append(sig); tr.append(td);
    tr.append(cell((e.reasons || []).join("; "), "why"), cell(e.trace_id ? e.trace_id.slice(0, 8) : "–", "mono"));
    return tr;
  }
  async function poll() {
    try {
      const res = await fetch("/api/events?after=" + after, { headers: { Accept: "application/json" }, credentials: "same-origin" });
      if (!res.ok) throw new Error(String(res.status));
      const events = await res.json();
      for (const e of events.reverse()) { body.prepend(row(e)); after = Math.max(after, e.seq); }
      while (body.rows.length > 60) body.deleteRow(-1);
      const empty = document.querySelector(".empty"); if (events.length && empty && empty.closest(".panel") === table.closest(".panel")) empty.remove();
      status.textContent = "Live · updated " + new Date().toLocaleTimeString();
      status.classList.remove("lost");
    } catch (err) {
      status.textContent = "Connection lost; retrying…";
      status.classList.add("lost");
    }
  }
  status.textContent = "Connecting…";
  poll(); setInterval(poll, 3000);
})();
