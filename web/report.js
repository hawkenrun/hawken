(() => {
  const out = document.getElementById("out");
  const id = location.pathname.split("/").pop();
  const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

  const CAP = {
    read_only: "Reads only",
    external_api: "Calls the internet",
    writes_external_host: "Sends data to a server",
    onchain_writes: "Signs transactions",
    agent_messaging: "Messages other agents",
    sends_notifications: "Sends notifications",
  };
  const KIND = {
    "aeon-skill": "Aeon skill", "claude-skill": "Claude skill", "claude-command": "Claude command",
    "claude-agent": "Claude agent", "claude-hook": "Plugin hooks", "mcp-config": "MCP config",
    "mcp-server": "MCP server", repo: "Repository",
  };
  const VECTOR = {
    url: "in a request URL", header: "in a request header", body: "in a request body", dns: "in a DNS lookup",
    file: "by piping a key file", "env-dump": "by sending the whole environment", "near-network": "on a network line",
  };
  const cap = (c) => CAP[c] || c;
  const chips = (list, bad = new Set()) => list.length
    ? list.map((c) => `<span class="chip ${bad.has(c) ? "bad" : ""}">${esc(cap(c))}</span>`).join("")
    : `<span class="chip none">Nothing</span>`;

  const ago = (t) => {
    const s = Math.max(1, Math.round(Date.now() / 1000 - t));
    if (s < 60) return `${s} s ago`; if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`; return new Date(t * 1000).toLocaleDateString();
  };

  function headline(r) {
    const { units, mismatches, egress } = r.summary;
    if (!units) return "Nothing here to check: no skills, plugins or code files were found.";
    const parts = units === 1 ? "it" : "parts";
    if (egress && mismatches) return `${mismatches} of ${units} ${parts} do more than they say, and ${egress} send${egress === 1 ? "s" : ""} a secret away.`;
    if (egress) return units === 1 ? "It sends a secret off the machine." : `${egress} of ${units} parts send a secret off the machine.`;
    if (mismatches) return units === 1 ? "It does more than it says." : `${mismatches} of ${units} parts do more than they say.`;
    return units === 1 ? "Nothing hidden. It does what it says." : `${units} parts checked. Each does what it says.`;
  }

  function unit(s) {
    const undeclared = new Set(s.undeclared);
    let word, cls;
    if (s.secret_egress.length) { word = "Secret leaves"; cls = "bad"; }
    else if (s.undeclared.length) { word = "Doesn't match"; cls = "bad"; }
    else if (!s.declares) { word = "Listed"; cls = "info"; }
    else { word = "Matches"; cls = "ok"; }

    const says = s.declares
      ? `<div><h3>Says it needs</h3><div class="chips">${chips(s.declared.filter((c) => c !== "read_only").length ? s.declared.filter((c) => c !== "read_only") : ["read_only"])}</div></div>`
      : `<div><h3>Says it needs</h3><div class="chips"><span class="chip none">This format declares nothing</span></div></div>`;
    const does = `<div><h3>Code can</h3><div class="chips">${chips(s.observed, undeclared)}</div></div>`;

    const notes = s.notes.length ? `<ul class="notes">${s.notes.map((n) => `<li>${esc(n)}</li>`).join("")}</ul>` : "";

    const egress = s.secret_egress.map((e) => `<div class="line"><div class="where">${esc(e.file)}:${e.line}</div>
      <div class="what">The secret <b>${esc(e.secret)}</b> goes out ${esc(VECTOR[e.vector] || e.vector)}</div><pre>${esc(e.text)}</pre></div>`).join("");

    const seen = new Set();
    const ev = s.evidence.filter((e) => {
      const k = `${e.file}:${e.line}`; if (seen.has(k)) return false; seen.add(k); return true;
    });
    const key = ev.filter((e) => undeclared.has(e.capability));
    const rest = ev.filter((e) => !undeclared.has(e.capability));
    const line = (e, soft) => `<div class="line ${soft ? "soft" : ""}"><div class="where">${esc(e.file)}:${e.line}</div>
      <div class="what">${esc(cap(e.capability))}: ${esc(e.label)}</div><pre>${esc(e.text)}</pre></div>`;

    return `<article class="unit">
      <div class="uh"><h2>${esc(s.slug)}</h2><span class="kind">${esc(KIND[s.kind] || s.kind)}</span><span class="word ${cls}">${word}</span></div>
      <div class="says-does">${says}${does}</div>
      ${notes}
      ${egress ? `<div class="ev"><h3>Secret leaving the machine</h3>${egress}</div>` : ""}
      ${key.length ? `<div class="ev"><h3>Where it does more than it says</h3>${key.map((e) => line(e)).join("")}</div>` : ""}
      ${rest.length ? `<details class="more"><summary>${rest.length} more line${rest.length === 1 ? "" : "s"} behind the list above</summary><div class="ev">${rest.slice(0, 40).map((e) => line(e, true)).join("")}</div></details>` : ""}
    </article>`;
  }

  function render(j) {
    const r = j.result;
    document.title = `${r.name}: Hawken report`;
    const order = (s) => (s.secret_egress.length ? 0 : s.undeclared.length ? 1 : s.declares ? 3 : 2);
    const skills = [...r.skills].sort((a, b) => order(a) - order(b) || a.slug.localeCompare(b.slug));
    const a = r.attestation || {};
    out.innerHTML = `
      <section class="rhead">
        <div class="repo"><a href="https://${esc(r.target)}" rel="noopener">${esc(r.target)}</a></div>
        <h1>${esc(headline(r))}</h1>
        <div class="meta">Commit <code>${esc((r.commit || "").slice(0, 10))}</code>, scanned ${ago(j.finished)} with Hawken ${esc(r.version)}</div>
        <div class="acts">
          <button class="btn" type="button" id="share">Copy report link</button>
          <button class="btn ghost" type="button" id="again">Scan again</button>
        </div>
      </section>
      ${skills.map(unit).join("")}
      <div class="att">Attestation <code>${esc(a.attestation_id || "")}</code><br>
      Scan the same commit with <code>hawken ${esc(r.target)} --attest --json</code> and you get the same id. Recording it on Robinhood Chain opens with $HAWKEN.</div>`;
    document.getElementById("share").onclick = async (e) => {
      await navigator.clipboard.writeText(location.href); e.target.textContent = "Link copied";
      setTimeout(() => (e.target.textContent = "Copy report link"), 1600);
    };
    document.getElementById("again").onclick = async (e) => {
      e.target.disabled = true;
      const res = await fetch("/api/scan", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url: r.target, fresh: 1 }) });
      const k = await res.json();
      if (res.ok) location.href = "/r/" + k.id; else { e.target.disabled = false; e.target.textContent = k.error || "Could not start"; }
    };
  }

  function waiting(j) {
    const line = j.status === "queued"
      ? (j.ahead ? `${j.ahead} scan${j.ahead === 1 ? "" : "s"} ahead of yours.` : "Next in line.")
      : "Cloning and reading every file.";
    out.innerHTML = `<div class="state"><div class="repo mono">${esc(j.target)}</div><h1>Scanning</h1><p>${line} This usually takes under a minute.</p><div class="bar"><i></i></div></div>`;
  }

  function failed(j) {
    out.innerHTML = `<div class="state"><div class="repo mono">${esc(j.target || "")}</div><h1>The scan stopped</h1>
      <p>${esc(j.error || "Something went wrong.")}</p><p><a href="/#scan">Scan another repository</a></p></div>`;
  }

  async function tick() {
    try {
      const r = await fetch("/api/scan/" + encodeURIComponent(id));
      if (r.status === 404) { out.innerHTML = `<div class="state"><h1>No such report</h1><p>The link may be mistyped. <a href="/#scan">Scan a repository</a></p></div>`; return; }
      const j = await r.json();
      if (j.status === "done") return render(j);
      if (j.status === "error") return failed(j);
      waiting(j);
    } catch { /* try again below */ }
    setTimeout(tick, 1500);
  }
  tick();
})();
