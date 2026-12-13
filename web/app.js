(() => {
  const B = window.HAWKEN || {};
  const $ = (s) => document.querySelector(s);

  // links that only show once they exist
  for (const a of document.querySelectorAll("[data-link]")) {
    const href = B[a.dataset.link];
    if (href) { a.href = href; a.hidden = false; }
  }
  if (B.ca) {
    $("#caAddr").textContent = B.ca;
    const copy = $("#caCopy"), buy = $("#caBuy");
    copy.hidden = false; buy.hidden = false; buy.href = B.pons(B.ca);
    copy.onclick = async () => { await navigator.clipboard.writeText(B.ca); copy.textContent = "Copied"; setTimeout(() => (copy.textContent = "Copy address"), 1600); };
  }

  // scan
  const form = $("#scanForm"), input = $("#url"), msg = $("#scanMsg"), btn = $("#scanBtn");
  const say = (t, err) => { msg.textContent = t; msg.classList.toggle("err", !!err); };
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    btn.disabled = true; say("Starting the scan...");
    try {
      const r = await fetch("/api/scan", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url: input.value }) });
      const j = await r.json();
      if (!r.ok) { say(j.error || "The scan could not start.", true); btn.disabled = false; return; }
      location.href = "/r/" + j.id;
    } catch { say("The scanner did not answer. Check your connection and try again.", true); btn.disabled = false; }
  });
  for (const b of document.querySelectorAll("[data-try]")) b.onclick = () => { input.value = b.dataset.try; input.focus(); };

  // recent scans
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  fetch("/api/recent").then((r) => r.json()).then(({ items }) => {
    if (!items || !items.length) return;
    $("#recent").innerHTML = items.map((it) => {
      const s = it.summary || {};
      const bad = (s.mismatches || 0) + (s.egress || 0);
      const v = s.egress ? `${s.egress} sends a secret away` : s.mismatches ? `${s.mismatches} of ${s.units} do more than they say` : `${s.units} checked, nothing hidden`;
      return `<a href="/r/${esc(it.id)}"><div class="rn">${esc(it.target.replace(/^github\.com\//, ""))}</div><div class="rv ${bad ? "bad" : "ok"}">${esc(v)}</div></a>`;
    }).join("");
  }).catch(() => {});

  // the specimen: the lens walks down the file and stops on the hidden call
  const lens = $("#lens"), verdict = $("#specVerdict"), spec = $("#spec");
  if (!lens || matchMedia("(prefers-reduced-motion: reduce)").matches) {
    spec && spec.querySelectorAll("[data-hit]").forEach((li) => li.classList.add("hit"));
    return;
  }
  const rows = [...spec.children];
  const top = (li) => li.offsetTop + li.offsetHeight / 2 - lens.offsetHeight / 2;
  const stops = [3, 5, 7];
  let i = 0;
  const step = () => {
    if (i < stops.length) {
      lens.style.top = top(rows[stops[i]]) + "px";
      if (stops[i] === 7) setTimeout(() => {
        spec.querySelectorAll("[data-hit]").forEach((li) => li.classList.add("hit"));
        verdict.classList.add("show");
      }, 900);
      i++; setTimeout(step, 1500);
    }
  };
  lens.style.top = top(rows[0]) + "px";
  setTimeout(step, 700);
})();
