const tg = window.Telegram && window.Telegram.WebApp;
const $ = (id) => document.getElementById(id);

function showError(msg) {
  const el = $("error");
  el.textContent = msg || "";
  el.hidden = !msg;
}

function callServerless(name, input) {
  return new Promise((resolve, reject) => {
    if (!tg || !tg.Serverless) {
      return reject(new Error("Open this Mini App inside Telegram to run audits."));
    }
    tg.Serverless.call(name, input, (err, res) => {
      if (err) return reject(new Error(err.message || "Request failed"));
      resolve(res);
    });
  });
}

function switchTab(tab) {
  const isLint = tab === "lint";
  $("tab-lint").classList.toggle("active", isLint);
  $("tab-finder").classList.toggle("active", !isLint);
  $("panel-lint").hidden = !isLint;
  $("panel-finder").hidden = isLint;
  showError("");
}

function renderReport(report) {
  const box = $("lint-result");
  box.textContent = "";
  const title = document.createElement("div");
  title.innerHTML = "";
  const badge = document.createElement("span");
  badge.className = "badge";
  badge.textContent = report.severity + " · " + report.riskScore + "/100";
  const meta = document.createElement("p");
  meta.className = "muted";
  meta.textContent = "Engine: " + report.engine + " | Rules analyzed: " + report.rulesAnalyzed;
  box.appendChild(badge);
  box.appendChild(meta);

  if (!report.findings || !report.findings.length) {
    const ok = document.createElement("p");
    ok.textContent = "No risky exposures found.";
    box.appendChild(ok);
  } else {
    for (const f of report.findings) {
      const p = document.createElement("p");
      p.textContent = "[L" + f.ruleLine + " " + f.code + "] " + f.message + " -> Fix: " + f.fix;
      box.appendChild(p);
    }
  }
  box.hidden = false;
}

function renderProducts(products) {
  const list = $("finder-result");
  list.textContent = "";
  if (!products || !products.length) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No matching appliances for selected filter.";
    list.appendChild(empty);
    return;
  }
  for (const p of products) {
    const card = document.createElement("div");
    card.className = "item";
    const h = document.createElement("strong");
    h.textContent = p.name + " (" + p.vendor + ")";
    const specs = document.createElement("p");
    specs.className = "muted";
    specs.textContent = p.segment.toUpperCase() + " · " + p.throughputGbps + " Gbps FW / " + p.ngfwGbps + " Gbps NGFW";
    const desc = document.createElement("p");
    desc.textContent = p.highlights;
    card.appendChild(h);
    card.appendChild(specs);
    card.appendChild(desc);
    list.appendChild(card);
  }
}

$("tab-lint").addEventListener("click", () => switchTab("lint"));
$("tab-finder").addEventListener("click", () => switchTab("finder"));

$("btn-sample-bad").addEventListener("click", () => {
  $("rules-input").value = "ufw default allow incoming\nufw allow 22/tcp\nufw allow 3306/tcp";
});

$("btn-sample-good").addEventListener("click", () => {
  $("rules-input").value = "type filter hook input priority 0; policy drop;\nct state established,related accept\nip saddr 10.10.0.0/24 tcp dport 22 accept";
});

$("btn-audit").addEventListener("click", async () => {
  showError("");
  try {
    const report = await callServerless("lintPolicy", { rules: $("rules-input").value });
    renderReport(report);
  } catch (e) {
    showError(e.message);
  }
});

$("btn-find").addEventListener("click", async () => {
  showError("");
  try {
    const res = await callServerless("findProducts", {
      segment: $("seg-select").value,
      openSourceOnly: $("oss-only").checked,
    });
    renderProducts(res.products);
  } catch (e) {
    showError(e.message);
  }
});

if (tg && tg.initData) {
  tg.ready();
  callServerless("getProfile", {})
    .then((p) => { $("status").textContent = "Signed in as " + p.name; })
    .catch(() => { $("status").textContent = "Ready in Telegram."; });
  callServerless("findProducts", { segment: "all" })
    .then((r) => renderProducts(r.products))
    .catch(() => {});
} else {
  $("status").textContent = "Open this page from the bot inside Telegram.";
}
