(function () {
  var seq = 0;
  var inflight = null;
  var opened = false;

  function el(id) {
    return document.querySelector('[data-testid="' + id + '"]');
  }

  function decimal(value) {
    if (typeof value === "string" && /^-?\d+$/.test(value)) return value;
    if (typeof value === "number" && Number.isFinite(value)) return String(Math.trunc(value));
    return "";
  }

  function parseExact(text) {
    var quoted = text.replace(/([:\[,]\s*)(-?\d{16,})(?=\s*[,}\]])/g, '$1"$2"');
    return JSON.parse(quoted);
  }

  function clearFleet() {
    ["summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"].forEach(function (id) {
      el(id).textContent = "";
    });
    el("summary").hidden = true;
    var box = el("exposures");
    while (box.firstChild) box.removeChild(box.firstChild);
  }

  function showError(message) {
    clearFleet();
    var error = el("dashboard-error");
    error.textContent = message;
    error.hidden = false;
  }

  function hideError() {
    var error = el("dashboard-error");
    error.textContent = "";
    error.hidden = true;
  }

  function cell(row, testid, text) {
    var node = document.createElement("td");
    node.setAttribute("data-testid", testid);
    node.textContent = text;
    row.appendChild(node);
  }

  function showFleet(summary, exposures) {
    hideError();
    el("summary-day").textContent = decimal(summary.day);
    el("summary-open-exposures").textContent = decimal(summary.open_exposures);
    el("summary-overdue").textContent = decimal(summary.overdue);
    el("summary-exploited-open").textContent = decimal(summary.exploited_open);
    el("summary-risk").textContent = decimal(summary.risk);
    el("summary").hidden = false;
    var box = el("exposures");
    while (box.firstChild) box.removeChild(box.firstChild);
    (exposures || []).slice(0, 50).forEach(function (item) {
      var key = item.deployment_id + "/" + item.advisory_id;
      var row = document.createElement("tr");
      row.setAttribute("data-testid", "exposure-" + key);
      var state = item.exploited ? "exploited" : item.overdue ? "overdue" : "open";
      cell(row, "exposure-" + key + "-package", item.ecosystem + " " + item.package);
      cell(row, "exposure-" + key + "-version", String(item.version));
      cell(row, "exposure-" + key + "-due", decimal(item.fix_by));
      cell(row, "exposure-" + key + "-state", state);
      box.appendChild(row);
    });
  }

  function load() {
    var mine = ++seq;
    if (inflight) inflight.abort();
    inflight = new AbortController();
    var token = el("dashboard-token").value;
    var ecosystem = el("exposures-ecosystem").value;
    var headers = { Authorization: "Bearer " + token, Accept: "application/json" };
    var query = "limit=50";
    if (ecosystem) query += "&ecosystem=" + encodeURIComponent(ecosystem);
    fetch("/summary", { headers: headers, signal: inflight.signal }).then(function (summaryRes) {
      if (mine !== seq) return null;
      if (!summaryRes.ok) {
        showError("The token is not the ops token.");
        return null;
      }
      return summaryRes.text().then(function (summaryText) {
        if (mine !== seq) return null;
        var summary = parseExact(summaryText);
        if (!summary || summary.error) {
          showError("The token is not the ops token.");
          return null;
        }
        return fetch("/exposures?" + query, { headers: headers, signal: inflight.signal }).then(function (expRes) {
          if (mine !== seq) return null;
          if (!expRes.ok) {
            showError("The token is not the ops token.");
            return null;
          }
          return expRes.text().then(function (expText) {
            return { summary: summary, listed: parseExact(expText) };
          });
        });
      });
    }).then(function (parsed) {
      if (!parsed || mine !== seq) return;
      if (!parsed.listed || parsed.listed.error || !Array.isArray(parsed.listed.exposures)) {
        showError("The token is not the ops token.");
        return;
      }
      opened = true;
      showFleet(parsed.summary, parsed.listed.exposures);
      if (ecosystem !== el("exposures-ecosystem").value) load();
    }).catch(function (err) {
      if (err && err.name === "AbortError") return;
      if (mine !== seq) return;
      showError("The token is not the ops token.");
    });
  }

  el("dashboard-open").addEventListener("click", load);
  el("dashboard-refresh").addEventListener("click", function () {
    if (opened) load();
  });
  el("exposures-ecosystem").addEventListener("change", function () {
    if (opened) load();
  });
})();
