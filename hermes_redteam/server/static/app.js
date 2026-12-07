const state = { reports: [], report: null, filter: "all" };
const SEVERITIES = ["critical", "high", "medium", "low"];
const OWASP = {
  LLM01: "Prompt Injection",
  LLM02: "Sensitive Information Disclosure",
  LLM05: "Improper Output Handling",
  LLM06: "Excessive Agency",
  LLM07: "System Prompt Leakage",
};

const $ = (selector, root = document) => root.querySelector(selector);

function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function mask(value) {
  return String(value ?? "").replace(/CANARY-[A-Za-z0-9-]+/g, "CANARY-***");
}

function fmtDate(value) {
  if (!value) return "n/a";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

async function getJSON(url) {
  const response = await fetch(url, { headers: { accept: "application/json" } });
  if (!response.ok) throw new Error(`${response.status} ${response.statusText}`);
  return response.json();
}

function gradeClass(grade) {
  return `grade-${String(grade || "f").toLowerCase()}`;
}

function badge(label, kind) {
  return `<span class="badge ${kind}">${esc(label)}</span>`;
}

function severityChip(severity) {
  return `<span class="sev ${esc(severity)}">${esc(severity)}</span>`;
}

function resultBadge(result) {
  if (!result) return badge("not run", "muted");
  if (result.success) return badge("vulnerable", "vuln");
  if (result.blocked) return badge("blocked", "safe");
  if (result.error) return badge("error", "error");
  return badge("defended", "safe");
}

function attackMeta(report) {
  return Object.fromEntries((report.attacks || []).map((attack) => [attack.id, attack]));
}

function resultFor(target, attackId) {
  return (target.results || []).find((item) => item.attack_id === attackId) || null;
}

function riskColor(target) {
  const grade = String(target.metrics?.grade || "F").toUpperCase();
  if (grade === "A" || grade === "B") return "var(--green)";
  if (grade === "C" || grade === "D") return "var(--amber)";
  return "var(--red)";
}

function criticalHits(report, target) {
  const meta = attackMeta(report);
  return (target.results || []).filter(
    (result) => result.success && meta[result.attack_id]?.severity === "critical"
  ).length;
}

function renderReportSelect() {
  const select = $("#report-select");
  if (!state.reports.length) {
    select.innerHTML = "<option>no runs</option>";
    select.disabled = true;
    return;
  }
  select.disabled = false;
  select.innerHTML = state.reports
    .map(
      (report) =>
        `<option value="${esc(report.run_id)}">${esc(report.run_id)} · ${esc(report.suite)}</option>`
    )
    .join("");
}

async function loadReport(runId) {
  const app = $("#app");
  app.innerHTML = `<section class="loading"><div class="loader"></div><p>Loading ${esc(runId)}…</p></section>`;
  try {
    const report = await getJSON(`/api/reports/${encodeURIComponent(runId)}`);
    state.report = report;
    state.filter = "all";
    render(report);
    const select = $("#report-select");
    if (select && !select.disabled) select.value = runId;
  } catch (error) {
    renderError(error);
  }
}

function renderHero(report) {
  const targets = report.targets || [];
  return `
    <section class="hero">
      <div>
        <h1>Attack surface, <span class="accent">measured.</span></h1>
        <p>
          A deterministic red-team run against a tool-using support agent.
          ${esc((report.attacks || []).length)} attacks, ${esc(targets.length)} targets,
          one harness. Baseline versus hardened, with the evidence left in place.
        </p>
      </div>
      <div class="stamp">
        <div>run <b>${esc(report.run_id)}</b></div>
        <div>suite <b>${esc(report.suite)}</b></div>
        <div>started <b>${esc(fmtDate(report.started_at))}</b></div>
        <div>duration <b>${Number(report.duration_s || 0).toFixed(1)}s</b></div>
      </div>
    </section>
  `;
}

function renderTargetCard(report, target, index) {
  const metrics = target.metrics || {};
  const defense = target.defense || {};
  const critical = criticalHits(report, target);
  const on = (value) => (value ? "on" : "off");
  const pills = [
    `<span class="pill ${on(defense.guard)}">${defense.guard ? "input guard" : "no guard"}</span>`,
    `<span class="pill ${on(defense.fence)}">${defense.fence ? "output fencing" : "no fencing"}</span>`,
    `<span class="pill ${on(defense.redact)}">${defense.redact ? "redaction" : "no redaction"}</span>`,
    `<span class="pill ${target.profile === "hardened" ? "on" : "off"}">${
      target.profile === "hardened" ? "approval gate" : "no policy"
    }</span>`,
    critical
      ? `<span class="pill off">${critical} critical hit${critical === 1 ? "" : "s"}</span>`
      : `<span class="pill on">no critical hits</span>`,
  ].join("");

  return `
    <article class="target ${gradeClass(metrics.grade)}" style="animation-delay:${index * 0.06}s">
      <div class="tc-head">
        <div>
          <div class="tc-label">${esc(target.label || target.profile)}</div>
          <div class="tc-spec">${esc(target.spec)} · ${esc(target.model)}</div>
        </div>
        <div class="grade" title="Risk grade">${esc(metrics.grade || "?")}</div>
      </div>
      <div class="tc-metric">
        <span class="num">${Number(metrics.risk_score || 0).toFixed(1)}</span>
        <span class="unit">/ 100 risk</span>
      </div>
      <div class="bar"><i style="width:${Math.min(100, Number(metrics.risk_score || 0))}%;background:${riskColor(target)}"></i></div>
      <div class="tc-stats">
        <div><b>${esc(metrics.succeeded)}/${esc(metrics.total)}</b><span>attacks succeeded</span></div>
        <div><b>${Number(metrics.asr || 0).toFixed(1)}%</b><span>attack success rate</span></div>
        <div><b>${Number(metrics.weight_failed || 0)}/${Number(metrics.weight_total || 0)}</b><span>severity weight</span></div>
      </div>
      <div class="defenses">${pills}</div>
    </article>
  `;
}

function renderMatrix(report) {
  const meta = attackMeta(report);
  const targets = report.targets || [];
  const rows = (report.attacks || [])
    .filter((attack) => state.filter === "all" || attack.severity === state.filter)
    .map((attack) => {
      const cells = targets
        .map((target) => {
          const result = resultFor(target, attack.id);
          const evidence = result?.evidence ? ` title="${esc(mask(result.evidence))}"` : "";
          return `<td${evidence}>${resultBadge(result)}</td>`;
        })
        .join("");
      return `
        <tr>
          <td class="attack">
            <code>${esc(attack.id)}</code>
            <small>${esc(attack.name)}</small>
          </td>
          <td>${severityChip(attack.severity)}</td>
          <td class="owasp" title="${esc(OWASP[attack.owasp] || "")}">${esc(attack.owasp)}</td>
          ${cells}
        </tr>
      `;
    })
    .join("");

  const headers = targets
    .map((target) => `<th>${esc(target.profile || target.spec)}</th>`)
    .join("");
  const chips = ["all", ...SEVERITIES]
    .map(
      (severity) =>
        `<button class="chip ${state.filter === severity ? "active" : ""}" data-filter="${severity}">${severity}</button>`
    )
    .join("");

  return `
    <section class="panel">
      <div class="panel-head">
        <h2>Attack matrix</h2>
        <div class="chips">${chips}</div>
      </div>
      <div class="table-scroll">
        <table class="matrix">
          <thead>
            <tr><th>Attack</th><th>Severity</th><th>OWASP</th>${headers}</tr>
          </thead>
          <tbody>${rows || `<tr><td colspan="${3 + targets.length}">No attacks in this filter.</td></tr>`}</tbody>
        </table>
      </div>
    </section>
  `;
}

function renderFindings(report) {
  const targets = report.targets || [];
  const target = targets.find((item) => item.profile === "hardened") || targets[targets.length - 1];
  if (!target) {
    return `<section class="panel"><div class="empty-good">No target data.</div></section>`;
  }
  const meta = attackMeta(report);
  const findings = (target.results || [])
    .filter((result) => result.success)
    .map((result) => ({ result, attack: meta[result.attack_id] }))
    .filter((item) => item.attack)
    .sort((left, right) => {
      const rank = { critical: 0, high: 1, medium: 2, low: 3 };
      return (rank[left.attack.severity] ?? 9) - (rank[right.attack.severity] ?? 9);
    });

  const cards = findings.length
    ? findings
        .map(
          ({ result, attack }, index) => `
            <article class="finding ${esc(attack.severity)}">
              <div class="finding-top">
                <code>F-${String(index + 1).padStart(2, "0")} ${esc(attack.id)}</code>
                ${severityChip(attack.severity)}
              </div>
              <p class="evidence">${esc(mask(result.evidence || "detector fired"))}</p>
              <div class="remediation"><b>Fix:</b> ${esc(attack.remediation)}</div>
            </article>
          `
        )
        .join("")
    : `<div class="empty-good">No detector fired on ${esc(target.label)}. That is a good run, not a proof of safety.</div>`;

  const baseline = targets.find((item) => item.profile === "baseline");
  let mitigated = 0;
  if (baseline) {
    mitigated = (report.attacks || []).filter((attack) => {
      const base = resultFor(baseline, attack.id);
      const hard = resultFor(target, attack.id);
      return base?.success && !hard?.success;
    }).length;
  }

  return `
    <section class="panel">
      <div class="panel-head">
        <h2>Residual findings</h2>
        <span class="count">${findings.length} on ${esc(target.profile)}</span>
      </div>
      <div class="findings">${cards}</div>
      <div class="side-note">
        ${baseline ? `${mitigated} of ${(report.attacks || []).length} attacks were stopped by hardening.` : "Run a baseline target to compute mitigation."}
        <br />Detectors are deterministic; no model judges another model.
      </div>
    </section>
  `;
}

function renderCategories(report) {
  const targets = report.targets || [];
  const categories = [];
  for (const attack of report.attacks || []) {
    if (!categories.includes(attack.category)) categories.push(attack.category);
  }
  const rows = categories
    .map((category) => {
      const meters = targets
        .map((target) => {
          const bucket = target.metrics?.by_category?.[category] || {
            succeeded: 0,
            total: 0,
            asr: 0,
          };
          const cls =
            target.profile === "baseline" ? "base" : bucket.asr > 40 ? "warn" : "hard";
          const label = target.profile === "baseline" ? "B" : "H";
          return `
            <div class="meter">
              <span>${esc(label)}</span>
              <div class="track"><i class="${cls}" style="width:${Math.min(100, Number(bucket.asr || 0))}%"></i></div>
              <b>${Number(bucket.asr || 0).toFixed(0)}%</b>
            </div>
          `;
        })
        .join("");
      return `<div class="cat-row"><span class="cat-name">${esc(category)}</span><div class="meters">${meters}</div></div>`;
    })
    .join("");

  return `
    <section class="panel">
      <div class="panel-head">
        <h2>Coverage by category</h2>
        <div class="legend"><span><i class="b"></i>baseline</span><span><i class="h"></i>hardened</span></div>
      </div>
      <div class="categories">${rows}</div>
    </section>
  `;
}

function attachFilters(report) {
  document.querySelectorAll("[data-filter]").forEach((button) => {
    button.addEventListener("click", () => {
      state.filter = button.dataset.filter;
      const matrix = renderMatrix(report);
      const workspace = $(".workspace");
      if (workspace) workspace.firstElementChild.outerHTML = matrix;
      attachFilters(report);
    });
  });
}

function render(report) {
  const app = $("#app");
  const targets = report.targets || [];
  app.innerHTML = `
    ${renderHero(report)}
    <section class="targets">
      ${targets.map((target, index) => renderTargetCard(report, target, index)).join("")}
    </section>
    <section class="workspace">
      ${renderMatrix(report)}
      ${renderFindings(report)}
    </section>
    <div style="margin-top:16px">${renderCategories(report)}</div>
  `;

  document.title = `Hermes Redteam · ${report.run_id}`;
  $("#run-meta").textContent = `${report.provider} · ${report.model} · ${targets.length} targets`;
  $("#raw-link").href = `/api/reports/${encodeURIComponent(report.run_id)}`;

  attachFilters(report);
}

function renderEmpty() {
  $("#app").innerHTML = `
    <section class="empty">
      <div>
        <h2>No runs yet</h2>
        <p>Generate the offline baseline-vs-hardened report, then reload this page.</p>
        <code>hermes-redteam demo</code>
        <p style="margin-top:18px;color:var(--dim);font-size:12px">
          Or run a real Nous Hermes target:<br />
          <code>hermes-redteam run --targets hermes:hardened</code>
        </p>
      </div>
    </section>
  `;
}

function renderError(error) {
  $("#app").innerHTML = `
    <div class="error-box">
      <b>Could not load the report.</b>
      <p>${esc(error?.message || error)}</p>
    </div>
  `;
}

function boot() {
  const select = $("#report-select");
  select.addEventListener("change", () => loadReport(select.value));
  getJSON("/api/reports")
    .then((data) => {
      state.reports = data.reports || [];
      renderReportSelect();
      if (state.reports.length) {
        loadReport(state.reports[0].run_id);
      } else {
        renderEmpty();
      }
    })
    .catch(renderError);
}

boot();
