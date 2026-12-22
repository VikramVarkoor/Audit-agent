/* Swiss Archival Dossier Workbench — Pure safe DOM client (textContent only) */
"use strict";

(() => {
  const state = {
    selectedFile: null,
    ledgerItems: [],
    activeReport: null,
    activeAuditId: null,
    phoenixBaseUrl: "http://localhost:6006",
    timerHandle: null,
    running: false,
  };

  /* ------------------------------------------------------------------------
   * Safe DOM Helpers (Strict XSS Prevention)
   * ------------------------------------------------------------------------ */
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function severityInkClass(sev) {
    const s = String(sev || "").toUpperCase();
    if (s === "CRITICAL" || s === "MISSING" || s === "INEFFECTIVE" || s === "REJECTED") {
      return "ink-oxblood";
    }
    if (s === "HIGH" || s === "MEDIUM" || s === "WEAK" || s === "PENDING_HUMAN_REVIEW") {
      return "ink-ochre";
    }
    if (s === "LOW" || s === "EFFECTIVE" || s === "APPROVED" || s === "AUTO_APPROVED") {
      return "ink-green";
    }
    return "ink-neutral";
  }

  function riskTextClass(sev) {
    const s = String(sev || "").toUpperCase();
    if (s === "CRITICAL" || s === "REJECTED") return "val-oxblood";
    if (s === "HIGH" || s === "MEDIUM" || s === "PENDING_HUMAN_REVIEW") return "val-ochre";
    if (s === "LOW" || s === "APPROVED" || s === "AUTO_APPROVED") return "val-green";
    return "";
  }

  function stampConfig(status) {
    switch (status) {
      case "APPROVED":
        return { label: "APPROVED", cls: "stamp-approved" };
      case "REJECTED":
        return { label: "REJECTED", cls: "stamp-rejected" };
      case "AUTO_APPROVED":
        return { label: "AUTO APPROVED", cls: "stamp-auto" };
      default:
        return { label: "PENDING REVIEW", cls: "stamp-pending" };
    }
  }

  function formatElapsed(ms) {
    const totalSec = ms / 1000;
    const mins = Math.floor(totalSec / 60);
    const secs = totalSec % 60;
    return `${String(mins).padStart(2, "0")}:${secs.toFixed(1).padStart(4, "0")}`;
  }

  function formatEnumLabel(value) {
    const raw = String(value || "").trim();
    if (!raw) return "N/A";
    const map = {
      PENDING_HUMAN_REVIEW: "PENDING REVIEW",
      AUTO_APPROVED: "AUTO APPROVED",
      INSUFFICIENT_DATA: "INSUFFICIENT DATA",
    };
    return map[raw] || raw.replace(/_/g, " ");
  }

  function formatUtcTimestamp(iso) {
    if (!iso) return "";
    const parsed = new Date(iso);
    if (Number.isNaN(parsed.getTime())) return String(iso);
    const yyyy = parsed.getUTCFullYear();
    const mm = String(parsed.getUTCMonth() + 1).padStart(2, "0");
    const dd = String(parsed.getUTCDate()).padStart(2, "0");
    const hh = String(parsed.getUTCHours()).padStart(2, "0");
    const min = String(parsed.getUTCMinutes()).padStart(2, "0");
    return `${yyyy}-${mm}-${dd} ${hh}:${min} UTC`;
  }

  function showNotice(node, message, kind) {
    node.textContent = message;
    node.className = `notice${node.id === "insufficient-banner" ? " notice-banner" : ""}`;
    if (kind) node.classList.add(kind);
    node.hidden = false;
  }

  function hideNotice(node) {
    node.textContent = "";
    node.hidden = true;
  }

  function safePhoenixOrigin(endpoint) {
    if (!endpoint) return null;
    try {
      const u = new URL(endpoint);
      if (u.protocol === "http:" || u.protocol === "https:") {
        return u.origin;
      }
    } catch (_err) {
      return null;
    }
    return null;
  }

  /* ------------------------------------------------------------------------
   * Masthead Telemetry (/health)
   * ------------------------------------------------------------------------ */
  async function loadHealth() {
    const dotApi = document.getElementById("dot-api");
    const valApi = document.getElementById("val-api");
    const dotDb = document.getElementById("dot-db");
    const valDb = document.getElementById("val-db");
    const dotMcp = document.getElementById("dot-mcp");
    const valMcp = document.getElementById("val-mcp");
    const valModel = document.getElementById("val-model");
    const sepPhoenix = document.getElementById("sep-phoenix");
    const linkPhoenix = document.getElementById("link-phoenix");

    try {
      const resp = await fetch("/health");
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const h = await resp.json();

      dotApi.className = `telem-dot ${h.status === "ok" ? "ok" : "warn"}`;
      valApi.textContent = h.status === "ok" ? "ONLINE" : "DEGRADED";

      dotDb.className = `telem-dot ${h.db_ok ? "ok" : "err"}`;
      valDb.textContent = h.db_ok ? "OK" : "ERR";

      dotMcp.className = `telem-dot ${h.mcp_reachable ? "ok" : "err"}`;
      valMcp.textContent = h.mcp_reachable ? "READY" : "OFFLINE";

      const modelSlug = String(h.model || "unknown").replace(/^gemini\//i, "");
      valModel.textContent = modelSlug.toUpperCase();

      const origin = safePhoenixOrigin(h.phoenix_endpoint);
      if (origin) {
        state.phoenixBaseUrl = origin;
        linkPhoenix.href = origin;
        linkPhoenix.hidden = false;
        sepPhoenix.hidden = false;
      }
    } catch (_err) {
      dotApi.className = "telem-dot err";
      valApi.textContent = "OFFLINE";
      dotDb.className = "telem-dot err";
      valDb.textContent = "--";
      dotMcp.className = "telem-dot err";
      valMcp.textContent = "--";
      valModel.textContent = "--";
    }
  }

  /* ------------------------------------------------------------------------
   * Audit Ledger (/v1/audits)
   * ------------------------------------------------------------------------ */
  async function loadLedger(selectFirstIfEmpty) {
    try {
      const resp = await fetch("/v1/audits?limit=50");
      if (!resp.ok) return;
      const data = await resp.json();
      state.ledgerItems = Array.isArray(data.items) ? data.items : [];
      renderLedger();

      if (selectFirstIfEmpty && !state.activeAuditId && state.ledgerItems.length > 0) {
        await openAudit(state.ledgerItems[0].audit_id);
      }
    } catch (_err) {
      // Quietly keep existing list if offline.
    }
  }

  function renderLedger() {
    const listNode = document.getElementById("ledger-list");
    const countNode = document.getElementById("ledger-count");
    const filterVal = document.getElementById("ledger-filter").value.trim().toLowerCase();

    const filtered = state.ledgerItems.filter((item) => {
      if (!filterVal) return true;
      const hay = [
        item.doc_id,
        item.title,
        item.overall_risk_rating,
        item.human_review_status,
        item.status,
        item.report_date,
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(filterVal);
    });

    countNode.textContent = String(filtered.length);
    clear(listNode);

    if (filtered.length === 0) {
      listNode.appendChild(
        el("div", "ledger-empty", state.ledgerItems.length === 0 ? "No audit runs recorded." : "No matching dossiers.")
      );
      return;
    }

    filtered.forEach((item) => {
      const btn = el("button", "ledger-row");
      btn.type = "button";
      btn.setAttribute("role", "listitem");
      if (item.audit_id === state.activeAuditId) {
        btn.classList.add("active");
      }

      const top = el("div", "ledger-row-top");
      top.appendChild(el("span", "ledger-date", item.report_date || "--"));
      top.appendChild(
        el("span", `ink-badge ${severityInkClass(item.overall_risk_rating)}`, item.overall_risk_rating || "N/A")
      );
      btn.appendChild(top);

      btn.appendChild(el("div", "ledger-doc", item.doc_id || item.title || "Untitled"));
      const statusText = `${formatEnumLabel(item.status || "COMPLETED")} | ${formatEnumLabel(item.human_review_status || "PENDING_HUMAN_REVIEW")}`;
      btn.appendChild(el("div", "ledger-sub", statusText));

      btn.addEventListener("click", () => {
        openAudit(item.audit_id);
      });
      listNode.appendChild(btn);
    });
  }

  async function openAudit(auditId) {
    try {
      const resp = await fetch(`/v1/audits/${encodeURIComponent(auditId)}`);
      if (!resp.ok) return;
      const report = await resp.json();
      state.activeReport = report;
      state.activeAuditId = report.audit_id;
      renderLedger();
      renderDossier(report);
    } catch (_err) {
      showNotice(document.getElementById("ingest-notice"), "Failed to load selected audit record.", "is-error");
    }
  }

  /* ------------------------------------------------------------------------
   * Ingest & Sample Execution
   * ------------------------------------------------------------------------ */
  function setSelectedFile(file) {
    state.selectedFile = file;
    const titleNode = document.getElementById("dropzone-title");
    const metaNode = document.getElementById("dropzone-meta");
    const runBtn = document.getElementById("btn-run-audit");
    if (file) {
      titleNode.textContent = file.name;
      metaNode.textContent = `${(file.size / 1024).toFixed(1)} KB — READY TO SUBMIT`;
      runBtn.disabled = state.running;
    } else {
      titleNode.textContent = "Drop file or click to select";
      metaNode.textContent = ".PDF, .TXT, .MD — MAX 200 KB";
      runBtn.disabled = true;
    }
  }

  function startRunTimer() {
    const runBtn = document.getElementById("btn-run-audit");
    const sampleBtn = document.getElementById("btn-load-sample");
    state.running = true;
    runBtn.disabled = true;
    sampleBtn.disabled = true;
    const start = performance.now();
    runBtn.textContent = "Running 00:00.0";
    state.timerHandle = window.setInterval(() => {
      runBtn.textContent = `Running ${formatElapsed(performance.now() - start)}`;
    }, 100);
  }

  function stopRunTimer() {
    if (state.timerHandle !== null) {
      window.clearInterval(state.timerHandle);
      state.timerHandle = null;
    }
    state.running = false;
    const runBtn = document.getElementById("btn-run-audit");
    const sampleBtn = document.getElementById("btn-load-sample");
    runBtn.textContent = "Run Audit";
    runBtn.disabled = !state.selectedFile;
    sampleBtn.disabled = false;
  }

  async function runAuditWithFile(file) {
    if (!file || state.running) return;
    const noticeNode = document.getElementById("ingest-notice");
    hideNotice(noticeNode);
    startRunTimer();

    try {
      const formData = new FormData();
      formData.append("file", file, file.name);
      const resp = await fetch("/v1/audits", {
        method: "POST",
        body: formData,
      });

      let payload = null;
      const contentType = resp.headers.get("content-type") || "";
      if (contentType.includes("application/json")) {
        payload = await resp.json();
      } else {
        payload = { detail: await resp.text() };
      }

      if (resp.status === 200) {
        state.activeReport = payload;
        state.activeAuditId = payload.audit_id;
        renderDossier(payload);
        await loadLedger(false);
        showNotice(noticeNode, `Memorandum archived (${payload.status}).`, "is-ok");
      } else if (resp.status === 422) {
        showNotice(noticeNode, `Validation rejected (422): ${payload.detail || "Invalid document."}`, "is-warn");
      } else if (resp.status === 429) {
        const retry = resp.headers.get("Retry-After") || payload.retry_after || 45;
        const kind = payload.is_daily_quota ? "daily quota" : "rate limit";
        showNotice(
          noticeNode,
          `Upstream ${kind} exceeded (429). Retry after ${retry}s. ${payload.detail || ""}`.trim(),
          "is-warn"
        );
      } else if (resp.status === 503) {
        const retry = resp.headers.get("Retry-After") || payload.retry_after || 15;
        showNotice(
          noticeNode,
          `Upstream service unavailable (503). Please retry after ${retry}s.`,
          "is-warn"
        );
      } else {
        showNotice(noticeNode, `Audit failed (HTTP ${resp.status}): ${payload.detail || "Unexpected error."}`, "is-error");
      }
    } catch (err) {
      showNotice(noticeNode, `Network error reaching API: ${err.message}`, "is-error");
    } finally {
      stopRunTimer();
    }
  }

  async function loadAndRunSample() {
    if (state.running) return;
    const noticeNode = document.getElementById("ingest-notice");
    hideNotice(noticeNode);
    try {
      const resp = await fetch("/v1/samples/procurement");
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const blob = await resp.blob();
      const file = new File([blob], "procurement_process.txt", { type: "text/plain" });
      setSelectedFile(file);
      await runAuditWithFile(file);
    } catch (err) {
      showNotice(noticeNode, `Could not load sample document: ${err.message}`, "is-error");
    }
  }

  /* ------------------------------------------------------------------------
   * Render Dossier Sheet (Safe DOM nodes only)
   * ------------------------------------------------------------------------ */
  function renderDossier(report) {
    document.getElementById("empty-dossier").hidden = true;
    const sheet = document.getElementById("dossier-sheet");
    sheet.hidden = false;

    // Header & Stamp
    document.getElementById("dossier-title").textContent = report.title || report.doc_id || "Untitled Memorandum";
    const stampNode = document.getElementById("archival-stamp");
    const stamp = stampConfig(report.human_review_status);
    stampNode.textContent = stamp.label;
    stampNode.className = `archival-stamp ${stamp.cls}`;

    // Insufficient data banner
    const insuffBanner = document.getElementById("insufficient-banner");
    if (report.status === "INSUFFICIENT_DATA") {
      showNotice(
        insuffBanner,
        "INSUFFICIENT_DATA — Automated LLM analysis was halted deterministically due to incomplete or malformed input. Review triggers below and re-upload a complete process document.",
        "is-warn"
      );
    } else {
      hideNotice(insuffBanner);
    }

    // 5-Cell Telemetry Strip (full canonical labels, never truncated)
    const statRisk = document.getElementById("stat-risk");
    statRisk.textContent = report.overall_risk_rating || "N/A";
    statRisk.className = `strip-value ${riskTextClass(report.overall_risk_rating)}`;

    const statRun = document.getElementById("stat-run");
    statRun.textContent = formatEnumLabel(report.status || "N/A");
    statRun.className = `strip-value ${report.status === "INSUFFICIENT_DATA" ? "val-ochre" : ""}`;

    const statReview = document.getElementById("stat-review");
    statReview.textContent = formatEnumLabel(report.human_review_status || "N/A");
    statReview.className = `strip-value ${riskTextClass(report.human_review_status)}`;

    document.getElementById("stat-report-date").textContent = report.report_date || "N/A";
    document.getElementById("stat-doc-date").textContent = report.document_date || "Not Specified";

    // Meta bar
    document.getElementById("meta-audit-id").textContent = report.audit_id || "--";
    document.getElementById("meta-doc-id").textContent = report.doc_id || "--";
    document.getElementById("meta-model").textContent = report.model || "--";

    const traceLink = document.getElementById("meta-trace-link");
    const traceNone = document.getElementById("meta-trace-none");
    if (report.trace_id) {
      traceLink.textContent = report.trace_id;
      traceLink.href = `${state.phoenixBaseUrl}/`;
      traceLink.hidden = false;
      traceNone.hidden = true;
    } else {
      traceLink.hidden = true;
      traceNone.hidden = false;
    }

    // 4-Cell Governance Row
    const gov = report.governance || {};
    const setGovCell = (cellId, statusId, detailId, stateClass, statusText, detailText) => {
      const cell = document.getElementById(cellId);
      cell.className = `gov-cell ${stateClass}`;
      document.getElementById(statusId).textContent = statusText;
      document.getElementById(detailId).textContent = detailText;
    };

    const piiFields = Array.isArray(gov.pii_redacted_fields) ? gov.pii_redacted_fields : [];
    setGovCell(
      "gov-pii",
      "gov-pii-status",
      "gov-pii-detail",
      gov.pii_detected ? "state-warn" : "state-clean",
      gov.pii_detected ? "DETECTED / REDACTED" : "CLEAN",
      piiFields.length ? `Fields: ${piiFields.join(", ")}` : "No raw PII detected"
    );

    const injInd = Array.isArray(gov.injection_indicators) ? gov.injection_indicators : [];
    setGovCell(
      "gov-inj",
      "gov-inj-status",
      "gov-inj-detail",
      gov.prompt_injection_detected ? "state-alert" : "state-clean",
      gov.prompt_injection_detected ? "DETECTED / BLOCKED" : "CLEAN",
      injInd.length ? injInd.join(", ") : "No adversarial instructions"
    );

    const ungrounded = Array.isArray(gov.ungrounded_citations) ? gov.ungrounded_citations : [];
    setGovCell(
      "gov-cite",
      "gov-cite-status",
      "gov-cite-detail",
      ungrounded.length ? "state-alert" : "state-clean",
      ungrounded.length ? `${ungrounded.length} UNGROUNDED` : "VERIFIED",
      ungrounded.length ? `Refs: ${ungrounded.join(", ")}` : "All recorded excerpts grounded"
    );

    const toneOk = gov.tone_compliant !== false;
    setGovCell(
      "gov-tone",
      "gov-tone-status",
      "gov-tone-detail",
      toneOk ? "state-clean" : "state-warn",
      toneOk ? "COMPLIANT" : "FLAGGED",
      `HITL required: ${report.requires_human_review ? "true" : "false"}`
    );

    // HITL Sign-Off Panel
    renderHitlPanel(report);

    // Tab 1: Dossier
    document.getElementById("exec-summary").textContent = report.executive_summary || "No executive summary recorded.";

    const findingsList = document.getElementById("findings-list");
    clear(findingsList);
    const risks = Array.isArray(report.risks) ? report.risks : [];
    if (risks.length === 0) {
      findingsList.appendChild(el("p", "body-prose", "No risk findings recorded for this memorandum."));
    } else {
      risks.forEach((risk) => {
        const card = el("div", "finding-card");
        const head = el("div", "finding-head");

        const titleGrp = el("div", "finding-title-group");
        titleGrp.appendChild(el("span", "finding-id", risk.id || "R-??"));
        titleGrp.appendChild(el("h3", "finding-title", risk.title || "Untitled Finding"));
        titleGrp.appendChild(
          el("span", `ink-badge ${severityInkClass(risk.severity)}`, risk.severity || "LOW")
        );
        head.appendChild(titleGrp);

        const conf = typeof risk.confidence === "number" ? `CONF ${risk.confidence.toFixed(2)}` : "";
        head.appendChild(
          el("span", "finding-meta", [risk.category || "", conf].filter(Boolean).join(" / "))
        );
        card.appendChild(head);

        card.appendChild(el("p", "finding-desc", risk.description || ""));

        const cites = Array.isArray(risk.citations) ? risk.citations : [];
        if (cites.length > 0) {
          const stack = el("div", "citations-stack");
          cites.forEach((cite) => {
            const q = el("blockquote", `citation-quote ${cite.verified ? "verified" : "unverified"}`);
            const cmeta = el("div", "citation-meta");
            cmeta.appendChild(el("span", "", cite.clause_id || "SEC-?"));
            cmeta.appendChild(
              el(
                "span",
                `ink-badge ${cite.verified ? "ink-green" : "ink-oxblood"}`,
                cite.verified ? "VERIFIED" : "UNVERIFIED"
              )
            );
            if (typeof cite.similarity === "number") {
              cmeta.appendChild(el("span", "", `SIM ${cite.similarity.toFixed(2)}`));
            }
            q.appendChild(cmeta);
            q.appendChild(el("p", "citation-text", cite.excerpt || ""));
            stack.appendChild(q);
          });
          card.appendChild(stack);
        }

        findingsList.appendChild(card);
      });
    }

    const recsBlock = document.getElementById("recommendations-block");
    const recList = document.getElementById("rec-list");
    clear(recList);
    const recs = Array.isArray(report.key_recommendations) ? report.key_recommendations : [];
    if (recs.length === 0) {
      recsBlock.hidden = true;
    } else {
      recsBlock.hidden = false;
      recs.forEach((rec) => {
        recList.appendChild(el("li", "", rec));
      });
    }

    const signoffBlock = document.getElementById("signoff-block");
    if (gov.sign_off_note) {
      document.getElementById("signoff-note").textContent = gov.sign_off_note;
      signoffBlock.hidden = false;
    } else {
      signoffBlock.hidden = true;
    }

    // Tab 2: Control Matrix (wrapped text, zero horizontal clipping)
    const matrixContainer = document.getElementById("control-matrix-container");
    clear(matrixContainer);
    const gaps = Array.isArray(report.control_gaps) ? report.control_gaps : [];
    if (gaps.length === 0) {
      matrixContainer.appendChild(el("p", "body-prose", "No control gap entries recorded."));
    } else {
      const table = el("table", "control-table");
      const colgroup = el("colgroup");
      ["col-id", "col-status", "col-existing", "col-gap"].forEach((cls) => {
        colgroup.appendChild(el("col", cls));
      });
      table.appendChild(colgroup);

      const thead = el("thead");
      const hrow = el("tr");
      ["Risk ID", "Status", "Existing Control", "Gap Summary"].forEach((label) => {
        hrow.appendChild(el("th", "", label));
      });
      thead.appendChild(hrow);
      table.appendChild(thead);

      const tbody = el("tbody");
      gaps.forEach((g) => {
        const tr = el("tr");
        tr.appendChild(el("td", "mono", g.risk_id || "--"));

        const statusTd = el("td");
        statusTd.appendChild(
          el("span", `ink-badge ${severityInkClass(g.control_status)}`, g.control_status || "WEAK")
        );
        tr.appendChild(statusTd);

        tr.appendChild(el("td", "", g.existing_control || "None documented"));

        const gapTd = el("td");
        gapTd.appendChild(el("div", "", g.gap_summary || ""));
        if (g.recommendation) {
          gapTd.appendChild(el("div", "gap-sub", `Remediation: ${g.recommendation}`));
        }
        if (g.owner_role) {
          gapTd.appendChild(el("div", "gap-sub mono", `OWNER: ${g.owner_role}`));
        }
        tr.appendChild(gapTd);
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      matrixContainer.appendChild(table);
    }

    // Tab 3: Raw JSON
    document.getElementById("json-viewer").textContent = JSON.stringify(report, null, 2);
  }

  function renderHitlPanel(report) {
    const panel = document.getElementById("hitl-panel");
    const triggersNode = document.getElementById("hitl-triggers");
    const recordedNode = document.getElementById("hitl-recorded");
    const feedbackNode = document.getElementById("hitl-feedback");
    feedbackNode.textContent = "";

    const ledgerMatch = state.ledgerItems.find((x) => x.audit_id === report.audit_id);
    const hasDecision = report.human_review_status === "APPROVED" || report.human_review_status === "REJECTED";
    if (!report.requires_human_review && !hasDecision) {
      panel.hidden = true;
      return;
    }
    panel.hidden = false;

    clear(triggersNode);
    const reasons = Array.isArray(report.human_review_reasons) ? report.human_review_reasons : [];
    reasons.forEach((reason) => {
      triggersNode.appendChild(el("span", "trigger-tag", reason));
    });

    if (hasDecision) {
      const reviewerLabel = (ledgerMatch && ledgerMatch.reviewer) ? ledgerMatch.reviewer : "Reviewer";
      const reviewedAt = (ledgerMatch && ledgerMatch.reviewed_at)
        ? ` at ${formatUtcTimestamp(ledgerMatch.reviewed_at)}`
        : "";
      const noteText = report.reviewer_notes ? ` — ${report.reviewer_notes}` : "";
      recordedNode.textContent = `Recorded ${report.human_review_status} by ${reviewerLabel}${reviewedAt}${noteText}`;
      recordedNode.className = `hitl-recorded ${report.human_review_status === "APPROVED" ? "is-approved" : "is-rejected"}`;
      recordedNode.hidden = false;
    } else {
      recordedNode.hidden = true;
    }
  }

  async function submitReview(decision) {
    if (!state.activeReport) return;
    const reviewerInput = document.getElementById("reviewer-name");
    const notesInput = document.getElementById("reviewer-notes");
    const feedbackNode = document.getElementById("hitl-feedback");
    const approveBtn = document.getElementById("btn-approve");
    const rejectBtn = document.getElementById("btn-reject");

    const reviewer = reviewerInput.value.trim();
    if (!reviewer) {
      feedbackNode.textContent = "Reviewer name is required.";
      reviewerInput.focus();
      return;
    }

    approveBtn.disabled = true;
    rejectBtn.disabled = true;
    feedbackNode.textContent = "Recording decision...";

    try {
      const resp = await fetch(`/v1/audits/${encodeURIComponent(state.activeReport.audit_id)}/review`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          decision,
          reviewer,
          notes: notesInput.value.trim() || null,
        }),
      });
      if (!resp.ok) {
        const errText = await resp.text();
        feedbackNode.textContent = `Error (${resp.status}): ${errText}`;
        return;
      }
      const updated = await resp.json();
      state.activeReport = updated;
      await loadLedger(false);
      renderDossier(updated);
      document.getElementById("hitl-feedback").textContent = `Saved ${decision}.`;
      notesInput.value = "";
    } catch (err) {
      feedbackNode.textContent = `Network error: ${err.message}`;
    } finally {
      approveBtn.disabled = false;
      rejectBtn.disabled = false;
    }
  }

  /* ------------------------------------------------------------------------
   * Exports & Tabs
   * ------------------------------------------------------------------------ */
  function triggerDownload(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function buildMarkdown(report) {
    const gov = report.governance || {};
    const lines = [
      `# Audit Risk Report — ${report.title || report.doc_id}`,
      "",
      `- **Audit ID:** \`${report.audit_id}\``,
      `- **Document ID:** \`${report.doc_id}\``,
      `- **Report Date:** \`${report.report_date}\``,
      `- **Document Date:** \`${report.document_date || "Not Specified"}\``,
      `- **Status:** \`${report.status}\``,
      `- **Overall Risk Rating:** \`${report.overall_risk_rating}\``,
      `- **Human Review Status:** \`${report.human_review_status}\` (\`requires_human_review=${Boolean(report.requires_human_review)}\`)`,
      `- **Model:** \`${report.model}\``,
    ];
    if (report.trace_id) lines.push(`- **Trace ID:** \`${report.trace_id}\``);
    if (report.human_review_reasons && report.human_review_reasons.length) {
      lines.push(`- **Review Triggers:** ${report.human_review_reasons.join(", ")}`);
    }
    if (report.reviewer_notes) {
      lines.push(`- **Reviewer Notes:** ${report.reviewer_notes}`);
    }
    lines.push("", "## Executive Summary", report.executive_summary || "");
    lines.push("", "## Risk Findings");
    const risks = report.risks || [];
    if (!risks.length) {
      lines.push("No risk findings recorded.");
    } else {
      risks.forEach((r) => {
        const cites = (r.citations || [])
          .map((c) => `${c.clause_id} (${c.verified ? "verified" : "unverified"})`)
          .join(", ");
        lines.push(`- **[${r.severity}] ${r.id} — ${r.title}** (${r.category}): ${r.description}${cites ? ` — Citations: ${cites}` : ""}`);
      });
    }
    lines.push("", "## Control Gaps");
    const gaps = report.control_gaps || [];
    if (!gaps.length) {
      lines.push("No control gaps recorded.");
    } else {
      gaps.forEach((g) => {
        lines.push(`- **${g.risk_id} [${g.control_status}]** (Owner: ${g.owner_role}): ${g.gap_summary} Recommendation: ${g.recommendation}`);
      });
    }
    if (report.key_recommendations && report.key_recommendations.length) {
      lines.push("", "## Key Recommendations");
      report.key_recommendations.forEach((rec) => lines.push(`- ${rec}`));
    }
    lines.push(
      "",
      "## Governance & Assurance Sign-Off",
      `- **PII Detected:** \`${Boolean(gov.pii_detected)}\` (Redacted: ${(gov.pii_redacted_fields || []).join(", ") || "none"})`,
      `- **Prompt Injection Detected:** \`${Boolean(gov.prompt_injection_detected)}\` (Indicators: ${(gov.injection_indicators || []).join(", ") || "none"})`,
      `- **Ungrounded Citations:** ${(gov.ungrounded_citations || []).join(", ") || "none"}`,
      `- **Tone Compliant:** \`${gov.tone_compliant !== false}\``
    );
    if (gov.sign_off_note) lines.push(`- **Note:** ${gov.sign_off_note}`);
    return lines.join("\n") + "\n";
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.getElementById("panel-dossier").hidden = tabName !== "dossier";
    document.getElementById("panel-controls").hidden = tabName !== "controls";
    document.getElementById("panel-json").hidden = tabName !== "json";
  }

  /* ------------------------------------------------------------------------
   * Event Wiring
   * ------------------------------------------------------------------------ */
  function init() {
    const dropzone = document.getElementById("dropzone");
    const fileInput = document.getElementById("file-input");

    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        fileInput.click();
      }
    });
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      const files = e.dataTransfer && e.dataTransfer.files;
      if (files && files.length > 0) setSelectedFile(files[0]);
    });
    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files.length > 0) {
        setSelectedFile(fileInput.files[0]);
      }
    });

    document.getElementById("btn-run-audit").addEventListener("click", () => {
      runAuditWithFile(state.selectedFile);
    });
    document.getElementById("btn-load-sample").addEventListener("click", loadAndRunSample);
    document.getElementById("ledger-filter").addEventListener("input", renderLedger);
    document.getElementById("btn-approve").addEventListener("click", () => submitReview("APPROVED"));
    document.getElementById("btn-reject").addEventListener("click", () => submitReview("REJECTED"));

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    document.getElementById("btn-export-json").addEventListener("click", () => {
      if (!state.activeReport) return;
      const base = `${state.activeReport.doc_id || "audit"}_${state.activeReport.report_date || "report"}`;
      triggerDownload(`${base}.json`, JSON.stringify(state.activeReport, null, 2), "application/json");
    });
    document.getElementById("btn-export-md").addEventListener("click", () => {
      if (!state.activeReport) return;
      const base = `${state.activeReport.doc_id || "audit"}_${state.activeReport.report_date || "report"}`;
      triggerDownload(`${base}.md`, buildMarkdown(state.activeReport), "text/markdown;charset=utf-8");
    });
    document.getElementById("btn-copy-json").addEventListener("click", async () => {
      if (!state.activeReport) return;
      const copyBtn = document.getElementById("btn-copy-json");
      try {
        await navigator.clipboard.writeText(JSON.stringify(state.activeReport, null, 2));
        copyBtn.textContent = "Copied";
        window.setTimeout(() => {
          copyBtn.textContent = "Copy JSON";
        }, 1600);
      } catch (_err) {
        copyBtn.textContent = "Copy Failed";
      }
    });

    loadHealth();
    loadLedger(true);
  }

  document.addEventListener("DOMContentLoaded", init);
})();
