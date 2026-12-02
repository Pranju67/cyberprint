(() => {
  "use strict";

  const CATEGORY_CLASSES = {
    MALICIOUS: "cat-malicious",
    SUSPICIOUS: "cat-suspicious",
    HARMLESS: "cat-harmless",
    UNDETECTED: "cat-undetected",
    UNKNOWN: "cat-unknown",
  };

  const BAR_COLORS = {
    MALICIOUS: "#FF4D6D",
    SUSPICIOUS: "#FF8C42",
    HARMLESS: "#00FF9C",
    UNDETECTED: "#8CA3B8",
    UNKNOWN: "#64748B",
  };

  const CYBERINT_RULE_TEXT =
    "CYBERINT Summary is a display rule based on official VirusTotal engine counts " +
    "(MALICIOUS > SUSPICIOUS > HARMLESS > UNDETECTED; UNKNOWN if analysis data is unavailable), " +
    "and is not an official VirusTotal aggregate verdict.";

  const state = {
    activePage: "Investigation",
    singleResult: null,
    bulkQueue: [],
    bulkResults: [],
    bulkRunning: false,
    bulkAbortRequested: false,
    historyItems: [],
    historyCategoryFilter: "ALL",
    historyQuery: "",
    historySortOrder: "desc",
    modalItem: null,
  };

  const el = {
    sidebar: document.getElementById("sidebar"),
    sidebarBackdrop: document.getElementById("sidebar-backdrop"),
    mobileMenuBtn: document.getElementById("mobile-menu-btn"),
    navButtons: Array.from(document.querySelectorAll(".nav-btn")),
    pages: {
      Investigation: document.getElementById("page-investigation"),
      "Bulk Analysis": document.getElementById("page-bulk"),
      Dashboard: document.getElementById("page-dashboard"),
      History: document.getElementById("page-history"),
    },
    topbarBreadcrumb: document.getElementById("topbar-breadcrumb"),
    topbarQuickAction: document.getElementById("topbar-quick-action"),
    apiKeyNotice: document.getElementById("api-key-notice"),
    globalAlert: document.getElementById("global-alert"),
    globalAlertText: document.getElementById("global-alert-text"),
    globalAlertClose: document.getElementById("global-alert-close"),

    // Investigation
    singleForm: document.getElementById("single-form"),
    singleInput: document.getElementById("single-ip-input"),
    singleSubmitBtn: document.getElementById("single-submit-btn"),
    singleStatusBar: document.getElementById("single-status-bar"),
    singleEmpty: document.getElementById("single-empty"),
    singleLoading: document.getElementById("single-loading"),
    singleResultView: document.getElementById("single-result-view"),
    resIpVersion: document.getElementById("res-ip-version"),
    resTimestamp: document.getElementById("res-timestamp"),
    resIpAddress: document.getElementById("res-ip-address"),
    resDetectionRatio: document.getElementById("res-detection-ratio"),
    resCommunityReputation: document.getElementById("res-community-reputation"),
    resCyberintSummary: document.getElementById("res-cyberint-summary"),
    resMaliciousCount: document.getElementById("res-malicious-count"),
    resSuspiciousCount: document.getElementById("res-suspicious-count"),
    resHarmlessCount: document.getElementById("res-harmless-count"),
    resUndetectedCount: document.getElementById("res-undetected-count"),
    resDetailIp: document.getElementById("res-detail-ip"),
    resDetailVersion: document.getElementById("res-detail-version"),
    resCountry: document.getElementById("res-country"),
    resContinent: document.getElementById("res-continent"),
    resAsLabel: document.getElementById("res-as-label"),
    resNetwork: document.getElementById("res-network"),
    resOwner: document.getElementById("res-owner"),
    resDetailRatio: document.getElementById("res-detail-ratio"),
    resDetailReputation: document.getElementById("res-detail-reputation"),
    resHarmlessVotes: document.getElementById("res-harmless-votes"),
    resMaliciousVotes: document.getElementById("res-malicious-votes"),
    resExtraStats: document.getElementById("res-extra-stats"),
    resDetailSummary: document.getElementById("res-detail-summary"),
    resSummaryNote: document.getElementById("res-summary-note"),
    resDownloadJson: document.getElementById("res-download-json"),
    resDownloadTxt: document.getElementById("res-download-txt"),

    // Bulk Analysis
    bulkFileInput: document.getElementById("bulk-file-input"),
    bulkImportBtn: document.getElementById("bulk-import-btn"),
    bulkPasteToggleBtn: document.getElementById("bulk-paste-toggle-btn"),
    bulkPasteBox: document.getElementById("bulk-paste-box"),
    bulkPasteInput: document.getElementById("bulk-paste-input"),
    bulkLoadPasteBtn: document.getElementById("bulk-load-paste-btn"),
    bulkRunBtn: document.getElementById("bulk-run-btn"),
    bulkStopBtn: document.getElementById("bulk-stop-btn"),
    bulkExportXlsxBtn: document.getElementById("bulk-export-xlsx-btn"),
    bulkExportCsvBtn: document.getElementById("bulk-export-csv-btn"),
    bulkProgressWrap: document.getElementById("bulk-progress-wrap"),
    bulkProgressLabel: document.getElementById("bulk-progress-label"),
    bulkProgressCount: document.getElementById("bulk-progress-count"),
    bulkProgressFill: document.getElementById("bulk-progress-fill"),
    bulkStatusLine: document.getElementById("bulk-status-line"),
    bulkPreviewPanel: document.getElementById("bulk-preview-panel"),
    bulkQueueSummary: document.getElementById("bulk-queue-summary"),
    bulkQueueList: document.getElementById("bulk-queue-list"),
    bulkResultsPanel: document.getElementById("bulk-results-panel"),
    bulkResultsSummary: document.getElementById("bulk-results-summary"),
    bulkResultsTbody: document.getElementById("bulk-results-tbody"),

    // Dashboard
    kpiTotalIps: document.getElementById("kpi-total-ips"),
    kpiMalicious: document.getElementById("kpi-malicious"),
    kpiSuspicious: document.getElementById("kpi-suspicious"),
    kpiHarmless: document.getElementById("kpi-harmless"),
    kpiUndetected: document.getElementById("kpi-undetected"),
    dashboardEmpty: document.getElementById("dashboard-empty"),
    dashboardStartBtn: document.getElementById("dashboard-start-btn"),
    dashboardChartsGrid: document.getElementById("dashboard-charts-grid"),
    dashboardBarChart: document.getElementById("dashboard-bar-chart"),
    dashboardRecentList: document.getElementById("dashboard-recent-list"),
    dashboardFrequentList: document.getElementById("dashboard-frequent-list"),

    // History
    historySearchInput: document.getElementById("history-search-input"),
    historyCategoryButtons: Array.from(document.querySelectorAll(".seg-btn")),
    historySortDateBtn: document.getElementById("history-sort-date-btn"),
    thSortDate: document.getElementById("th-sort-date"),
    historyRefreshBtn: document.getElementById("history-refresh-btn"),
    historyClearBtn: document.getElementById("history-clear-btn"),
    clearConfirmBar: document.getElementById("clear-confirm-bar"),
    confirmClearYes: document.getElementById("confirm-clear-yes"),
    confirmClearNo: document.getElementById("confirm-clear-no"),
    historyEmpty: document.getElementById("history-empty"),
    historyTableWrap: document.getElementById("history-table-wrap"),
    historyTbody: document.getElementById("history-tbody"),

    // Modal
    detailModal: document.getElementById("detail-modal"),
    modalTitle: document.getElementById("modal-title"),
    modalReportPre: document.getElementById("modal-report-pre"),
    modalCloseBtn: document.getElementById("modal-close-btn"),
    modalCloseFooterBtn: document.getElementById("modal-close-footer-btn"),
    modalDownloadJson: document.getElementById("modal-download-json"),
    modalDownloadTxt: document.getElementById("modal-download-txt"),
    modalDeleteBtn: document.getElementById("modal-delete-btn"),
  };

  function showAlert(message, isWarning = false) {
    el.globalAlertText.textContent = message;
    el.globalAlert.classList.toggle("is-warning", isWarning);
    el.globalAlert.hidden = false;
  }

  function hideAlert() {
    el.globalAlert.hidden = true;
    el.globalAlertText.textContent = "";
  }

  function categoryClass(summary) {
    return CATEGORY_CLASSES[String(summary || "UNKNOWN").toUpperCase()] || "cat-unknown";
  }

  function formatTimestamp(isoString) {
    if (!isoString) return "N/A";
    const date = new Date(isoString);
    if (Number.isNaN(date.getTime())) return String(isoString);
    return date.toISOString().replace("T", " ").slice(0, 19) + " UTC";
  }

  function isValidIpClient(value) {
    const trimmed = String(value || "").trim();
    if (!trimmed) return false;
    // IPv4 check
    const ipv4Parts = trimmed.split(".");
    if (ipv4Parts.length === 4) {
      return ipv4Parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
    }
    // IPv6 syntactic check (backend ipaddress.ip_address performs full RFC validation)
    return /^[0-9a-fA-F:]+$/.test(trimmed) && trimmed.includes(":");
  }

  function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  function formatFullReportText(item) {
    const lines = [
      "CYBERINT – IP INTELLIGENCE SUMMARY",
      "=======================================================",
      `IP Address: ${item.ip || "Unknown"}`,
      `IP Version: ${item.ip_version || "Unknown"}`,
      `Investigation Date: ${formatTimestamp(item.investigated_at || item.created_at)}`,
      "",
      "NETWORK & GEOLOCATION",
      "------------------------------",
      `Country: ${item.country || "Unknown"}`,
      `Continent: ${item.continent || "Unknown"}`,
      `Autonomous System (AS) Label: ${item.as_label || "Unknown"}`,
      `Network: ${item.network || "Unknown"}`,
      `Owner: ${item.owner || "Unknown"}`,
      "",
      "VIRUSTOTAL OFFICIAL CATEGORIES (last_analysis_stats)",
      "------------------------------",
      `VirusTotal Detection Ratio: ${item.detection_ratio || "Unavailable"}`,
      `Malicious Count: ${item.malicious ?? "N/A"}`,
      `Suspicious Count: ${item.suspicious ?? "N/A"}`,
      `Harmless Count: ${item.harmless ?? "N/A"}`,
      `Undetected Count: ${item.undetected ?? "N/A"}`,
      `Timeout / Failure / Unsupported: ${item.timeout ?? 0} / ${item.failure ?? 0} / ${item.type_unsupported ?? 0}`,
      `Community Reputation: ${item.community_reputation ?? "N/A"}`,
      `Total Harmless Votes: ${item.total_harmless_votes ?? "N/A"}`,
      `Total Malicious Votes: ${item.total_malicious_votes ?? "N/A"}`,
      "",
      "CYBERINT SUMMARY",
      "------------------------------",
      `CYBERINT Summary: ${item.cyberint_summary || "UNKNOWN"}`,
      `Note: ${item.cyberint_summary_note || CYBERINT_RULE_TEXT}`,
    ];
    if (item.error) {
      lines.push("", `Status / Error: ${item.error}`);
    }
    return lines.join("\n");
  }

  async function apiFetchJson(url, options = {}) {
    const response = await fetch(url, options);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = data.error || data.detail || `Request failed (${response.status})`;
      const error = new Error(detail);
      error.payload = data;
      error.status = response.status;
      throw error;
    }
    return data;
  }

  function triggerBlobDownload(blob, filename) {
    const objectUrl = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = objectUrl;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  }

  async function downloadSingleReport(result, format) {
    try {
      const response = await fetch("/api/report/export", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ format, result }),
      });
      if (!response.ok) {
        throw new Error("Could not export report.");
      }
      const blob = await response.blob();
      const safeIp = String(result.ip || "report").replace(/[^a-zA-Z0-9_.-]/g, "_").slice(0, 64);
      triggerBlobDownload(blob, `IP_Report_${safeIp}.${format}`);
    } catch (err) {
      showAlert(err.message);
    }
  }

  function closeMobileSidebar() {
    el.sidebar.classList.remove("is-open");
    el.sidebarBackdrop.hidden = true;
  }

  function switchPage(pageName) {
    state.activePage = pageName;
    hideAlert();
    closeMobileSidebar();

    el.navButtons.forEach((btn) => {
      const active = btn.dataset.page === pageName;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });

    Object.entries(el.pages).forEach(([name, section]) => {
      const active = name === pageName;
      section.hidden = !active;
      section.classList.toggle("is-active", active);
    });

    el.topbarBreadcrumb.textContent = `CYBERINT – IOC INTELLIGENCE / ${pageName}`;

    if (pageName === "History") {
      el.topbarQuickAction.textContent = "New Investigation";
      loadHistory();
    } else if (pageName === "Dashboard") {
      el.topbarQuickAction.textContent = "View History";
      loadDashboard();
    } else {
      el.topbarQuickAction.textContent = "View History";
    }
  }

  // --- Single Investigation ---
  function renderSingleResult(result) {
    state.singleResult = result;
    const summary = String(result.cyberint_summary || "UNKNOWN").toUpperCase();
    const summaryCls = categoryClass(summary);

    el.resIpVersion.textContent = result.ip_version || "IP";
    el.resTimestamp.textContent = formatTimestamp(result.investigated_at || result.created_at);
    el.resIpAddress.textContent = result.ip || "";

    el.resDetectionRatio.textContent = result.detection_ratio || "Unavailable";
    el.resCommunityReputation.textContent = String(result.community_reputation ?? 0);

    el.resCyberintSummary.textContent = summary;
    el.resCyberintSummary.className = `metric-value ${summaryCls}`;

    el.resMaliciousCount.textContent = String(result.malicious ?? 0);
    el.resSuspiciousCount.textContent = String(result.suspicious ?? 0);
    el.resHarmlessCount.textContent = String(result.harmless ?? 0);
    el.resUndetectedCount.textContent = String(result.undetected ?? 0);

    el.resDetailIp.textContent = result.ip || "Unknown";
    el.resDetailVersion.textContent = result.ip_version || "Unknown";
    el.resCountry.textContent = result.country || "Unknown";
    el.resContinent.textContent = result.continent || "Unknown";
    el.resAsLabel.textContent = result.as_label || "Unknown";
    el.resNetwork.textContent = result.network || "Unknown";
    el.resOwner.textContent = result.owner || "Unknown";

    el.resDetailRatio.textContent = result.detection_ratio || "Unavailable";
    el.resDetailReputation.textContent = String(result.community_reputation ?? 0);
    el.resHarmlessVotes.textContent = String(result.total_harmless_votes ?? 0);
    el.resMaliciousVotes.textContent = String(result.total_malicious_votes ?? 0);
    el.resExtraStats.textContent = `${result.timeout ?? 0} / ${result.failure ?? 0} / ${result.type_unsupported ?? 0}`;

    el.resDetailSummary.textContent = summary;
    el.resDetailSummary.className = summaryCls;
    el.resSummaryNote.textContent = result.cyberint_summary_note || CYBERINT_RULE_TEXT;

    el.singleEmpty.hidden = true;
    el.singleLoading.hidden = true;
    el.singleResultView.hidden = false;
    el.singleStatusBar.textContent = `Completed · ${summary} (CYBERINT Summary) · saved to history`;
  }

  async function handleSingleSubmit(event) {
    event.preventDefault();
    hideAlert();
    const ip = el.singleInput.value.trim();
    if (!ip) {
      showAlert("Please enter an IPv4 or IPv6 address.");
      return;
    }
    if (!isValidIpClient(ip)) {
      showAlert("Invalid IP address format. Enter a valid IPv4 or IPv6 address.");
      el.singleStatusBar.textContent = "Invalid IP address.";
      return;
    }

    el.singleSubmitBtn.disabled = true;
    el.singleEmpty.hidden = true;
    el.singleResultView.hidden = true;
    el.singleLoading.hidden = false;
    el.singleStatusBar.textContent = "Querying VirusTotal API v3...";

    try {
      const result = await apiFetchJson("/api/investigate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip }),
      });
      renderSingleResult(result);
    } catch (err) {
      el.singleLoading.hidden = true;
      el.singleEmpty.hidden = false;
      el.singleStatusBar.textContent = err.message;
      showAlert(err.message);
    } finally {
      el.singleSubmitBtn.disabled = false;
    }
  }

  // --- Bulk Analysis ---
  function setBulkQueue(ips, statusMessage) {
    state.bulkQueue = ips;
    state.bulkResults = [];
    el.bulkResultsPanel.hidden = true;
    el.bulkResultsTbody.textContent = "";
    el.bulkExportXlsxBtn.disabled = true;
    el.bulkExportCsvBtn.disabled = true;
    el.bulkRunBtn.disabled = ips.length === 0;
    el.bulkStatusLine.textContent = statusMessage;

    if (ips.length > 0) {
      el.bulkPreviewPanel.hidden = false;
      el.bulkQueueSummary.textContent = `${ips.length} unique queued`;
      el.bulkQueueList.textContent = ips.join("\n");
    } else {
      el.bulkPreviewPanel.hidden = true;
      el.bulkQueueList.textContent = "";
    }
  }

  async function handleExcelUpload(file) {
    if (!file) return;
    hideAlert();
    el.bulkStatusLine.textContent = `Reading ${file.name}...`;
    const formData = new FormData();
    formData.append("file", file);

    try {
      const data = await apiFetchJson("/api/bulk/parse", {
        method: "POST",
        body: formData,
      });
      const notices = [];
      if (data.truncated) {
        notices.push(`Workbook contained ${data.total_found} rows; capped at first 500.`);
      }
      if (data.duplicate_count > 0) {
        notices.push(`Removed ${data.duplicate_count} duplicate IP(s) to avoid duplicate API requests.`);
      }
      if (data.invalid_count > 0) {
        notices.push(`${data.invalid_count} invalid IP entry(ies) will be skipped without calling VirusTotal.`);
      }
      if (notices.length > 0) {
        showAlert(notices.join(" "), true);
      }
      setBulkQueue(
        data.ips,
        `Imported ${data.imported_count} unique IP(s) from ${data.filename}. Column: ${data.selected_column}.`
      );
    } catch (err) {
      showAlert(err.message);
      el.bulkStatusLine.textContent = `Import failed: ${err.message}`;
    } finally {
      el.bulkFileInput.value = "";
    }
  }

  function handleLoadPastedIps() {
    hideAlert();
    const raw = el.bulkPasteInput.value;
    const tokens = raw
      .split(/[\r\n,;]+/)
      .map((item) => item.trim())
      .filter(Boolean);

    if (tokens.length === 0) {
      showAlert("Paste at least one IP address.");
      return;
    }

    const capped = tokens.slice(0, 500);
    const seen = new Set();
    const uniqueIps = [];
    let duplicateCount = 0;

    capped.forEach((token) => {
      const key = token.toLowerCase();
      if (seen.has(key)) {
        duplicateCount += 1;
        return;
      }
      seen.add(key);
      uniqueIps.push(token);
    });

    const notes = [];
    if (tokens.length > 500) {
      notes.push(`Loaded first 500 rows out of ${tokens.length} pasted entries.`);
    }
    if (duplicateCount > 0) {
      notes.push(`Removed ${duplicateCount} duplicate IP(s).`);
    }
    if (notes.length > 0) {
      showAlert(notes.join(" "), true);
    }

    setBulkQueue(uniqueIps, `Loaded ${uniqueIps.length} unique IP(s) from pasted input.`);
    el.bulkPasteBox.hidden = true;
  }

  function createCell(text, className = "") {
    const td = document.createElement("td");
    if (className) td.className = className;
    td.textContent = text;
    return td;
  }

  function appendBulkResultRow(item) {
    const tr = document.createElement("tr");
    const summary = String(item.cyberint_summary || "UNKNOWN").toUpperCase();
    const statusMsg = item.error || "OK";

    tr.appendChild(createCell(String(item.bulk_index || ""), "num-col"));
    tr.appendChild(createCell(item.ip || "", "mono-text"));
    tr.appendChild(createCell(item.country || "Unknown"));
    tr.appendChild(createCell(item.continent || "Unknown"));
    tr.appendChild(createCell(item.as_label || "Unknown", "truncate-cell"));
    tr.appendChild(createCell(item.detection_ratio || "Unavailable", "num-col"));
    tr.appendChild(createCell(item.malicious !== undefined && item.malicious !== null ? String(item.malicious) : "N/A", "num-col cat-malicious"));
    tr.appendChild(createCell(item.suspicious !== undefined && item.suspicious !== null ? String(item.suspicious) : "N/A", "num-col cat-suspicious"));
    tr.appendChild(createCell(item.harmless !== undefined && item.harmless !== null ? String(item.harmless) : "N/A", "num-col cat-harmless"));
    tr.appendChild(createCell(item.undetected !== undefined && item.undetected !== null ? String(item.undetected) : "N/A", "num-col cat-undetected"));
    tr.appendChild(createCell(item.community_reputation !== undefined && item.community_reputation !== null ? String(item.community_reputation) : "N/A", "num-col"));
    tr.appendChild(createCell(summary, categoryClass(summary)));
    tr.appendChild(createCell(statusMsg, "truncate-cell"));

    tr.addEventListener("click", () => openDetailModal(item, false));
    el.bulkResultsTbody.appendChild(tr);
  }

  async function runBulkScan() {
    if (state.bulkQueue.length === 0 || state.bulkRunning) return;
    hideAlert();
    state.bulkRunning = true;
    state.bulkAbortRequested = false;
    state.bulkResults = [];

    el.bulkResultsTbody.textContent = "";
    el.bulkPreviewPanel.hidden = true;
    el.bulkResultsPanel.hidden = false;
    el.bulkProgressWrap.hidden = false;
    el.bulkRunBtn.disabled = true;
    el.bulkImportBtn.disabled = true;
    el.bulkPasteToggleBtn.disabled = true;
    el.bulkExportXlsxBtn.disabled = true;
    el.bulkExportCsvBtn.disabled = true;
    el.bulkStopBtn.hidden = false;

    const validItems = [];
    let invalidPrecheckCount = 0;
    const total = state.bulkQueue.length;

    // Pre-validate IP addresses before sending API requests
    state.bulkQueue.forEach((rawIp, idx) => {
      const bulkIndex = idx + 1;
      if (!isValidIpClient(rawIp)) {
        invalidPrecheckCount += 1;
        const invalidResult = {
          bulk_index: bulkIndex,
          ip: rawIp,
          country: "Unknown",
          continent: "Unknown",
          as_label: "Unknown",
          detection_ratio: "Unavailable",
          cyberint_summary: "UNKNOWN",
          error: "Invalid IP address (skipped prior to API request)",
        };
        state.bulkResults.push(invalidResult);
        appendBulkResultRow(invalidResult);
      } else {
        validItems.push({ ip: rawIp, bulkIndex });
      }
    });

    const chunkSize = 4;
    let completed = state.bulkResults.length;
    let hitRateLimit = false;

    el.bulkProgressFill.style.width = `${Math.round((completed / total) * 100)}%`;
    el.bulkProgressCount.textContent = `${completed} / ${total}`;
    el.bulkProgressLabel.textContent = "Querying VirusTotal API v3...";
    el.bulkStatusLine.textContent =
      invalidPrecheckCount > 0
        ? `Skipped ${invalidPrecheckCount} invalid IP(s). Querying ${validItems.length} valid IP(s)...`
        : `Querying ${validItems.length} valid unique IP(s)...`;

    try {
      for (let i = 0; i < validItems.length; i += chunkSize) {
        if (state.bulkAbortRequested) break;

        const chunkEntries = validItems.slice(i, i + chunkSize);
        const chunkIps = chunkEntries.map((entry) => entry.ip);
        let batchResp = null;
        let attempts = 0;

        // Safe retry loop for temporary failures or short rate-limit pauses
        while (attempts < 2) {
          attempts += 1;
          try {
            batchResp = await apiFetchJson("/api/investigate/batch", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ ips: chunkIps, start_index: chunkEntries[0].bulkIndex }),
            });
            break;
          } catch (err) {
            if (attempts >= 2 || state.bulkAbortRequested) throw err;
            el.bulkProgressLabel.textContent = "Temporary error, retrying safely...";
            await sleep(1200);
          }
        }

        const returnedRows = batchResp.results || [];
        for (let j = 0; j < returnedRows.length; j += 1) {
          const row = returnedRows[j];
          row.bulk_index = chunkEntries[j] ? chunkEntries[j].bulkIndex : row.bulk_index;
          state.bulkResults.push(row);
          appendBulkResultRow(row);
        }

        completed = state.bulkResults.length;
        el.bulkProgressFill.style.width = `${Math.round((completed / total) * 100)}%`;
        el.bulkProgressCount.textContent = `${completed} / ${total}`;
        el.bulkResultsSummary.textContent = `${completed} processed`;

        if (batchResp.rate_limited) {
          hitRateLimit = true;
          showAlert(
            `VirusTotal API rate limit reached (HTTP 429). Processed ${completed} of ${total} IP(s). Export completed rows or wait before resuming.`,
            true
          );
          break;
        }
      }

      if (state.bulkAbortRequested) {
        el.bulkProgressLabel.textContent = "Stopped by analyst";
        el.bulkStatusLine.textContent = `Stopped after ${completed} of ${total} IP(s).`;
      } else if (hitRateLimit) {
        el.bulkProgressLabel.textContent = "Paused (HTTP 429 rate limit)";
        el.bulkStatusLine.textContent = `Paused at ${completed} of ${total} IP(s) due to VirusTotal rate limit.`;
      } else {
        el.bulkProgressLabel.textContent = "Completed";
        el.bulkStatusLine.textContent = `Completed ${completed} IP(s). Successful investigations saved to history.`;
      }
    } catch (err) {
      showAlert(err.message);
      el.bulkProgressLabel.textContent = "Error";
      el.bulkStatusLine.textContent = `Bulk scan interrupted: ${err.message}`;
    } finally {
      state.bulkRunning = false;
      el.bulkStopBtn.hidden = true;
      el.bulkRunBtn.disabled = state.bulkQueue.length === 0;
      el.bulkImportBtn.disabled = false;
      el.bulkPasteToggleBtn.disabled = false;
      const hasResults = state.bulkResults.length > 0;
      el.bulkExportXlsxBtn.disabled = !hasResults;
      el.bulkExportCsvBtn.disabled = !hasResults;
    }
  }

  async function exportBulkResults(format) {
    if (state.bulkResults.length === 0) return;
    hideAlert();
    try {
      const response = await fetch("/api/bulk/export", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ format, results: state.bulkResults }),
      });
      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        throw new Error(data.detail || "Export failed.");
      }
      const blob = await response.blob();
      const filename =
        format === "xlsx" ? "cyberint_virustotal_results.xlsx" : "cyberint_virustotal_results.csv";
      triggerBlobDownload(blob, filename);
    } catch (err) {
      showAlert(err.message);
    }
  }

  // --- Dashboard ---
  function renderDashboardRecent(items) {
    el.dashboardRecentList.textContent = "";
    if (!items || items.length === 0) {
      const p = document.createElement("p");
      p.className = "helper-text";
      p.textContent = "No recent investigations.";
      el.dashboardRecentList.appendChild(p);
      return;
    }
    items.forEach((item) => {
      const row = document.createElement("div");
      row.className = "breakdown-row";

      const left = document.createElement("span");
      left.className = "mono-text";
      left.textContent = item.ip || "Unknown";

      const right = document.createElement("div");
      right.className = "breakdown-meta";

      const ratio = document.createElement("span");
      ratio.className = "mono-text";
      ratio.textContent = item.detection_ratio || "0/0";

      const sum = document.createElement("span");
      const summary = String(item.cyberint_summary || "UNKNOWN").toUpperCase();
      sum.className = categoryClass(summary);
      sum.textContent = summary;

      right.appendChild(ratio);
      right.appendChild(sum);
      row.appendChild(left);
      row.appendChild(right);
      row.addEventListener("click", () => openDetailModal(item, true));
      el.dashboardRecentList.appendChild(row);
    });
  }

  function renderDashboardFrequent(items) {
    el.dashboardFrequentList.textContent = "";
    if (!items || items.length === 0) {
      const p = document.createElement("p");
      p.className = "helper-text";
      p.textContent = "No frequency data yet.";
      el.dashboardFrequentList.appendChild(p);
      return;
    }
    items.forEach((entry) => {
      const row = document.createElement("div");
      row.className = "breakdown-row";

      const left = document.createElement("span");
      left.className = "mono-text";
      left.textContent = entry.ip;

      const right = document.createElement("div");
      right.className = "breakdown-meta";

      const countSpan = document.createElement("span");
      countSpan.className = "mono-text";
      countSpan.textContent = `${entry.count}×`;

      const sum = document.createElement("span");
      const summary = String(entry.latest_summary || "UNKNOWN").toUpperCase();
      sum.className = categoryClass(summary);
      sum.textContent = summary;

      right.appendChild(countSpan);
      right.appendChild(sum);
      row.appendChild(left);
      row.appendChild(right);
      row.addEventListener("click", () => {
        el.historySearchInput.value = entry.ip;
        state.historyQuery = entry.ip;
        switchPage("History");
      });
      el.dashboardFrequentList.appendChild(row);
    });
  }

  async function loadDashboard() {
    try {
      const data = await apiFetchJson("/api/dashboard");
      const totals = data.totals || {};
      const catCounts = data.category_counts || {};

      el.kpiTotalIps.textContent = String(data.total_ips || 0);
      el.kpiMalicious.textContent = String(totals.malicious || 0);
      el.kpiSuspicious.textContent = String(totals.suspicious || 0);
      el.kpiHarmless.textContent = String(totals.harmless || 0);
      el.kpiUndetected.textContent = String(totals.undetected || 0);

      if (!data.total_ips) {
        el.dashboardEmpty.hidden = false;
        el.dashboardChartsGrid.hidden = true;
        return;
      }

      el.dashboardEmpty.hidden = true;
      el.dashboardChartsGrid.hidden = false;

      const categories = ["MALICIOUS", "SUSPICIOUS", "HARMLESS", "UNDETECTED", "UNKNOWN"];
      const maxVal = Math.max(1, ...categories.map((c) => catCounts[c] || 0));
      el.dashboardBarChart.textContent = "";

      categories.forEach((cat) => {
        const count = catCounts[cat] || 0;
        const pct = Math.round((count / maxVal) * 100);

        const row = document.createElement("div");
        row.className = "bar-row";

        const label = document.createElement("span");
        label.className = `bar-label ${categoryClass(cat)}`;
        label.textContent = cat;

        const track = document.createElement("div");
        track.className = "bar-track";

        const fill = document.createElement("div");
        fill.className = "bar-fill";
        fill.style.width = `${count === 0 ? 0 : Math.max(2, pct)}%`;
        fill.style.backgroundColor = BAR_COLORS[cat];
        track.appendChild(fill);

        const countSpan = document.createElement("span");
        countSpan.className = "bar-count mono-text";
        countSpan.textContent = String(count);

        row.appendChild(label);
        row.appendChild(track);
        row.appendChild(countSpan);
        el.dashboardBarChart.appendChild(row);
      });

      renderDashboardRecent(data.recent_investigations);
      renderDashboardFrequent(data.most_frequent_ips);
    } catch (err) {
      showAlert(err.message);
    }
  }

  // --- History ---
  function updateSortUi() {
    const isDesc = state.historySortOrder === "desc";
    el.historySortDateBtn.textContent = isDesc ? "Date: Newest" : "Date: Oldest";
    el.thSortDate.classList.toggle("is-sorted-desc", isDesc);
    el.thSortDate.classList.toggle("is-sorted-asc", !isDesc);
  }

  function renderHistoryTable() {
    el.historyTbody.textContent = "";
    updateSortUi();

    if (state.historyItems.length === 0) {
      el.historyEmpty.hidden = false;
      el.historyTableWrap.hidden = true;
      return;
    }

    el.historyEmpty.hidden = true;
    el.historyTableWrap.hidden = false;

    state.historyItems.forEach((item) => {
      const summary = String(item.cyberint_summary || "UNKNOWN").toUpperCase();
      const tr = document.createElement("tr");

      tr.appendChild(createCell(item.ip || "Unknown", "mono-text"));
      tr.appendChild(createCell(item.country || "Unknown"));
      tr.appendChild(createCell(item.as_label || "Unknown", "truncate-cell"));
      tr.appendChild(createCell(item.detection_ratio || "Unavailable", "num-col"));
      tr.appendChild(createCell(String(item.malicious ?? 0), "num-col cat-malicious"));
      tr.appendChild(createCell(String(item.suspicious ?? 0), "num-col cat-suspicious"));
      tr.appendChild(createCell(String(item.harmless ?? 0), "num-col cat-harmless"));
      tr.appendChild(createCell(String(item.undetected ?? 0), "num-col cat-undetected"));
      tr.appendChild(createCell(String(item.community_reputation ?? 0), "num-col"));
      tr.appendChild(createCell(summary, categoryClass(summary)));
      tr.appendChild(createCell(formatTimestamp(item.created_at || item.investigated_at), "mono-text"));

      tr.addEventListener("click", () => openDetailModal(item, true));
      el.historyTbody.appendChild(tr);
    });
  }

  async function loadHistory() {
    try {
      const params = new URLSearchParams({
        q: state.historyQuery,
        category: state.historyCategoryFilter,
        sort: state.historySortOrder,
        limit: "500",
      });
      const data = await apiFetchJson(`/api/history?${params.toString()}`);
      state.historyItems = data.items || [];
      renderHistoryTable();
    } catch (err) {
      showAlert(err.message);
    }
  }

  // --- Detail Modal ---
  function openDetailModal(item, allowDelete) {
    state.modalItem = item;
    el.modalTitle.textContent = item.ip || "Unknown IP";
    el.modalReportPre.textContent = formatFullReportText(item);
    el.modalDeleteBtn.hidden = !(allowDelete && item.id);
    el.detailModal.hidden = false;
  }

  function closeDetailModal() {
    el.detailModal.hidden = true;
    state.modalItem = null;
  }

  async function deleteModalItem() {
    if (!state.modalItem || !state.modalItem.id) return;
    try {
      await apiFetchJson(`/api/history/${state.modalItem.id}`, { method: "DELETE" });
      closeDetailModal();
      await loadHistory();
    } catch (err) {
      showAlert(err.message);
    }
  }

  async function checkHealth() {
    try {
      const health = await apiFetchJson("/api/health");
      el.apiKeyNotice.hidden = Boolean(health.vt_configured);
    } catch {
      // Ignore silent startup check failure
    }
  }

  // --- Event Listeners ---
  el.navButtons.forEach((btn) => {
    btn.addEventListener("click", () => switchPage(btn.dataset.page));
  });

  el.mobileMenuBtn.addEventListener("click", () => {
    el.sidebar.classList.add("is-open");
    el.sidebarBackdrop.hidden = false;
  });

  el.sidebarBackdrop.addEventListener("click", closeMobileSidebar);
  el.globalAlertClose.addEventListener("click", hideAlert);

  el.topbarQuickAction.addEventListener("click", () => {
    switchPage(state.activePage === "History" ? "Investigation" : "History");
  });

  el.singleForm.addEventListener("submit", handleSingleSubmit);
  el.resDownloadJson.addEventListener("click", () => {
    if (state.singleResult) downloadSingleReport(state.singleResult, "json");
  });
  el.resDownloadTxt.addEventListener("click", () => {
    if (state.singleResult) downloadSingleReport(state.singleResult, "txt");
  });

  el.bulkImportBtn.addEventListener("click", () => el.bulkFileInput.click());
  el.bulkFileInput.addEventListener("change", (event) => {
    const file = event.target.files && event.target.files[0];
    if (file) handleExcelUpload(file);
  });
  el.bulkPasteToggleBtn.addEventListener("click", () => {
    el.bulkPasteBox.hidden = !el.bulkPasteBox.hidden;
  });
  el.bulkLoadPasteBtn.addEventListener("click", handleLoadPastedIps);
  el.bulkRunBtn.addEventListener("click", runBulkScan);
  el.bulkStopBtn.addEventListener("click", () => {
    state.bulkAbortRequested = true;
  });
  el.bulkExportXlsxBtn.addEventListener("click", () => exportBulkResults("xlsx"));
  el.bulkExportCsvBtn.addEventListener("click", () => exportBulkResults("csv"));

  el.dashboardStartBtn.addEventListener("click", () => switchPage("Investigation"));

  let searchTimer = null;
  el.historySearchInput.addEventListener("input", () => {
    state.historyQuery = el.historySearchInput.value.trim();
    clearTimeout(searchTimer);
    searchTimer = setTimeout(loadHistory, 200);
  });

  el.historyCategoryButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      el.historyCategoryButtons.forEach((b) => b.classList.remove("is-active"));
      btn.classList.add("is-active");
      state.historyCategoryFilter = btn.dataset.category || "ALL";
      loadHistory();
    });
  });

  const toggleHistorySort = () => {
    state.historySortOrder = state.historySortOrder === "desc" ? "asc" : "desc";
    loadHistory();
  };
  el.historySortDateBtn.addEventListener("click", toggleHistorySort);
  el.thSortDate.addEventListener("click", toggleHistorySort);

  el.historyRefreshBtn.addEventListener("click", loadHistory);
  el.historyClearBtn.addEventListener("click", () => {
    el.clearConfirmBar.hidden = false;
  });
  el.confirmClearNo.addEventListener("click", () => {
    el.clearConfirmBar.hidden = true;
  });
  el.confirmClearYes.addEventListener("click", async () => {
    try {
      await apiFetchJson("/api/history", { method: "DELETE" });
      el.clearConfirmBar.hidden = true;
      await loadHistory();
    } catch (err) {
      showAlert(err.message);
    }
  });

  el.modalCloseBtn.addEventListener("click", closeDetailModal);
  el.modalCloseFooterBtn.addEventListener("click", closeDetailModal);
  el.detailModal.addEventListener("click", (event) => {
    if (event.target === el.detailModal) closeDetailModal();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !el.detailModal.hidden) closeDetailModal();
  });
  el.modalDownloadJson.addEventListener("click", () => {
    if (state.modalItem) downloadSingleReport(state.modalItem, "json");
  });
  el.modalDownloadTxt.addEventListener("click", () => {
    if (state.modalItem) downloadSingleReport(state.modalItem, "txt");
  });
  el.modalDeleteBtn.addEventListener("click", deleteModalItem);

  checkHealth();
})();
