(() => {
  const tauri = window.__TAURI__;
  const invoke = tauri?.core?.invoke;
  const listen = tauri?.event?.listen;

  const RECENT_KEY = "leakshield.recentScans.v1";
  const PREFS_KEY = "leakshield.prefs.v1";
  const MAX_RECENT = 6;

  const FILTER_TABS = [
    { id: "all", label: "ALL" },
    { id: "aws-access-key-id", label: "AWS" },
    { id: "github-pat", label: "GITHUB" },
    { id: "openai-api-key", label: "OPENAI" },
    { id: "private-key-header", label: "KEYS" },
    { id: "generic-secret-assignment", label: "PASSWORDS" },
  ];

  const state = {
    view: "findings",
    selectedFolder: null,
    rules: [],
    lastResult: null,
    activeRuleId: "all",
    searchQuery: "",
    selectedFindingKey: null,
    hookStatus: null,
    scanning: false,
    recentScans: loadRecentScans(),
    prefs: loadPrefs(),
  };

  const els = {
    dropOverlay: document.getElementById("drop-overlay"),
    navItems: Array.from(document.querySelectorAll(".nav-item")),
    navFindingsBadge: document.getElementById("nav-findings-badge"),
    recentList: document.getElementById("recent-list"),

    breadcrumbPath: document.getElementById("breadcrumb-path"),
    searchInput: document.getElementById("search-input"),
    stagedToggle: document.getElementById("staged-toggle"),
    scanFolderBtn: document.getElementById("scan-folder-btn"),
    idleScanBtn: document.getElementById("idle-scan-btn"),

    views: {
      findings: document.getElementById("view-findings"),
      rules: document.getElementById("view-rules"),
      hooks: document.getElementById("view-hooks"),
      settings: document.getElementById("view-settings"),
    },

    statFiles: document.getElementById("stat-files"),
    statExposed: document.getElementById("stat-exposed"),
    statTime: document.getElementById("stat-time"),
    statHookBtn: document.getElementById("stat-hook-btn"),
    statHookText: document.getElementById("stat-hook-text"),
    statHookDot: document.getElementById("stat-hook-dot"),
    filterTabs: document.getElementById("filter-tabs"),
    idleState: document.getElementById("idle-state"),
    cleanState: document.getElementById("clean-state"),
    cleanDetail: document.getElementById("clean-detail"),
    findingsList: document.getElementById("findings-list"),

    rulesList: document.getElementById("rules-list"),
    hookRepoVal: document.getElementById("hook-repo-val"),
    hookStatusVal: document.getElementById("hook-status-val"),
    hookPathVal: document.getElementById("hook-path-val"),
    installHookBtn: document.getElementById("install-hook-btn"),
    rescanFromHooksBtn: document.getElementById("rescan-from-hooks-btn"),

    settingDefaultStaged: document.getElementById("setting-default-staged"),
    settingAutoUpdate: document.getElementById("setting-auto-update"),
    updateStatusVal: document.getElementById("update-status-val"),
    checkUpdateBtn: document.getElementById("check-update-btn"),
    clearRecentBtn: document.getElementById("clear-recent-btn"),

    updateBanner: document.getElementById("update-banner"),
    updateBannerText: document.getElementById("update-banner-text"),
    updateDownloadBtn: document.getElementById("update-download-btn"),
    updateNotesBtn: document.getElementById("update-notes-btn"),
    updateDismissBtn: document.getElementById("update-dismiss-btn"),

    inspectorSevStamp: document.getElementById("inspector-sev-stamp"),
    inspectorEmpty: document.getElementById("inspector-empty"),
    inspectorBody: document.getElementById("inspector-body"),
    inspectorRuleTitle: document.getElementById("inspector-rule-title"),
    inspectorCode: document.getElementById("inspector-code"),
    metaRuleId: document.getElementById("meta-rule-id"),
    metaSeverity: document.getElementById("meta-severity"),
    metaExposure: document.getElementById("meta-exposure"),
    actVscode: document.getElementById("act-vscode"),
    actFinder: document.getElementById("act-finder"),
    actGitignore: document.getElementById("act-gitignore"),
    actCopyJson: document.getElementById("act-copy-json"),

    statusRight: document.getElementById("status-right"),
    toast: document.getElementById("toast"),
  };

  function loadRecentScans() {
    try {
      const parsed = JSON.parse(localStorage.getItem(RECENT_KEY) || "[]");
      return Array.isArray(parsed) ? parsed.slice(0, MAX_RECENT) : [];
    } catch {
      return [];
    }
  }

  function saveRecentScans() {
    try {
      localStorage.setItem(RECENT_KEY, JSON.stringify(state.recentScans.slice(0, MAX_RECENT)));
    } catch {}
  }

  function loadPrefs() {
    try {
      return {
        defaultStaged: false,
        autoCheckUpdates: true,
        ...JSON.parse(localStorage.getItem(PREFS_KEY) || "{}"),
      };
    } catch {
      return { defaultStaged: false, autoCheckUpdates: true };
    }
  }

  function savePrefs() {
    try {
      localStorage.setItem(PREFS_KEY, JSON.stringify(state.prefs));
    } catch {}
  }

  let toastTimer = null;
  function showToast(message) {
    els.toast.textContent = message;
    els.toast.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => els.toast.classList.add("hidden"), 2500);
  }

  function pad2(n) {
    return String(n).padStart(2, "0");
  }

  function basename(path) {
    const clean = path.replace(/\/+$/, "");
    const parts = clean.split("/");
    return parts[parts.length - 1] || path;
  }

  function relativeDisplayPath(fullPath, root) {
    if (!root) return fullPath;
    const prefix = root.endsWith("/") ? root : `${root}/`;
    return fullPath.startsWith(prefix) ? fullPath.slice(prefix.length) : fullPath;
  }

  function findingKey(f) {
    return `${f.path}:${f.line}:${f.rule_id}`;
  }

  function severityShort(sev) {
    if (sev === "critical") return "CRIT";
    if (sev === "high") return "HIGH";
    return "MED";
  }

  function severityLabel(sev) {
    if (sev === "critical") return "Critical";
    if (sev === "high") return "High";
    return "Medium";
  }

  function setView(viewName) {
    state.view = viewName;
    for (const btn of els.navItems) {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    }
    const showFindings = viewName === "findings" || viewName === "scanner";
    els.views.findings.classList.toggle("hidden", !showFindings);
    els.views.rules.classList.toggle("hidden", viewName !== "rules");
    els.views.hooks.classList.toggle("hidden", viewName !== "hooks");
    els.views.settings.classList.toggle("hidden", viewName !== "settings");
  }

  function recordRecentScan(folderPath, findingsCount) {
    const filtered = state.recentScans.filter((item) => item.path !== folderPath);
    state.recentScans = [
      { path: folderPath, name: basename(folderPath), findings: findingsCount },
      ...filtered,
    ].slice(0, MAX_RECENT);
    saveRecentScans();
    renderRecentScans();
  }

  function renderRecentScans() {
    els.recentList.replaceChildren();
    if (state.recentScans.length === 0) {
      const empty = document.createElement("div");
      empty.className = "recent-empty";
      empty.textContent = "No recent scans";
      els.recentList.appendChild(empty);
      return;
    }

    for (const item of state.recentScans) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "recent-item";
      btn.textContent = item.name;
      btn.title = item.path;
      btn.addEventListener("click", () => {
        setView("findings");
        runScan(item.path);
      });
      els.recentList.appendChild(btn);
    }
  }

  function renderFilterTabs() {
    els.filterTabs.replaceChildren();
    for (const tab of FILTER_TABS) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `filter-tab${state.activeRuleId === tab.id ? " active" : ""}`;
      btn.textContent = tab.label;
      btn.addEventListener("click", () => {
        state.activeRuleId = tab.id;
        renderFilterTabs();
        renderFindings();
      });
      els.filterTabs.appendChild(btn);
    }
  }

  function renderRulesCatalog() {
    els.rulesList.replaceChildren();
    for (const rule of state.rules) {
      const row = document.createElement("div");
      row.className = "rule-row";

      const stamp = document.createElement("span");
      stamp.className = `sev-stamp ${rule.severity}`;
      stamp.textContent = severityShort(rule.severity);

      const info = document.createElement("div");
      const title = document.createElement("div");
      title.className = "rule-row-title";
      title.textContent = rule.name;
      const desc = document.createElement("div");
      desc.className = "rule-row-desc";
      desc.textContent = rule.description;
      info.append(title, desc);

      const idEl = document.createElement("code");
      idEl.className = "rule-row-id";
      idEl.textContent = rule.id;

      row.append(stamp, info, idEl);
      els.rulesList.appendChild(row);
    }
  }

  function getFilteredFindings() {
    if (!state.lastResult) return [];
    const q = state.searchQuery.trim().toLowerCase();
    return state.lastResult.findings.filter((f) => {
      if (state.activeRuleId !== "all" && f.rule_id !== state.activeRuleId) {
        return false;
      }
      if (!q) return true;
      return (
        f.path.toLowerCase().includes(q) ||
        f.rule_name.toLowerCase().includes(q) ||
        f.rule_id.toLowerCase().includes(q) ||
        f.severity.toLowerCase().includes(q)
      );
    });
  }

  function getSelectedFinding(filtered) {
    if (!filtered.length) return null;
    const match = filtered.find((f) => findingKey(f) === state.selectedFindingKey);
    if (match) return match;
    state.selectedFindingKey = findingKey(filtered[0]);
    return filtered[0];
  }

  function renderFindings() {
    els.findingsList.replaceChildren();

    if (!state.lastResult) {
      els.idleState.classList.remove("hidden");
      els.cleanState.classList.add("hidden");
      renderInspector(null);
      return;
    }

    els.idleState.classList.add("hidden");

    if (state.lastResult.findings.length === 0) {
      els.cleanState.classList.remove("hidden");
      els.cleanDetail.textContent = `Scanned ${state.lastResult.files_scanned} file(s) in ${state.lastResult.duration_ms} ms with 0 leaks.`;
      renderInspector(null);
      return;
    }

    els.cleanState.classList.add("hidden");
    const filtered = getFilteredFindings();

    if (filtered.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-filter";
      empty.textContent = "No findings match the current search or filter.";
      els.findingsList.appendChild(empty);
      renderInspector(null);
      return;
    }

    const selected = getSelectedFinding(filtered);

    for (const f of filtered) {
      const key = findingKey(f);
      const isSelected = selected && findingKey(selected) === key;

      const row = document.createElement("button");
      row.type = "button";
      row.className = `finding-row${isSelected ? " selected" : ""}`;
      row.addEventListener("click", () => {
        state.selectedFindingKey = key;
        renderFindings();
      });

      const stamp = document.createElement("span");
      stamp.className = `sev-stamp ${f.severity}`;
      stamp.textContent = severityShort(f.severity);

      const info = document.createElement("div");
      info.className = "finding-info";
      const ruleEl = document.createElement("div");
      ruleEl.className = "finding-rule";
      ruleEl.textContent = f.rule_name;
      const pathEl = document.createElement("div");
      pathEl.className = "finding-path";
      pathEl.textContent = `${relativeDisplayPath(f.path, state.selectedFolder)}:${pad2(f.line)}`;
      info.append(ruleEl, pathEl);

      const snippet = document.createElement("div");
      snippet.className = "finding-snippet";
      if (f.line_prefix) {
        const pref = document.createElement("span");
        pref.className = "snippet-prefix";
        pref.textContent = f.line_prefix;
        snippet.appendChild(pref);
      }
      const maskEl = document.createElement("span");
      maskEl.className = isSelected ? "redaction-tape" : "censor-bar";
      maskEl.title = `Masked: ${f.masked_preview}`;
      snippet.appendChild(maskEl);

      row.append(stamp, info, snippet);
      els.findingsList.appendChild(row);
    }

    renderInspector(selected);
  }

  async function renderInspector(finding) {
    if (!finding) {
      els.inspectorSevStamp.classList.add("hidden");
      els.inspectorBody.classList.add("hidden");
      els.inspectorEmpty.classList.remove("hidden");
      return;
    }

    els.inspectorEmpty.classList.add("hidden");
    els.inspectorBody.classList.remove("hidden");

    els.inspectorSevStamp.className = `sev-stamp ${finding.severity}`;
    els.inspectorSevStamp.textContent = severityShort(finding.severity);
    els.inspectorSevStamp.classList.remove("hidden");

    els.inspectorRuleTitle.textContent = finding.rule_name;
    els.metaRuleId.textContent = finding.rule_id;
    els.metaSeverity.textContent = severityLabel(finding.severity);
    els.metaExposure.textContent = els.stagedToggle.checked ? "Staged Index" : "Working Tree";

    // Wire action buttons to active finding
    els.actVscode.onclick = () => handleOpenVSCode(finding.path, finding.line);
    els.actFinder.onclick = () => handleRevealFinder(finding.path);
    els.actGitignore.onclick = () => handleAddGitignore(finding.path);
    els.actCopyJson.onclick = () =>
      copyToClipboard(JSON.stringify(finding, null, 2), "Copied masked JSON");

    // Fetch masked surrounding code lines
    els.inspectorCode.replaceChildren();
    if (!invoke) return;

    try {
      const lines = await invoke("get_masked_context", {
        root: state.selectedFolder,
        path: finding.path,
        line: finding.line,
        stagedOnly: els.stagedToggle.checked,
      });

      if (!lines || lines.length === 0) {
        renderFallbackPreview(finding);
        return;
      }

      for (const item of lines) {
        const lineDiv = document.createElement("div");
        lineDiv.className = "code-line";

        const numSpan = document.createElement("span");
        numSpan.className = "code-line-num";
        numSpan.textContent = String(item.line_number);

        const textSpan = document.createElement("span");
        textSpan.className = "code-line-text";

        if (item.has_redaction) {
          const beforeNode = document.createTextNode(item.before);
          const tape = document.createElement("span");
          tape.className = "redaction-tape";
          tape.title = `Masked: ${finding.masked_preview}`;
          const afterNode = document.createTextNode(item.after);
          textSpan.append(beforeNode, tape, afterNode);
        } else {
          textSpan.textContent = item.before;
        }

        lineDiv.append(numSpan, textSpan);
        els.inspectorCode.appendChild(lineDiv);
      }
    } catch {
      renderFallbackPreview(finding);
    }
  }

  function renderFallbackPreview(finding) {
    const lineDiv = document.createElement("div");
    lineDiv.className = "code-line";
    const numSpan = document.createElement("span");
    numSpan.className = "code-line-num";
    numSpan.textContent = String(finding.line);
    const textSpan = document.createElement("span");
    textSpan.className = "code-line-text";
    textSpan.append(document.createTextNode(finding.line_prefix || ""));
    const tape = document.createElement("span");
    tape.className = "redaction-tape";
    tape.title = finding.masked_preview;
    textSpan.appendChild(tape);
    lineDiv.append(numSpan, textSpan);
    els.inspectorCode.appendChild(lineDiv);
  }

  function renderHookStatus() {
    const status = state.hookStatus;
    els.hookRepoVal.textContent = state.selectedFolder || "No folder selected";
    els.hookPathVal.textContent = status?.hook_path || "—";
    els.rescanFromHooksBtn.disabled = !state.selectedFolder;

    if (!status) {
      els.statHookText.textContent = "—";
      els.statHookDot.classList.add("hidden");
      els.hookStatusVal.textContent = "Select a folder";
      els.installHookBtn.disabled = true;
      els.statusRight.textContent = "READY · v1.0";
      return;
    }

    if (!status.is_git_repo) {
      els.statHookText.textContent = "NO GIT";
      els.statHookDot.classList.add("hidden");
      els.hookStatusVal.textContent = "Not a Git repository";
      els.installHookBtn.disabled = true;
      els.statusRight.textContent = "NO GIT REPO · v1.0";
      return;
    }

    els.installHookBtn.disabled = false;
    els.statHookDot.classList.remove("hidden");

    if (status.hook_is_leakshield) {
      els.statHookText.textContent = "ARMED";
      els.statHookDot.classList.remove("warn");
      els.hookStatusVal.textContent = "Pre-commit hook active";
      els.installHookBtn.textContent = "REINSTALL PRE-COMMIT HOOK";
      els.statusRight.textContent = "PRE-COMMIT ACTIVE · v1.0";
    } else if (status.hook_installed) {
      els.statHookText.textContent = "CUSTOM";
      els.statHookDot.classList.add("warn");
      els.hookStatusVal.textContent = "Custom pre-commit hook present";
      els.installHookBtn.textContent = "REPLACE WITH LEAKSHIELD HOOK";
      els.statusRight.textContent = "CUSTOM HOOK · v1.0";
    } else {
      els.statHookText.textContent = "UNARMED";
      els.statHookDot.classList.add("warn");
      els.hookStatusVal.textContent = "Not installed";
      els.installHookBtn.textContent = "INSTALL PRE-COMMIT HOOK";
      els.statusRight.textContent = "PRE-COMMIT INACTIVE · v1.0";
    }
  }

  async function refreshHookStatus() {
    if (!state.selectedFolder || !invoke) return;
    try {
      state.hookStatus = await invoke("check_git_hook", { repoPath: state.selectedFolder });
      renderHookStatus();
    } catch (err) {
      showToast(`Hook check failed: ${err}`);
    }
  }

  async function runScan(folderPath) {
    if (!folderPath || !invoke || state.scanning) return;

    state.scanning = true;
    state.selectedFolder = folderPath;
    els.breadcrumbPath.textContent = folderPath;
    els.scanFolderBtn.disabled = true;
    els.scanFolderBtn.textContent = "SCANNING...";

    try {
      const stagedOnly = els.stagedToggle.checked;
      const [result] = await Promise.all([
        invoke("scan_directory", { path: folderPath, stagedOnly }),
        refreshHookStatus(),
      ]);

      state.lastResult = result;
      state.selectedFindingKey = null;

      const count = result.findings.length;
      els.statFiles.textContent = String(result.files_scanned);
      els.statExposed.textContent = pad2(count);
      els.statExposed.className = `stat-num${count > 0 ? " exposed" : ""}`;
      els.statTime.textContent = `${result.duration_ms} ms`;

      if (count > 0) {
        els.navFindingsBadge.textContent = pad2(count);
        els.navFindingsBadge.classList.remove("hidden");
      } else {
        els.navFindingsBadge.classList.add("hidden");
      }

      recordRecentScan(folderPath, count);
      renderFindings();
    } catch (err) {
      showToast(`Scan error: ${err}`);
    } finally {
      state.scanning = false;
      els.scanFolderBtn.disabled = false;
      els.scanFolderBtn.textContent = "SCAN FOLDER";
    }
  }

  async function copyToClipboard(text, successMsg) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(successMsg);
    } catch {
      showToast("Clipboard write failed");
    }
  }

  async function handlePickFolder() {
    if (!invoke) return;
    try {
      const folder = await invoke("pick_folder");
      if (folder) {
        setView("findings");
        await runScan(folder);
      }
    } catch (err) {
      showToast(`Folder picker error: ${err}`);
    }
  }

  async function handleInstallHook() {
    if (!state.selectedFolder || !invoke) return;
    const force = Boolean(state.hookStatus?.hook_installed);
    try {
      await invoke("install_git_hook", { repoPath: state.selectedFolder, force });
      await refreshHookStatus();
      showToast("Pre-commit hook installed");
    } catch (err) {
      showToast(`Hook install failed: ${err}`);
    }
  }

  async function handleAddGitignore(path) {
    if (!state.selectedFolder || !invoke) return;
    try {
      const msg = await invoke("add_to_gitignore", { root: state.selectedFolder, path });
      showToast(msg);
      await runScan(state.selectedFolder);
    } catch (err) {
      showToast(String(err));
    }
  }

  async function handleOpenVSCode(path, line) {
    if (!invoke) return;
    try {
      await invoke("open_in_vscode", { root: state.selectedFolder, path, line });
    } catch (err) {
      showToast(String(err));
    }
  }

  async function handleRevealFinder(path) {
    if (!invoke) return;
    try {
      await invoke("reveal_in_finder", { root: state.selectedFolder, path });
    } catch (err) {
      showToast(String(err));
    }
  }

  function bindShortcuts() {
    window.addEventListener("keydown", (e) => {
      const mod = e.metaKey || e.ctrlKey;
      const key = e.key.toLowerCase();

      if (mod && key === "o") {
        e.preventDefault();
        handlePickFolder();
      } else if (mod && key === "r") {
        e.preventDefault();
        if (state.selectedFolder) {
          setView("findings");
          runScan(state.selectedFolder);
        }
      } else if (mod && key === "k") {
        e.preventDefault();
        setView("findings");
        els.searchInput.focus();
        els.searchInput.select();
      } else if (key === "escape" && document.activeElement === els.searchInput) {
        els.searchInput.value = "";
        state.searchQuery = "";
        renderFindings();
        els.searchInput.blur();
      }
    });
  }

  let latestUpdateInfo = null;

  async function runUpdateCheck(manual = false) {
    if (!invoke) return;
    if (manual) {
      els.checkUpdateBtn.disabled = true;
      els.checkUpdateBtn.textContent = "CHECKING...";
    }
    try {
      const info = await invoke("check_for_update");
      latestUpdateInfo = info;
      if (info.update_available) {
        els.updateBannerText.textContent = `${info.release_title} is available (you are on v${info.current_version})`;
        els.updateBanner.classList.remove("hidden");
        els.updateStatusVal.textContent = `v${info.latest_version} available (current: v${info.current_version})`;
        if (manual) showToast(`Update v${info.latest_version} available`);
      } else {
        els.updateStatusVal.textContent = `v${info.current_version} · Up to date`;
        if (manual) showToast(`LeakShield v${info.current_version} is up to date`);
      }
    } catch {
      els.updateStatusVal.textContent = "Update check unavailable (offline)";
      if (manual) showToast("Could not check for updates (offline)");
    } finally {
      if (manual) {
        els.checkUpdateBtn.disabled = false;
        els.checkUpdateBtn.textContent = "CHECK NOW";
      }
    }
  }

  async function init() {
    for (const btn of els.navItems) {
      btn.addEventListener("click", () => setView(btn.dataset.view));
    }

    els.stagedToggle.checked = Boolean(state.prefs.defaultStaged);
    els.settingDefaultStaged.checked = Boolean(state.prefs.defaultStaged);
    els.settingAutoUpdate.checked = Boolean(state.prefs.autoCheckUpdates);

    els.scanFolderBtn.addEventListener("click", handlePickFolder);
    els.idleScanBtn.addEventListener("click", handlePickFolder);
    els.statHookBtn.addEventListener("click", () => setView("hooks"));
    els.installHookBtn.addEventListener("click", handleInstallHook);
    els.rescanFromHooksBtn.addEventListener("click", () => {
      if (state.selectedFolder) {
        setView("findings");
        runScan(state.selectedFolder);
      }
    });

    els.stagedToggle.addEventListener("change", () => {
      if (state.selectedFolder) runScan(state.selectedFolder);
    });

    els.searchInput.addEventListener("input", (e) => {
      state.searchQuery = e.target.value;
      renderFindings();
    });

    els.settingDefaultStaged.addEventListener("change", (e) => {
      state.prefs.defaultStaged = e.target.checked;
      els.stagedToggle.checked = e.target.checked;
      savePrefs();
      showToast("Saved preference");
    });

    els.settingAutoUpdate.addEventListener("change", (e) => {
      state.prefs.autoCheckUpdates = e.target.checked;
      savePrefs();
      showToast(e.target.checked ? "Auto-update checks enabled" : "Auto-update checks disabled");
    });

    els.checkUpdateBtn.addEventListener("click", () => runUpdateCheck(true));
    els.updateDismissBtn.addEventListener("click", () => els.updateBanner.classList.add("hidden"));
    els.updateDownloadBtn.addEventListener("click", async () => {
      if (latestUpdateInfo?.download_url && invoke) {
        try {
          await invoke("open_external_url", { url: latestUpdateInfo.download_url });
        } catch (err) {
          showToast(String(err));
        }
      }
    });
    els.updateNotesBtn.addEventListener("click", async () => {
      if (latestUpdateInfo?.release_url && invoke) {
        try {
          await invoke("open_external_url", { url: latestUpdateInfo.release_url });
        } catch (err) {
          showToast(String(err));
        }
      }
    });

    els.clearRecentBtn.addEventListener("click", () => {
      state.recentScans = [];
      saveRecentScans();
      renderRecentScans();
      showToast("Cleared recent scans");
    });

    bindShortcuts();
    renderFilterTabs();
    renderRecentScans();
    renderHookStatus();

    if (invoke) {
      try {
        state.rules = await invoke("get_rules");
        renderRulesCatalog();
      } catch {
        state.rules = [];
      }
      if (state.prefs.autoCheckUpdates) {
        runUpdateCheck(false);
      }
    }

    if (listen) {
      await listen("tauri://drag-enter", () => els.dropOverlay.classList.remove("hidden"));
      await listen("tauri://drag-leave", () => els.dropOverlay.classList.add("hidden"));
      await listen("tauri://drag-drop", (event) => {
        els.dropOverlay.classList.add("hidden");
        const paths = event?.payload?.paths;
        if (Array.isArray(paths) && paths.length > 0) {
          setView("findings");
          runScan(paths[0]);
        }
      });
    }
  }

  init();
})();
