(function () {
  "use strict";

  function b64uToBuf(b64u) {
    const pad = "=".repeat((4 - (b64u.length % 4)) % 4);
    const b64 = (b64u + pad).replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      arr[i] = bin.charCodeAt(i);
    }
    return arr.buffer;
  }

  function bufToB64u(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.byteLength; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function showStatus(kind, text) {
    const el = document.getElementById("status-banner");
    if (!el) return;
    el.className = "status-banner show status-" + kind;
    el.textContent = text;
  }

  function hideStatus() {
    const el = document.getElementById("status-banner");
    if (!el) return;
    el.className = "status-banner";
    el.textContent = "";
  }

  function setHidden(el, hidden) {
    if (!el) return;
    if (hidden) {
      el.classList.add("is-hidden");
    } else {
      el.classList.remove("is-hidden");
    }
  }

  async function postJSON(url, body) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || "Request failed (" + res.status + ")");
    }
    return data;
  }

  const ICONS = {
    check:
      '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>',
    cross:
      '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>',
    alert:
      '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>',
    clock:
      '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>',
    spinner: '<span class="spinner" aria-hidden="true"></span>',
  };

  function formatRiskLabel(risk) {
    switch (risk) {
      case "low":
        return "低风险 · LOW";
      case "medium":
        return "中风险 · MEDIUM";
      case "critical":
        return "极高风险 · CRITICAL";
      default:
        return "高风险 · HIGH";
    }
  }

  function formatKindLabel(kind) {
    switch (kind) {
      case "adhoc":
        return "临时单次命令";
      case "add_action":
        return "新增白名单规则";
      case "uac":
        return "Windows UAC";
      default:
        return "白名单操作";
    }
  }

  function formatDuration(ms) {
    if (ms == null || isNaN(ms)) return "-";
    if (ms < 1000) return ms + " ms";
    return (ms / 1000).toFixed(2) + " s";
  }

  function formatBytes(n) {
    if (n == null || isNaN(n)) return "0 B";
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / (1024 * 1024)).toFixed(2) + " MB";
  }

  function shortSHA(sha) {
    if (!sha) return "";
    if (sha.length <= 20) return sha;
    return sha.slice(0, 12) + "…" + sha.slice(-8);
  }

  function baseName(p) {
    if (!p) return "file";
    const norm = String(p).replace(/\\/g, "/");
    const idx = norm.lastIndexOf("/");
    return idx >= 0 ? norm.slice(idx + 1) : norm;
  }

  function quoteDisplayArg(val) {
    const s = String(val == null ? "" : val);
    if (s === "") return '""';
    if (/[\s'"\\$]/.test(s)) return JSON.stringify(s);
    return s;
  }

  function formatDisplayCommand(command, argv) {
    const parts = [];
    if (command) parts.push(quoteDisplayArg(command));
    if (Array.isArray(argv)) {
      argv.forEach((a) => parts.push(quoteDisplayArg(a)));
    }
    return parts.length > 0 ? parts.join(" ") : "(无命令)";
  }

  function quoteYAMLString(val) {
    return JSON.stringify(String(val == null ? "" : val));
  }

  function formatActionYAMLPreview(spec) {
    if (!spec) return "";
    const lines = [
      "- id: " + spec.id,
      "  title: " + quoteYAMLString(spec.title || ""),
    ];
    if (spec.description) {
      lines.push("  description: " + quoteYAMLString(spec.description));
    }
    lines.push("  platform: " + (spec.platform || "any"));
    lines.push("  risk: " + (spec.risk || "high"));
    lines.push("  command: " + spec.command);
    if (Array.isArray(spec.fixed_args) && spec.fixed_args.length > 0) {
      lines.push("  fixed_args:");
      spec.fixed_args.forEach((arg) => {
        lines.push("    - " + quoteYAMLString(arg));
      });
    } else {
      lines.push("  fixed_args: []");
    }
    if (spec.working_dir) {
      lines.push("  working_dir: " + quoteYAMLString(spec.working_dir));
    }
    if (spec.timeout_seconds) {
      lines.push("  timeout_seconds: " + spec.timeout_seconds);
    }
    lines.push("  requires_helper: " + (spec.requires_helper ? "true" : "false"));
    return lines.join("\n");
  }

  async function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return;
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
  }

  // ---- Enrollment Page ----
  function initEnrollPage() {
    const root = document.getElementById("enroll-root");
    if (!root) return;
    const token = root.dataset.token;
    const btn = document.getElementById("btn-enroll");
    const labelInput = document.getElementById("device-label");
    const formSection = document.getElementById("enroll-form-section");
    const doneCard = document.getElementById("enroll-done-card");
    const doneDesc = document.getElementById("enroll-done-desc");
    const statePill = document.getElementById("enroll-state-pill");
    const stateText = document.getElementById("enroll-state-text");

    if (!window.PublicKeyCredential || !navigator.credentials) {
      showStatus("err", "当前浏览器不支持 WebAuthn / Passkey，请使用 Android Chrome 或系统浏览器通过 HTTPS 打开。");
      if (btn) btn.disabled = true;
      return;
    }

    btn.addEventListener("click", async () => {
      btn.disabled = true;
      showStatus("info", "正在调起本机系统凭证管理器与指纹验证...");
      try {
        const label = (labelInput && labelInput.value.trim()) || "My Phone";
        const opts = await postJSON("/api/enroll/" + encodeURIComponent(token) + "/begin", { label });
        const pk = opts.publicKey;
        pk.challenge = b64uToBuf(pk.challenge);
        pk.user.id = b64uToBuf(pk.user.id);
        if (Array.isArray(pk.excludeCredentials)) {
          pk.excludeCredentials = pk.excludeCredentials.map((c) => ({
            ...c,
            id: b64uToBuf(c.id),
          }));
        }

        const cred = await navigator.credentials.create({ publicKey: pk });
        if (!cred) {
          throw new Error("未返回 Passkey 凭证");
        }

        const payload = {
          id: cred.id,
          rawId: bufToB64u(cred.rawId),
          type: cred.type,
          response: {
            attestationObject: bufToB64u(cred.response.attestationObject),
            clientDataJSON: bufToB64u(cred.response.clientDataJSON),
          },
        };
        if (typeof cred.response.getTransports === "function") {
          payload.response.transports = cred.response.getTransports();
        }

        const done = await postJSON("/api/enroll/" + encodeURIComponent(token) + "/finish", payload);
        hideStatus();
        setHidden(formSection, true);
        setHidden(doneCard, false);
        if (doneDesc) {
          doneDesc.textContent =
            "设备「" + done.label + "」已完成 Passkey 注册（凭证前缀 " + done.credential_id_prefix + "）。";
        }
        if (statePill && stateText) {
          statePill.className = "state-pill state-completed";
          stateText.textContent = "已绑定";
        }
      } catch (err) {
        showStatus("err", "绑定失败：" + (err && err.message ? err.message : String(err)));
        btn.disabled = false;
      }
    });
  }

  // ---- Approval Page ----
  function initApprovePage() {
    const root = document.getElementById("approve-root");
    if (!root) return;
    const reqId = root.dataset.requestId;
    const viewToken = root.dataset.viewToken;
    const qs = "?t=" + encodeURIComponent(viewToken);

    const approveCard = document.getElementById("approve-card");
    const statePill = document.getElementById("state-pill");
    const statePillText = document.getElementById("state-pill-text");
    const decisionCard = document.getElementById("decision-card");
    const decisionIcon = document.getElementById("decision-icon");
    const decisionTitle = document.getElementById("decision-title");
    const decisionDesc = document.getElementById("decision-desc");
    const decisionStats = document.getElementById("decision-stats");
    const statExit = document.getElementById("stat-exit");
    const statDuration = document.getElementById("stat-duration");
    const statApprover = document.getElementById("stat-approver");
    const receiptWrap = document.getElementById("receipt-wrap");
    const receiptCredPrefix = document.getElementById("receipt-cred-prefix");
    const receiptOutput = document.getElementById("receipt-output");
    const closeCue = document.getElementById("close-cue");
    const detailsDivider = document.getElementById("details-divider");

    const countdownSection = document.getElementById("countdown-section");
    const actionsSection = document.getElementById("actions-section");
    const btnApprove = document.getElementById("btn-approve");
    const btnDeny = document.getElementById("btn-deny");
    const progressBar = document.getElementById("progress-bar");
    const countdownLabel = document.getElementById("countdown-label");

    const artifactsContainer = document.getElementById("artifacts-container");

    // File Content Viewer Modal
    const fileModal = document.getElementById("file-modal");
    const fileModalName = document.getElementById("file-modal-name");
    const fileModalPath = document.getElementById("file-modal-path");
    const fileModalSha = document.getElementById("file-modal-sha");
    const fileModalTrunc = document.getElementById("file-modal-truncated");
    const fileModalBody = document.getElementById("file-modal-body");
    const fileModalCopy = document.getElementById("file-modal-copy");
    const fileModalClose = document.getElementById("file-modal-close");

    // UAC Screenshot Lightbox
    const lightbox = document.getElementById("lightbox");
    const lightboxImg = document.getElementById("lightbox-img");
    const lightboxClose = document.getElementById("lightbox-close");

    let expiresAtMs = 0;
    let totalMs = 90000;
    let decided = false;
    let scrolledOnDecision = false;
    let countdownTimer = null;
    let pollTimer = null;
    let currentModalRawContent = "";
    const artifactCache = {};

    function setButtonsDisabled(disabled) {
      if (btnApprove) btnApprove.disabled = disabled;
      if (btnDeny) btnDeny.disabled = disabled;
    }

    function stopCountdown() {
      if (countdownTimer) {
        clearInterval(countdownTimer);
        countdownTimer = null;
      }
    }

    function stopPolling() {
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
    }

    function setHeaderState(cls, label) {
      if (!statePill || !statePillText) return;
      statePill.className = "state-pill " + cls;
      statePillText.textContent = label;
    }

    function openLightbox(src) {
      if (!lightbox || !lightboxImg) return;
      lightboxImg.src = src;
      setHidden(lightbox, false);
    }

    function closeLightbox() {
      setHidden(lightbox, true);
    }

    function closeFileModal() {
      setHidden(fileModal, true);
    }

    function renderCodeLines(text) {
      const table = document.createElement("table");
      table.className = "code-table";
      const tbody = document.createElement("tbody");
      const normalized = String(text == null ? "" : text).replace(/\r\n/g, "\n");
      const lines = normalized.split("\n");
      lines.forEach((line, idx) => {
        const tr = document.createElement("tr");
        const tdNum = document.createElement("td");
        tdNum.className = "ln";
        tdNum.textContent = String(idx + 1);
        const tdCode = document.createElement("td");
        tdCode.className = "lc";
        tdCode.textContent = line;
        tr.appendChild(tdNum);
        tr.appendChild(tdCode);
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      return table;
    }

    async function openArtifactViewer(index) {
      if (!fileModal || !fileModalBody) return;
      setHidden(fileModal, false);
      setHidden(fileModalTrunc, true);
      currentModalRawContent = "";
      if (fileModalCopy) fileModalCopy.textContent = "复制内容";
      if (fileModalName) fileModalName.textContent = "加载中...";
      if (fileModalPath) fileModalPath.textContent = "";
      if (fileModalSha) fileModalSha.textContent = "";
      fileModalBody.textContent = "";
      const loading = document.createElement("div");
      loading.className = "file-modal-loading";
      loading.textContent = "正在读取已签名锁定快照...";
      fileModalBody.appendChild(loading);

      try {
        let art = artifactCache[index];
        if (!art) {
          const res = await fetch(
            "/api/approve/" + encodeURIComponent(reqId) + "/artifact/" + encodeURIComponent(String(index)) + qs,
            { cache: "no-store" }
          );
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            throw new Error(data.error || "加载文件内容失败 (" + res.status + ")");
          }
          art = data;
          artifactCache[index] = art;
        }
        if (fileModalName) fileModalName.textContent = baseName(art.path);
        if (fileModalPath) {
          let metaLine = art.path + "  (" + formatBytes(art.size_bytes);
          if (art.mode) metaLine += ", 权限 " + art.mode;
          metaLine += ")";
          if (art.resolved_path && art.resolved_path !== art.path) {
            metaLine += " -> " + art.resolved_path;
          }
          fileModalPath.textContent = metaLine;
        }
        if (fileModalSha) fileModalSha.textContent = "SHA-256: " + (art.sha256 || "");
        setHidden(fileModalTrunc, !art.truncated);
        currentModalRawContent = art.content || "";
        fileModalBody.textContent = "";
        fileModalBody.appendChild(renderCodeLines(currentModalRawContent));
      } catch (err) {
        fileModalBody.textContent = "";
        const errDiv = document.createElement("div");
        errDiv.className = "file-modal-loading";
        errDiv.textContent = "加载失败：" + (err && err.message ? err.message : String(err));
        fileModalBody.appendChild(errDiv);
      }
    }

    if (fileModalClose) {
      fileModalClose.addEventListener("click", closeFileModal);
    }
    if (fileModal) {
      fileModal.addEventListener("click", (e) => {
        if (e.target === fileModal) closeFileModal();
      });
    }
    if (fileModalCopy) {
      fileModalCopy.addEventListener("click", async () => {
        try {
          await copyText(currentModalRawContent);
          fileModalCopy.textContent = "已复制";
          setTimeout(() => {
            if (fileModalCopy) fileModalCopy.textContent = "复制内容";
          }, 1500);
        } catch (_) {
          fileModalCopy.textContent = "复制失败";
        }
      });
    }

    if (artifactsContainer) {
      artifactsContainer.addEventListener("click", (e) => {
        const btn = e.target && e.target.closest ? e.target.closest(".btn-view-artifact") : null;
        if (!btn) return;
        const idx = parseInt(btn.dataset.artifactIndex, 10);
        if (!isNaN(idx)) {
          openArtifactViewer(idx);
        }
      });
    }

    if (lightboxClose) {
      lightboxClose.addEventListener("click", closeLightbox);
    }
    if (lightbox) {
      lightbox.addEventListener("click", (e) => {
        if (e.target === lightbox) closeLightbox();
      });
    }
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeLightbox();
        closeFileModal();
      }
    });

    function buildReceiptText(result) {
      if (!result) return "";
      const sections = [];
      if (result.stdout) {
        sections.push(result.stderr || result.error ? "[stdout]\n" + result.stdout : result.stdout);
      }
      if (result.stderr) {
        sections.push("[stderr]\n" + result.stderr);
      }
      if (result.error) {
        sections.push("[error]\n" + result.error);
      }
      if (sections.length === 0) {
        return "(命令未产生标准输出)";
      }
      return sections.join("\n\n").trim();
    }

    function renderDecision(data) {
      if (!data || data.status === "pending") return;

      decided = true;
      stopCountdown();
      setButtonsDisabled(true);
      hideStatus();

      setHidden(countdownSection, true);
      setHidden(actionsSection, true);
      setHidden(decisionCard, false);
      setHidden(detailsDivider, false);
      if (approveCard) approveCard.classList.add("is-decided");

      const status = data.status;
      const approver = data.approved_by || "Passkey";
      const res = data.result || null;

      if (status === "approved" || status === "executing") {
        setHeaderState("state-executing", "执行中");
        decisionCard.className = "decision-card decision-executing";
        decisionIcon.innerHTML = ICONS.spinner;
        decisionTitle.textContent = "指纹验证通过 · 正在校验并执行";
        decisionDesc.textContent = "审批设备：" + approver + "，正在校验文件完整性并执行，请稍候...";
        setHidden(decisionStats, true);
        setHidden(receiptWrap, true);
        setHidden(closeCue, true);
      } else if (status === "completed") {
        setHeaderState("state-completed", "已完成");
        decisionCard.className = "decision-card decision-completed";
        decisionIcon.innerHTML = ICONS.check;
        decisionTitle.textContent = "已批准并执行完成";
        decisionDesc.textContent = "由「" + approver + "」通过本机指纹单次签名批准。";
        setHidden(decisionStats, false);
        if (statExit) {
          statExit.textContent = String(res ? res.exit_code : 0);
          statExit.className = "stat-val ok";
        }
        if (statDuration) {
          statDuration.textContent = formatDuration(res ? res.duration_ms : 0);
        }
        if (statApprover) {
          statApprover.textContent = approver;
          statApprover.title = approver;
        }
        if (res && receiptOutput) {
          setHidden(receiptWrap, false);
          receiptOutput.textContent = buildReceiptText(res);
          if (receiptCredPrefix) {
            receiptCredPrefix.textContent = data.credential_id_prefix ? "KEY " + data.credential_id_prefix : "";
          }
        } else {
          setHidden(receiptWrap, true);
        }
        if (closeCue) {
          closeCue.textContent = "操作已完成，可关闭此页面";
          setHidden(closeCue, false);
        }
      } else if (status === "failed") {
        const isTamper = res && res.error && String(res.error).indexOf("tamper_detected") !== -1;
        setHeaderState("state-failed", isTamper ? "已拦截篡改" : "执行失败");
        decisionCard.className = "decision-card decision-failed";
        decisionIcon.innerHTML = ICONS.alert;
        decisionTitle.textContent = isTamper ? "检测到文件篡改 · 已中止执行" : "已批准但执行失败";
        decisionDesc.textContent = (res && res.error) ? res.error : "命令返回非零退出码。";
        setHidden(decisionStats, false);
        if (statExit) {
          statExit.textContent = res != null ? String(res.exit_code) : "1";
          statExit.className = "stat-val err";
        }
        if (statDuration) {
          statDuration.textContent = formatDuration(res ? res.duration_ms : 0);
        }
        if (statApprover) {
          statApprover.textContent = approver;
          statApprover.title = approver;
        }
        if (res && receiptOutput) {
          setHidden(receiptWrap, false);
          receiptOutput.textContent = buildReceiptText(res);
          if (receiptCredPrefix) {
            receiptCredPrefix.textContent = data.credential_id_prefix ? "KEY " + data.credential_id_prefix : "";
          }
        } else {
          setHidden(receiptWrap, true);
        }
        if (closeCue) {
          closeCue.textContent = isTamper ? "防篡改校验已阻止执行，可关闭此页面" : "操作已完成，可关闭此页面";
          setHidden(closeCue, false);
        }
      } else if (status === "denied") {
        setHeaderState("state-denied", "已拒绝");
        decisionCard.className = "decision-card decision-denied";
        decisionIcon.innerHTML = ICONS.cross;
        decisionTitle.textContent = "已拒绝此请求";
        decisionDesc.textContent = data.deny_reason
          ? "拒绝原因：" + data.deny_reason
          : "已按机主指示拒绝，未执行任何操作。";
        setHidden(decisionStats, true);
        setHidden(receiptWrap, true);
        if (closeCue) {
          closeCue.textContent = "操作已完成，未执行任何命令，可关闭此页面";
          setHidden(closeCue, false);
        }
      } else if (status === "expired") {
        setHeaderState("state-expired", "已过期");
        decisionCard.className = "decision-card decision-expired";
        decisionIcon.innerHTML = ICONS.clock;
        decisionTitle.textContent = "审批请求已过期";
        decisionDesc.textContent = "超过单次审批有效时间，系统已自动失效，未执行任何操作。";
        setHidden(decisionStats, true);
        setHidden(receiptWrap, true);
        if (closeCue) {
          closeCue.textContent = "操作已完成，可关闭此页面";
          setHidden(closeCue, false);
        }
      }

      if (!scrolledOnDecision) {
        scrolledOnDecision = true;
        try {
          window.scrollTo({ top: 0, behavior: "smooth" });
        } catch (_) {
          window.scrollTo(0, 0);
        }
      }
    }

    function renderArtifacts(list) {
      if (!artifactsContainer) return;
      artifactsContainer.textContent = "";
      if (!Array.isArray(list) || list.length === 0) {
        const tag = document.createElement("div");
        tag.className = "no-artifact-tag";
        tag.textContent = "无外部脚本/文件载体（纯系统命令）";
        artifactsContainer.appendChild(tag);
        return;
      }
      list.forEach((art, idx) => {
        const card = document.createElement("div");
        card.className = "artifact-card";

        const head = document.createElement("div");
        head.className = "artifact-head";
        const nameEl = document.createElement("div");
        nameEl.className = "artifact-name";
        nameEl.textContent = baseName(art.path);
        const lock = document.createElement("span");
        lock.className = "artifact-lock-badge";
        lock.textContent = "已锁定防篡改";
        head.appendChild(nameEl);
        head.appendChild(lock);
        card.appendChild(head);

        const pathEl = document.createElement("div");
        pathEl.className = "artifact-path";
        pathEl.textContent = art.path || "";
        card.appendChild(pathEl);

        if (art.resolved_path && art.resolved_path !== art.path) {
          const resEl = document.createElement("div");
          resEl.className = "artifact-resolved";
          resEl.textContent = "真实路径: " + art.resolved_path;
          card.appendChild(resEl);
        }

        const meta = document.createElement("div");
        meta.className = "artifact-meta";
        const sz = document.createElement("span");
        sz.textContent = formatBytes(art.size_bytes);
        meta.appendChild(sz);
        if (art.mode) {
          const md = document.createElement("span");
          md.textContent = "权限 " + art.mode;
          meta.appendChild(md);
        }
        const sha = document.createElement("span");
        sha.className = "artifact-sha";
        sha.title = art.sha256 || "";
        sha.textContent = "SHA-256: " + shortSHA(art.sha256);
        meta.appendChild(sha);
        card.appendChild(meta);

        if (art.signature_info) {
          const sig = document.createElement("div");
          sig.className = "artifact-sig";
          sig.textContent = "签名信息: " + art.signature_info;
          card.appendChild(sig);
        }

        if (art.is_text) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn-view-artifact";
          btn.dataset.artifactIndex = String(idx);
          btn.textContent = art.truncated ? "查看完整文件内容（前 256 KiB 预览）" : "查看完整文件内容";
          card.appendChild(btn);
        } else {
          const note = document.createElement("div");
          note.className = "artifact-binary-note";
          note.textContent = "二进制 / 安装包载体（仅校验全量 SHA-256）";
          card.appendChild(note);
        }

        artifactsContainer.appendChild(card);
      });
    }

    async function fetchDetails() {
      const res = await fetch("/api/approve/" + encodeURIComponent(reqId) + qs, { cache: "no-store" });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || "加载请求失败 (" + res.status + ")");
      }
      return data;
    }

    function populate(data) {
      const p = data.payload || {};
      const hostParts = [];
      if (p.host) hostParts.push(p.host);
      if (p.os) hostParts.push(p.os);
      const hostBadge = document.getElementById("host-badge");
      if (hostBadge) hostBadge.textContent = hostParts.join(" · ") || "host";

      const risk = (p.risk || "high").toLowerCase();
      const riskEl = document.getElementById("risk-badge");
      const riskText = document.getElementById("risk-text");
      if (riskEl) riskEl.className = "badge badge-risk-" + risk;
      if (riskText) riskText.textContent = formatRiskLabel(risk);

      const elevated = Boolean(p.elevated || p.kind === "uac");
      const elevEl = document.getElementById("elevated-badge");
      const elevText = document.getElementById("elevated-text");
      if (elevEl) setHidden(elevEl, !elevated);
      if (elevText) {
        if (p.kind === "uac") {
          elevText.textContent = "UAC 提权";
        } else if (p.os === "windows") {
          elevText.textContent = "SYSTEM";
        } else {
          elevText.textContent = "root";
        }
      }

      const kindEl = document.getElementById("kind-badge");
      if (kindEl) kindEl.textContent = formatKindLabel(p.kind);

      const actionIdEl = document.getElementById("action-id");
      if (actionIdEl) {
        actionIdEl.textContent = p.action_id || "";
        setHidden(actionIdEl, !p.action_id);
      }

      const summaryText = (p.summary || p.title || p.action_id || "Privileged Action").trim();
      const titleEl = document.getElementById("action-title");
      if (titleEl) titleEl.textContent = summaryText;

      const subEl = document.getElementById("action-subtitle");
      if (subEl) {
        const subText = (p.title || "").trim();
        subEl.textContent = subText;
        setHidden(subEl, !subText || subText === summaryText);
      }

      const reasonEl = document.getElementById("reason-box");
      if (reasonEl) reasonEl.textContent = p.reason || "(未提供原因)";

      const hashEl = document.getElementById("payload-hash");
      if (hashEl) hashEl.textContent = "Payload SHA-256: " + (data.payload_sha256 || "");

      const cmdEl = document.getElementById("command-box");
      const cmdBinEl = document.getElementById("cmd-binary-val");
      const cmdArgvEl = document.getElementById("cmd-argv-list");
      const workdirSection = document.getElementById("workdir-section");
      const workdirBox = document.getElementById("workdir-box");
      const ruleSection = document.getElementById("rule-section");
      const ruleGrid = document.getElementById("rule-grid");
      const yamlPreview = document.getElementById("yaml-preview");
      const btnApproveLabel = document.getElementById("btn-approve-label");

      setHidden(workdirSection, true);
      setHidden(ruleSection, true);

      let binary = p.command || "";
      let argv = Array.isArray(p.argv) ? p.argv : [];

      if (p.kind === "uac") {
        let uacDesc = "Windows UAC · 发送确认快捷键 Alt+Y";
        if (p.uac_mode === "click" && p.uac_x != null && p.uac_y != null) {
          uacDesc = "Windows UAC · 点击安全桌面坐标 (" + Number(p.uac_x).toFixed(3) + ", " + Number(p.uac_y).toFixed(3) + ")";
        }
        binary = uacDesc;
        let fullDesc = uacDesc;
        if (data.desktop_name) {
          fullDesc += "\nActive Desktop: " + data.desktop_name;
        }
        if (cmdEl) cmdEl.textContent = fullDesc;
      } else if (p.kind === "add_action") {
        const spec = p.proposed_action || {};
        binary = spec.command || p.command || "";
        argv = Array.isArray(spec.fixed_args) ? spec.fixed_args : argv;
        if (cmdEl) cmdEl.textContent = formatDisplayCommand(binary, argv);
        if (ruleGrid) {
          ruleGrid.textContent = "";
          const chips = [
            { label: "规则 ID", val: spec.id || "-", cls: "" },
            { label: "执行权限", val: spec.requires_helper ? "root / SYSTEM" : "普通用户", cls: spec.requires_helper ? "priv-root" : "priv-user" },
            { label: "适用平台", val: spec.platform || "any", cls: "" },
            { label: "风险级别", val: (spec.risk || "high").toUpperCase(), cls: "" },
          ];
          chips.forEach((c) => {
            const box = document.createElement("div");
            box.className = "rule-chip";
            const lbl = document.createElement("div");
            lbl.className = "rule-chip-label";
            lbl.textContent = c.label;
            const val = document.createElement("div");
            val.className = "rule-chip-val" + (c.cls ? " " + c.cls : "");
            val.textContent = c.val;
            val.title = c.val;
            box.appendChild(lbl);
            box.appendChild(val);
            ruleGrid.appendChild(box);
          });
        }
        if (yamlPreview) yamlPreview.textContent = formatActionYAMLPreview(spec);
        setHidden(ruleSection, false);
        if (btnApproveLabel) btnApproveLabel.textContent = "指纹批准新增规则";
      } else {
        if (cmdEl) cmdEl.textContent = formatDisplayCommand(binary, argv);
        if (btnApproveLabel) {
          if (p.kind === "adhoc") {
            btnApproveLabel.textContent = elevated ? "指纹批准提权执行（仅本次）" : "指纹批准执行（仅本次）";
          } else {
            btnApproveLabel.textContent = "指纹批准（仅本次）";
          }
        }
      }

      if (cmdBinEl) cmdBinEl.textContent = binary || "(未指定)";
      if (cmdArgvEl) {
        cmdArgvEl.textContent = "";
        if (argv.length > 0) {
          argv.forEach((arg, idx) => {
            const row = document.createElement("div");
            row.className = "cmd-arg-item";
            const idxEl = document.createElement("span");
            idxEl.className = "cmd-arg-idx";
            idxEl.textContent = "[" + idx + "]";
            const valEl = document.createElement("code");
            valEl.className = "cmd-arg-val";
            valEl.textContent = arg;
            row.appendChild(idxEl);
            row.appendChild(valEl);
            cmdArgvEl.appendChild(row);
          });
        } else {
          const empty = document.createElement("span");
          empty.className = "cmd-arg-empty";
          empty.textContent = "无额外参数";
          cmdArgvEl.appendChild(empty);
        }
      }

      if (p.working_dir && workdirBox) {
        workdirBox.textContent = p.working_dir;
        setHidden(workdirSection, false);
      }

      renderArtifacts(data.artifacts || []);

      if (data.has_screenshot) {
        const sw = document.getElementById("screenshot-section");
        const img = document.getElementById("uac-screenshot");
        const trigger = document.getElementById("screenshot-trigger");
        const desktopLabel = document.getElementById("desktop-label");
        if (desktopLabel && data.desktop_name) {
          desktopLabel.textContent = "桌面：" + data.desktop_name;
        }
        if (sw && img) {
          setHidden(sw, false);
          const shotURL = "/api/approve/" + encodeURIComponent(reqId) + "/screenshot" + qs;
          img.src = shotURL;
          if (trigger) {
            trigger.onclick = () => openLightbox(shotURL);
          }
        }
      }

      if (data.created_at && data.expires_at) {
        const created = Date.parse(data.created_at);
        expiresAtMs = Date.parse(data.expires_at);
        totalMs = Math.max(1000, expiresAtMs - created);
      }

      if (data.status && data.status !== "pending") {
        renderDecision(data);
      }
    }

    function tickCountdown() {
      if (!expiresAtMs || decided) {
        stopCountdown();
        return;
      }
      const remain = Math.max(0, expiresAtMs - Date.now());
      const pct = Math.max(0, Math.min(100, (remain / totalMs) * 100));
      const isWarn = remain < 15000;
      if (progressBar) {
        progressBar.style.width = pct.toFixed(1) + "%";
        progressBar.className = isWarn ? "progress-bar warn" : "progress-bar";
      }
      if (countdownLabel) {
        countdownLabel.textContent = remain > 0 ? "剩余 " + Math.ceil(remain / 1000) + " 秒" : "已过期";
        countdownLabel.className = isWarn ? "countdown-val warn" : "countdown-val";
      }
      if (remain <= 0) {
        renderDecision({ status: "expired" });
      }
    }

    function startPollingExecution() {
      stopPolling();
      pollTimer = setInterval(async () => {
        try {
          const data = await fetchDetails();
          renderDecision(data);
          if (["completed", "failed", "denied", "expired"].includes(data.status)) {
            stopPolling();
          }
        } catch (_) {
          // retry on next tick
        }
      }, 500);
    }

    btnApprove.addEventListener("click", async () => {
      if (!window.PublicKeyCredential || !navigator.credentials) {
        showStatus("err", "当前浏览器不支持 WebAuthn 指纹验证。");
        return;
      }
      setButtonsDisabled(true);
      showStatus("info", "请验证手机指纹 / 锁屏生物识别...");
      try {
        const opts = await postJSON("/api/approve/" + encodeURIComponent(reqId) + "/begin" + qs, {});
        const pk = opts.publicKey;
        pk.challenge = b64uToBuf(pk.challenge);
        if (Array.isArray(pk.allowCredentials)) {
          pk.allowCredentials = pk.allowCredentials.map((c) => ({
            ...c,
            id: b64uToBuf(c.id),
          }));
        }

        const assertion = await navigator.credentials.get({ publicKey: pk });
        if (!assertion) {
          throw new Error("未完成指纹验证");
        }
        const payload = {
          id: assertion.id,
          rawId: bufToB64u(assertion.rawId),
          type: assertion.type,
          response: {
            authenticatorData: bufToB64u(assertion.response.authenticatorData),
            clientDataJSON: bufToB64u(assertion.response.clientDataJSON),
            signature: bufToB64u(assertion.response.signature),
            userHandle: assertion.response.userHandle ? bufToB64u(assertion.response.userHandle) : "",
          },
        };
        const updated = await postJSON("/api/approve/" + encodeURIComponent(reqId) + "/finish" + qs, payload);
        renderDecision(updated);
        if (updated.status === "approved" || updated.status === "executing") {
          startPollingExecution();
        }
      } catch (err) {
        showStatus("err", "审批失败：" + (err && err.message ? err.message : String(err)));
        if (!decided) setButtonsDisabled(false);
      }
    });

    btnDeny.addEventListener("click", async () => {
      setButtonsDisabled(true);
      try {
        const updated = await postJSON("/api/approve/" + encodeURIComponent(reqId) + "/deny" + qs, {
          reason: "Denied by owner on mobile",
        });
        renderDecision(updated);
      } catch (err) {
        showStatus("err", "拒绝操作失败：" + (err && err.message ? err.message : String(err)));
        if (!decided) setButtonsDisabled(false);
      }
    });

    fetchDetails()
      .then((data) => {
        populate(data);
        if (!decided) {
          tickCountdown();
          countdownTimer = setInterval(tickCountdown, 500);
        }
        if (data.status === "approved" || data.status === "executing") {
          startPollingExecution();
        }
      })
      .catch((err) => {
        stopCountdown();
        setButtonsDisabled(true);
        setHidden(countdownSection, true);
        setHidden(actionsSection, true);
        showStatus("err", err.message || String(err));
      });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initEnrollPage();
    initApprovePage();
  });
})();
