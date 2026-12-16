/**
 * Corporate DLP Guardian - Deep Main-World Interceptor
 * Intercepts Telegram Web & web uploads: dynamic file inputs, Drag & Drop,
 * Clipboard Paste, FileReader/Blob reads, and fetch/XHR FormData uploads.
 * Blocks both disallowed extensions and disguised binary payloads (magic bytes)
 * before upload, and syncs incidents + 1-Time JIT Passes with the DLP Server.
 */

(function () {
  'use strict';

  console.log('[Corporate DLP] Deep Main-World DLP Guardian v2 active.');

  let activeExemptions = [];
  let currentIdentity = { hostname: '', username: '' };
  const verifiedCleanFiles = new WeakSet();
  const blockedFiles = new WeakSet();

  // --- Policy & Incident Bridge ---
  window.addEventListener('message', (event) => {
    if (event.source !== window || !event.data || event.data.source !== 'dlp-extension-bridge') {
      return;
    }
    if (event.data.type === 'DLP_POLICY_UPDATE') {
      activeExemptions = Array.isArray(event.data.exemptions) ? event.data.exemptions : [];
      if (event.data.identity && typeof event.data.identity === 'object') {
        currentIdentity = event.data.identity;
      }
    }
  });

  function requestPolicyRefresh() {
    window.postMessage({ source: 'dlp-main-world', type: 'DLP_REQUEST_POLICY' }, '*');
  }
  requestPolicyRefresh();

  function getEffectiveHost() {
    return currentIdentity.hostname || window.location.hostname || 'Browser';
  }

  function getEffectiveUser() {
    return currentIdentity.username || 'browser-user';
  }

  function findActivePass(fileName) {
    if (!fileName || !activeExemptions.length) return null;
    const lower = fileName.toLowerCase();
    const myHost = (currentIdentity.hostname || '').toLowerCase();
    const pageHost = (window.location.hostname || '').toLowerCase();

    for (const ex of activeExemptions) {
      const exHost = (ex.hostname || '*').toLowerCase();
      const hostMatch =
        exHost === '*' ||
        (myHost && (exHost === myHost || myHost.includes(exHost) || exHost.includes(myHost))) ||
        (pageHost && (exHost === pageHost || pageHost.includes(exHost)));
      if (!hostMatch) continue;

      const target = (ex.target_file || '').toLowerCase();
      if (target === '*' || target === lower) {
        return ex;
      }
    }
    return null;
  }

  function consumePass(pass, file) {
    if (!pass) return;
    activeExemptions = activeExemptions.filter((ex) => ex.id !== pass.id);
    window.postMessage(
      {
        source: 'dlp-main-world',
        type: 'DLP_CONSUME_PASS',
        payload: {
          event: 'EXEMPTION_PASS_CONSUMED',
          pass_id: pass.id,
          host: getEffectiveHost(),
          user: getEffectiveUser(),
          process: 'Browser (' + (window.location.hostname || 'web') + ')',
          pid: 0,
          file_path: window.location.origin + '/' + file.name,
          file_name: file.name,
          file_size_bytes: file.size || 0,
          reason: 'Uploaded using 1-Time JIT Pass #' + pass.id,
          action_taken: 'Permitted (1-Time Pass)'
        }
      },
      '*'
    );
  }

  function reportIncident(file, reason) {
    window.postMessage(
      {
        source: 'dlp-main-world',
        type: 'DLP_REPORT_INCIDENT',
        payload: {
          host: getEffectiveHost(),
          user: getEffectiveUser(),
          process: 'Browser (' + (window.location.hostname || 'web') + ')',
          pid: 0,
          file_path: window.location.origin + '/' + (file ? file.name : 'unknown'),
          file_name: file ? file.name : 'Unknown File',
          file_size_bytes: file ? file.size || 0 : 0,
          reason: reason,
          action_taken: 'Blocked (Browser)'
        }
      },
      '*'
    );
  }

  // --- Alert Overlay ---
  function escapeHtml(text) {
    const div = document.createElement('div');
    div.innerText = text;
    return div.innerHTML;
  }

  function showDLPAlert(fileName, reason) {
    const existing = document.getElementById('dlp-security-overlay');
    if (existing) existing.remove();

    const overlay = document.createElement('div');
    overlay.id = 'dlp-security-overlay';
    overlay.className = 'dlp-alert-overlay';

    overlay.innerHTML = `
      <div class="dlp-alert-card" role="dialog" aria-modal="true">
        <div class="dlp-alert-header">
          <svg class="dlp-alert-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path stroke-linecap="round" stroke-linejoin="round" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"/>
          </svg>
          <h2 class="dlp-alert-title">Corporate DLP: Upload Blocked</h2>
        </div>
        <div class="dlp-alert-body">
          <p class="dlp-alert-desc">
            Your file upload has been blocked by corporate security policy.
            Proprietary 3D assets, archives, and unapproved file types cannot be sent.
          </p>
          <div class="dlp-alert-details">
            <div class="dlp-alert-row">
              <span class="dlp-alert-label">File:</span>
              <span class="dlp-alert-value">${escapeHtml(fileName || 'Unknown File')}</span>
            </div>
            <div class="dlp-alert-row">
              <span class="dlp-alert-label">Violation:</span>
              <span class="dlp-alert-value">${escapeHtml(reason || 'Blocked format')}</span>
            </div>
            <div class="dlp-alert-row">
              <span class="dlp-alert-label">Timestamp:</span>
              <span class="dlp-alert-value">${new Date().toLocaleString()}</span>
            </div>
          </div>
        </div>
        <div class="dlp-alert-footer">
          <button class="dlp-alert-btn" id="dlp-dismiss-btn">Understood</button>
        </div>
      </div>
    `;

    (document.body || document.documentElement).appendChild(overlay);

    const dismissBtn = overlay.querySelector('#dlp-dismiss-btn');
    if (dismissBtn) {
      dismissBtn.focus();
      dismissBtn.addEventListener('click', () => overlay.remove());
    }
  }

  // --- Core File Inspection (Sync + Deep Magic Bytes) ---
  function checkExtensionSync(file) {
    if (!file) return null;
    return DLP_RULES.checkFilenamePolicy(file.name);
  }

  async function verifyFileDeep(file) {
    if (!file) return null;
    if (blockedFiles.has(file)) {
      return 'Previously flagged as a blocked or disguised file.';
    }
    if (verifiedCleanFiles.has(file)) {
      return null;
    }

    let violation = checkExtensionSync(file);
    if (!violation && typeof file.slice === 'function') {
      try {
        const buf = await file.slice(0, 32).arrayBuffer();
        violation = DLP_RULES.inspectBinaryPayload(file.name, buf);
      } catch (e) {
        // If slice/arrayBuffer fails, fall back to extension check
      }
    }

    if (violation) {
      const pass = findActivePass(file.name);
      if (pass) {
        consumePass(pass, file);
        verifiedCleanFiles.add(file);
        return null;
      }
      blockedFiles.add(file);
      return violation;
    }

    verifiedCleanFiles.add(file);
    return null;
  }

  async function verifyFileList(files) {
    for (const file of files) {
      const violation = await verifyFileDeep(file);
      if (violation) {
        return { file, violation };
      }
    }
    return null;
  }

  function allFilesVerified(files) {
    for (let i = 0; i < files.length; i++) {
      if (!verifiedCleanFiles.has(files[i])) return false;
    }
    return files.length > 0;
  }

  // --- 1. File Input Interception (Hold until magic bytes verified) ---
  function handleFileInputEvent(input, event) {
    if (!input || !input.files || input.files.length === 0) return true;
    if (event && event._dlpVerified) return true;
    if (allFilesVerified(input.files)) return true;

    const files = Array.from(input.files);

    // Synchronous extension check first
    for (const file of files) {
      const extViolation = checkExtensionSync(file);
      if (extViolation) {
        const pass = findActivePass(file.name);
        if (!pass) {
          blockedFiles.add(file);
          input.value = '';
          if (event) {
            event.preventDefault();
            event.stopPropagation();
            event.stopImmediatePropagation();
          }
          showDLPAlert(file.name, extViolation);
          reportIncident(file, extViolation);
          return false;
        }
      }
    }

    // Pause event synchronously while inspecting magic bytes, then re-dispatch if clean
    if (event) {
      event.preventDefault();
      event.stopPropagation();
      event.stopImmediatePropagation();
    }

    verifyFileList(files).then((bad) => {
      if (bad) {
        input.value = '';
        showDLPAlert(bad.file.name, bad.violation);
        reportIncident(bad.file, bad.violation);
        return;
      }
      const replayEvent = new Event(event ? event.type : 'change', { bubbles: true, cancelable: true });
      replayEvent._dlpVerified = true;
      input.dispatchEvent(replayEvent);
    });

    return false;
  }

  function attachGuardianToInput(input) {
    if (!input || input._dlpProtected) return;
    input._dlpProtected = true;

    const fileHandler = function (e) {
      handleFileInputEvent(input, e);
    };

    input.addEventListener('change', fileHandler, true);
    input.addEventListener('input', fileHandler, true);

    let realOnChange = input.onchange;
    Object.defineProperty(input, 'onchange', {
      configurable: true,
      enumerable: true,
      get: function () {
        return realOnChange;
      },
      set: function (fn) {
        realOnChange = function (e) {
          if (!handleFileInputEvent(input, e)) {
            return false;
          }
          if (typeof fn === 'function') {
            return fn.apply(this, arguments);
          }
        };
      }
    });
  }

  const originalClick = HTMLInputElement.prototype.click;
  HTMLInputElement.prototype.click = function () {
    if (this.type === 'file') {
      attachGuardianToInput(this);
    }
    return originalClick.apply(this, arguments);
  };

  function scanForFileInputs(root) {
    if (!root || !root.querySelectorAll) return;
    root.querySelectorAll('input[type="file"]').forEach(attachGuardianToInput);
  }

  const observer = new MutationObserver((mutations) => {
    for (const m of mutations) {
      for (const node of m.addedNodes) {
        if (node.nodeType === 1) {
          if (node.tagName === 'INPUT' && node.type === 'file') {
            attachGuardianToInput(node);
          } else {
            scanForFileInputs(node);
          }
        }
      }
    }
  });

  observer.observe(document.documentElement || document, {
    childList: true,
    subtree: true
  });
  scanForFileInputs(document);

  window.addEventListener(
    'change',
    (e) => {
      const el = (e.composedPath && e.composedPath()[0]) || e.target;
      if (el && el.tagName === 'INPUT' && el.type === 'file') {
        handleFileInputEvent(el, e);
      }
    },
    true
  );

  // --- 2. Drag & Drop Interception (Hold & re-dispatch if clean) ---
  window.addEventListener(
    'drop',
    (e) => {
      if (e._dlpVerified) return;
      const dt = e.dataTransfer;
      if (!dt || !dt.files || dt.files.length === 0) return;
      if (allFilesVerified(dt.files)) return;

      const files = Array.from(dt.files);
      const targetEl = (e.composedPath && e.composedPath()[0]) || e.target || document.body;

      // Cancel initial drop before Telegram/site reads it
      e.preventDefault();
      e.stopPropagation();
      e.stopImmediatePropagation();

      // Build a preserved DataTransfer for replay if clean
      const replayDt = new DataTransfer();
      for (const f of files) {
        replayDt.items.add(f);
      }

      verifyFileList(files).then((bad) => {
        if (bad) {
          showDLPAlert(bad.file.name, bad.violation);
          reportIncident(bad.file, bad.violation);
          return;
        }
        const replayDrop = new DragEvent('drop', {
          bubbles: true,
          cancelable: true,
          dataTransfer: replayDt,
          clientX: e.clientX,
          clientY: e.clientY
        });
        replayDrop._dlpVerified = true;
        targetEl.dispatchEvent(replayDrop);
      });
    },
    true
  );

  // --- 3. Clipboard Paste Interception + Blocked File Guard ---
  window.addEventListener(
    'paste',
    (e) => {
      const cd = e.clipboardData;
      if (!cd || !cd.files || cd.files.length === 0) return;

      const files = Array.from(cd.files);
      for (const file of files) {
        const extViolation = checkExtensionSync(file);
        if (extViolation && !findActivePass(file.name)) {
          blockedFiles.add(file);
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          showDLPAlert(file.name, extViolation);
          reportIncident(file, extViolation);
          return false;
        }
      }

      // Deep magic-byte check for pasted files; flag in blockedFiles if spoofed
      for (const file of files) {
        verifyFileDeep(file).then((violation) => {
          if (violation) {
            showDLPAlert(file.name, violation);
            reportIncident(file, violation);
          }
        });
      }
    },
    true
  );

  // --- 4. Guard FileReader & Network Uploads (fetch / XHR) ---
  const origReadAsArrayBuffer = FileReader.prototype.readAsArrayBuffer;
  FileReader.prototype.readAsArrayBuffer = function (blob) {
    if (blob && blockedFiles.has(blob)) {
      throw new DOMException('Blocked by Corporate DLP Policy', 'NotAllowedError');
    }
    return origReadAsArrayBuffer.apply(this, arguments);
  };

  const origFetch = window.fetch;
  window.fetch = async function (input, init) {
    if (init && init.body instanceof FormData) {
      for (const [, val] of init.body.entries()) {
        if (val instanceof File) {
          const violation = await verifyFileDeep(val);
          if (violation) {
            showDLPAlert(val.name, violation);
            reportIncident(val, violation);
            return Promise.reject(new Error('Corporate DLP: Upload blocked (' + violation + ')'));
          }
        }
      }
    } else if (init && init.body instanceof File) {
      const violation = await verifyFileDeep(init.body);
      if (violation) {
        showDLPAlert(init.body.name, violation);
        reportIncident(init.body, violation);
        return Promise.reject(new Error('Corporate DLP: Upload blocked (' + violation + ')'));
      }
    }
    return origFetch.apply(this, arguments);
  };

  const origXHRSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.send = function (body) {
    if (body instanceof FormData) {
      for (const [, val] of body.entries()) {
        if (val instanceof File && (blockedFiles.has(val) || (checkExtensionSync(val) && !findActivePass(val.name)))) {
          const reason = checkExtensionSync(val) || 'Blocked disguised payload';
          showDLPAlert(val.name, reason);
          reportIncident(val, reason);
          this.abort();
          return;
        }
      }
    } else if (body instanceof File && blockedFiles.has(body)) {
      const reason = 'Blocked disguised payload';
      showDLPAlert(body.name, reason);
      reportIncident(body, reason);
      this.abort();
      return;
    }
    return origXHRSend.apply(this, arguments);
  };
})();
