/**
 * Corporate DLP Guardian - Isolated World Bridge
 * Relays policy/identity/incident messages between MAIN-world content.js and background.js.
 */

(function () {
  'use strict';

  let latestExemptions = [];
  let latestIdentity = { hostname: '', username: '' };

  function pushPolicyToPage(exemptions, identity) {
    if (Array.isArray(exemptions)) latestExemptions = exemptions;
    if (identity && typeof identity === 'object') latestIdentity = identity;

    window.postMessage(
      {
        source: 'dlp-extension-bridge',
        type: 'DLP_POLICY_UPDATE',
        exemptions: latestExemptions,
        identity: latestIdentity
      },
      '*'
    );
  }

  // Push initial policy + identity on load
  chrome.runtime.sendMessage({ type: 'DLP_GET_POLICY' }, (resp) => {
    if (chrome.runtime.lastError) return;
    if (resp) {
      pushPolicyToPage(resp.exemptions || [], resp.identity || {});
    }
  });

  // Listen for storage updates from background sync
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && (changes.dlpExemptions || changes.dlpIdentity)) {
      pushPolicyToPage(
        changes.dlpExemptions ? changes.dlpExemptions.newValue || [] : latestExemptions,
        changes.dlpIdentity ? changes.dlpIdentity.newValue || {} : latestIdentity
      );
    }
  });

  // Relay messages from MAIN world -> background.js
  window.addEventListener('message', (event) => {
    if (event.source !== window || !event.data || event.data.source !== 'dlp-main-world') {
      return;
    }

    if (event.data.type === 'DLP_REPORT_INCIDENT' || event.data.type === 'DLP_CONSUME_PASS') {
      chrome.runtime.sendMessage({
        type: event.data.type,
        payload: event.data.payload
      });
    } else if (event.data.type === 'DLP_REQUEST_POLICY') {
      chrome.runtime.sendMessage({ type: 'DLP_GET_POLICY' }, (resp) => {
        if (chrome.runtime.lastError) return;
        if (resp) {
          pushPolicyToPage(resp.exemptions || [], resp.identity || {});
        }
      });
    }
  });
})();
