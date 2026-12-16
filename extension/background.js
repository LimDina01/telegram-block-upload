/**
 * Corporate DLP Guardian - MV3 Background Service Worker
 * - Resolves real PC hostname & Windows username from local RuntimeBrokerHost (127.0.0.1:47291/identity)
 * - Syncs JIT Upload Passes from Central Server (192.168.11.17) every 3s
 * - Reports blocked web uploads & consumed passes
 */

const DEFAULT_SERVER_URL = "http://192.168.11.17";
const LOCAL_AGENT_IDENTITY_URL = "http://127.0.0.1:47291/identity";
const POLICY_SYNC_INTERVAL_MS = 3000;

let cachedExemptions = [];
let cachedIdentity = { hostname: "", username: "" };
let serverUrl = DEFAULT_SERVER_URL;

async function loadConfig() {
  try {
    const data = await chrome.storage.local.get(["dlpServerUrl"]);
    if (data && data.dlpServerUrl) {
      serverUrl = data.dlpServerUrl.replace(/\/+$/, "");
    }
  } catch (e) {
    // Ignore storage errors
  }
}

async function resolveIdentity() {
  try {
    const resp = await fetch(LOCAL_AGENT_IDENTITY_URL, {
      method: "GET",
      cache: "no-store"
    });
    if (resp.ok) {
      const idData = await resp.json();
      if (idData && idData.hostname) {
        const changed =
          cachedIdentity.hostname !== idData.hostname ||
          cachedIdentity.username !== (idData.username || "");
        cachedIdentity = {
          hostname: idData.hostname,
          username: idData.username || ""
        };
        if (changed) {
          await chrome.storage.local.set({ dlpIdentity: cachedIdentity });
        }
      }
    }
  } catch (e) {
    // Local desktop agent not running or unreachable; fallback to page hostname
  }
}

async function syncPolicy() {
  await loadConfig();
  await resolveIdentity();
  try {
    const resp = await fetch(`${serverUrl}/api/policy?host=*&user=*`, {
      method: "GET",
      cache: "no-store"
    });
    if (!resp.ok) return;
    const data = await resp.json();
    if (data && Array.isArray(data.exemptions)) {
      cachedExemptions = data.exemptions;
      await chrome.storage.local.set({
        dlpExemptions: cachedExemptions,
        dlpIdentity: cachedIdentity
      });
    }
  } catch (e) {
    // Server unreachable; keep cached exemptions
  }
}

async function postReport(payload) {
  await loadConfig();
  try {
    await fetch(`${serverUrl}/api/report`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
  } catch (e) {
    // Server offline
  }
}

chrome.runtime.onInstalled.addListener(() => {
  syncPolicy();
});

chrome.runtime.onStartup.addListener(() => {
  syncPolicy();
});

setInterval(syncPolicy, POLICY_SYNC_INTERVAL_MS);
syncPolicy();

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || !msg.type) return;

  if (msg.type === "DLP_GET_POLICY") {
    syncPolicy().finally(() => {
      sendResponse({ exemptions: cachedExemptions, identity: cachedIdentity });
    });
    return true;
  }

  if (msg.type === "DLP_REPORT_INCIDENT") {
    postReport(msg.payload).finally(() => sendResponse({ ok: true }));
    return true;
  }

  if (msg.type === "DLP_CONSUME_PASS") {
    const passId = msg.payload && msg.payload.pass_id;
    cachedExemptions = cachedExemptions.filter((ex) => ex.id !== passId);
    postReport(msg.payload).finally(() => {
      syncPolicy();
      sendResponse({ ok: true });
    });
    return true;
  }
});
