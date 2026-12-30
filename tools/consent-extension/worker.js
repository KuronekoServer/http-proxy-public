// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 KuronekoServer

const portal = new URL(chrome.runtime.getManifest().homepage_url);
const pending = new Set();

// Chromium does not display a rejected CONNECT's body. Check the configured
// portal before opening a tab. Never send the failed destination to it.
async function showConsent(tabId) {
  const tab = await chrome.tabs.get(tabId);
  if (!tab.active || tab.incognito) return;
  const reply = await fetch(portal, {
    cache: "no-store", credentials: "omit", redirect: "error",
    referrerPolicy: "no-referrer", signal: AbortSignal.timeout(5000),
  });
  if (reply.status !== 200 || !reply.headers.get("Content-Type")?.startsWith("text/html")) return;
  // Also works with kproxy 0.6.0, which has no separate status endpoint.
  if (!(await reply.text()).includes('<form method="post" action="/consent"')) return;
  const tabs = await chrome.tabs.query({ windowId: tab.windowId });
  if (!tabs.some(t => t.id === tabId && t.active)) return;
  const existing = tabs.find(t => (t.pendingUrl || t.url) === portal.href);
  if (existing) {
    // The previous grant or the form in a long-lived tab may have expired.
    await chrome.tabs.update(existing.id, { active: true, url: portal.href });
  } else {
    await chrome.tabs.create({ windowId: tab.windowId, openerTabId: tabId, url: portal.href });
  }
}

chrome.webNavigation.onErrorOccurred.addListener(({ frameId, tabId, url, error }) => {
  if (frameId !== 0 || tabId < 0 || error !== "net::ERR_TUNNEL_CONNECTION_FAILED" ||
      new URL(url).origin === portal.origin || pending.has(tabId)) return;
  pending.add(tabId);
  showConsent(tabId).catch(() => {
    // Closed tab or unreachable portal. Leave the original error alone.
  }).finally(() => pending.delete(tabId));
}, { url: [{ schemes: ["https"] }] });
