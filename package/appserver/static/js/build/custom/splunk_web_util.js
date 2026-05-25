// splunk_web_util.js
// Shared helpers for UCC custom UI components (customCell, customTab).
// Mirrors a tiny subset of @splunk/splunk-utils so vanilla-ESM custom JS
// doesn't need to bundle the SDK.
//
// Splunk injects a `window.$C` global on every page containing authoritative
// SPLUNKD_PATH (e.g. "/en-US/splunkd/__raw"), MRSPARKLE_PORT_NUMBER, LOCALE.
// See @splunk/splunk-utils config.js for the canonical lookups we mirror.

// Splunkd REST base path with the locale prefix Splunk Web requires.
// /splunkd/__raw without /<locale>/ in front 303-redirects on GET and
// silently 303->405s on POST; createRESTURL in Splunk Web always emits
// the locale-prefixed form, so we do the same.
export function splunkdPath() {
    if (window.$C?.SPLUNKD_PATH) return window.$C.SPLUNKD_PATH;
    const m = window.location.pathname.match(/^\/([a-z]{2}-[A-Z]{2})\//);
    return `/${m ? m[1] : 'en-US'}/splunkd/__raw`;
}

// CSRF cookie name is port-suffixed: splunkweb_csrf_token_<port>.
// Bare splunkweb_csrf_token would be cross-port-safe at request time but the
// browser only ever sets the suffixed variant; reading the bare one returns
// empty and the request 401s with "CSRF validation failed".
// See @splunk/splunk-utils config.js line 46.
export function csrfToken() {
    const port = window.$C?.MRSPARKLE_PORT_NUMBER || window.location.port || '8000';
    const re = new RegExp(`splunkweb_csrf_token_${port}=([^;]+)`);
    const m = document.cookie.match(re);
    return m ? decodeURIComponent(m[1]) : '';
}

// Boolean coercion that matches solnlib.utils.is_true (the Python side
// canonical helper). Accepts: 1, "1", true, "true", "yes", "y", "t",
// case-insensitive; everything else is false.
export function isTruthy(v) {
    if (v === true) return true;
    const s = String(v == null ? '' : v).trim().toLowerCase();
    return s === '1' || s === 'true' || s === 'yes' || s === 'y' || s === 't';
}

// Standard headers required by every splunkd __raw request from a custom
// component. Pass result into fetch({ headers: ... }) along with any
// caller-specific Content-Type.
export function splunkRequestHeaders() {
    return {
        'X-Splunk-Form-Key': csrfToken(),
        'X-Requested-With': 'XMLHttpRequest',
    };
}

// fetch() helper that JSON-parses the body and returns a uniform shape
// regardless of whether the response was 2xx, 4xx, or a Splunk error envelope.
export async function fetchJson(url, opts = {}) {
    const headers = { ...splunkRequestHeaders(), ...(opts.headers || {}) };
    const resp = await fetch(url, { credentials: 'include', ...opts, headers });
    const text = await resp.text();
    let body = null;
    try { body = JSON.parse(text); } catch (_) { /* leave as text */ }
    return { ok: resp.ok, status: resp.status, body, text };
}
