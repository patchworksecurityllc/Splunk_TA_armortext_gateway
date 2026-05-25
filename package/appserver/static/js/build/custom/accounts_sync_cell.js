// accounts_sync_cell.js
// customCell on the Accounts tab `is_primary` column. Renders:
//   - "Primary - Sync now" button on the row marked is_primary=true
//   - empty (or "—") on non-primary rows
// Clicking "Sync now" POSTs to the armortext_conversation_sync EAI handler
// and shows the count summary inline.

import { splunkdPath, fetchJson, isTruthy } from './splunk_web_util.js';

async function syncNow(buttonEl, statusEl) {
    const original = buttonEl.textContent;
    buttonEl.disabled = true;
    buttonEl.style.opacity = '0.6';
    buttonEl.style.cursor = 'wait';
    buttonEl.textContent = 'Syncing\u2026';
    statusEl.textContent = '';

    try {
        const url = `${splunkdPath()}/servicesNS/nobody/Splunk_TA_armortext_gateway/` +
                    'Splunk_TA_armortext_gateway/armortext_conversation_sync?output_mode=json';
        // EAI handler requires form-urlencoded body with `name` (UCC contract;
        // see addonfactory-ucc-generator docs/options/rest_handlers.md).
        // The handler ignores the value -- _do_sync takes no request inputs.
        const params = new URLSearchParams();
        params.set('name', 'sync');
        const { ok, status, body } = await fetchJson(url, {
            method: 'POST',
            body: params,
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        });
        if (!ok) {
            const msg = (body && body.messages && body.messages[0]?.text) || `HTTP ${status}`;
            statusEl.textContent = `Error: ${msg}`;
            statusEl.style.color = '#c0392b';
            return;
        }
        // Response shape: {"entry":[{"name":"result","content":{"payload":"..."}}]}
        const payloadRaw = body?.entry?.[0]?.content?.payload || '';
        let counts = {};
        try { counts = JSON.parse(payloadRaw); } catch (_) { counts = {}; }
        const a = counts.appended || 0;
        const u = counts.updated || 0;
        const c = counts.unchanged || 0;
        statusEl.textContent = `Synced ${a + u + c} conversations (${a} new, ${u} updated, ${c} unchanged).`;
        statusEl.style.color = '#27ae60';
    } catch (err) {
        statusEl.textContent = `Error: ${err && err.message ? err.message : err}`;
        statusEl.style.color = '#c0392b';
    } finally {
        buttonEl.disabled = false;
        buttonEl.style.opacity = '1';
        buttonEl.style.cursor = 'pointer';
        buttonEl.textContent = original;
    }
}

class AccountsSyncCell {
    constructor(globalConfig, serviceName, el, row, field) {
        this.globalConfig = globalConfig;
        this.serviceName = serviceName;
        this.el = el;
        this.row = row || {};
        this.field = field;
    }

    render() {
        this.el.innerHTML = '';
        if (!isTruthy(this.row[this.field])) {
            const span = document.createElement('span');
            span.textContent = '\u2014';
            span.style.color = '#95a5a6';
            this.el.appendChild(span);
            return this;
        }

        const wrap = document.createElement('div');
        wrap.style.cssText = 'display:flex;flex-direction:column;gap:4px;align-items:flex-start;';

        const tag = document.createElement('span');
        tag.textContent = 'Primary';
        tag.style.cssText =
            'display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;' +
            'background:rgba(52, 152, 219, 0.15);color:#2980b9;font-weight:500;';
        wrap.appendChild(tag);

        const btn = document.createElement('button');
        btn.type = 'button';
        btn.textContent = 'Sync now';
        btn.title = 'Discover conversations from this account\'s gateway and merge into the KV ACL.';
        btn.style.cssText =
            'padding:4px 12px;font-size:12px;border:none;border-radius:4px;' +
            'background:#3498db;color:white;cursor:pointer;font-weight:500;';
        btn.addEventListener('mouseenter', () => { btn.style.background = '#2980b9'; });
        btn.addEventListener('mouseleave', () => { btn.style.background = '#3498db'; });
        wrap.appendChild(btn);

        const status = document.createElement('div');
        status.style.cssText = 'font-size:11px;';
        wrap.appendChild(status);

        btn.addEventListener('click', () => syncNow(btn, status));
        this.el.appendChild(wrap);
        return this;
    }
}

export default AccountsSyncCell;
