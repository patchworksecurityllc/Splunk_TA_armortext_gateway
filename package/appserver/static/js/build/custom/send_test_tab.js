// send_test_tab.js
// customTab implementing the admin "Send Test" UI.
// Picks an account (defaulting to the primary), picks a conversation
// from the KV ACL, types a message, posts to send_test endpoint,
// and renders the SendResult.

import { splunkdPath, fetchJson } from './splunk_web_util.js';

async function listAccounts() {
    const url = `${splunkdPath()}/servicesNS/nobody/Splunk_TA_armortext_gateway/` +
                'Splunk_TA_armortext_gateway_account?output_mode=json&count=0';
    const { ok, body } = await fetchJson(url);
    if (!ok) return [];
    return (body?.entry || []).map((e) => ({
        name: e.name,
        is_primary: String(e.content?.is_primary || '0').toLowerCase(),
    }));
}

async function listConversations() {
    const url = `${splunkdPath()}/servicesNS/nobody/Splunk_TA_armortext_gateway/` +
                'storage/collections/data/armortext_conversation_acl?output_mode=json';
    const { ok, body } = await fetchJson(url);
    if (!ok || !Array.isArray(body)) return [];
    return body.map((r) => ({
        id: r._key,
        name: r.conversation_name || '(unnamed)',
        classification: r.classification || 'internal',
    }));
}

async function sendTest({ account, conversation_id, message, dry_run }) {
    const url = `${splunkdPath()}/servicesNS/nobody/Splunk_TA_armortext_gateway/` +
                'Splunk_TA_armortext_gateway/armortext_send_test?output_mode=json';
    const params = new URLSearchParams();
    params.set('name', 'send');
    if (account) params.set('account', account);
    params.set('conversation_id', conversation_id);
    params.set('message', message);
    if (dry_run) params.set('dry_run', '1');
    const { ok, status, body } = await fetchJson(url, {
        method: 'POST',
        body: params,
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    });
    if (!ok) {
        return { ok: false, error: `HTTP ${status}`, audit_action: 'error' };
    }
    const payloadRaw = body?.entry?.[0]?.content?.payload || '';
    try { return JSON.parse(payloadRaw); } catch (_) {
        return { ok: false, error: 'invalid response payload', audit_action: 'error' };
    }
}

function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
        if (k === 'style') node.style.cssText = v;
        else if (k.startsWith('on') && typeof v === 'function')
            node.addEventListener(k.slice(2).toLowerCase(), v);
        else node.setAttribute(k, v);
    }
    for (const c of children) {
        if (c == null) continue;
        node.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    }
    return node;
}

class SendTestTab {
    constructor(tab, el) {
        this.tab = tab;
        this.el = el;
        this._accounts = [];
        this._conversations = [];
    }

    async render() {
        this.el.innerHTML = '';
        const wrap = el('div', { style: 'max-width:720px;padding:16px;font-size:13px;' });

        wrap.appendChild(el('h3', { style: 'margin:0 0 4px 0;' }, 'Send Test Message'));
        wrap.appendChild(el('p', { style: 'margin:0 0 16px 0;color:#7f8c8d;' },
            'Sends a real message through the same path as the alert action. ' +
            'Uses the primary account unless you pick another. Dry run skips ' +
            'the gateway call but still goes through ACL evaluation and audit.'));

        const status = el('div', { style: 'min-height:24px;color:#7f8c8d;margin-bottom:8px;' }, 'Loading\u2026');
        wrap.appendChild(status);

        const form = el('div', { style: 'display:grid;grid-template-columns:160px 1fr;gap:8px;align-items:center;' });

        const accountSel = el('select', { style: 'padding:4px;width:100%;' });
        const convSel = el('select', { style: 'padding:4px;width:100%;' });
        const messageInput = el('textarea', {
            rows: '5', cols: '60',
            style: 'padding:6px;width:100%;font-family:inherit;',
            placeholder: 'Message text\u2026',
        });
        const dryRun = el('input', { type: 'checkbox' });

        form.appendChild(el('label', {}, 'Account:'));
        form.appendChild(accountSel);
        form.appendChild(el('label', {}, 'Conversation:'));
        form.appendChild(convSel);
        form.appendChild(el('label', {}, 'Message:'));
        form.appendChild(messageInput);
        form.appendChild(el('label', {}, 'Dry run:'));
        form.appendChild(el('div', {}, dryRun, el('span', { style: 'margin-left:6px;color:#7f8c8d;' },
            "Don't call the gateway; still evaluate ACL and write audit.")));

        const sendBtn = el('button', {
            type: 'button',
            style: 'margin-top:8px;padding:6px 14px;background:#3498db;color:white;' +
                   'border:none;border-radius:4px;cursor:pointer;font-size:13px;',
        }, 'Send');

        // Theme-friendly: rgba lets the underlying page background (dark in
        // dark mode, light in light mode) bleed through, and color: inherit
        // picks up the theme's foreground. Hardcoding background:#f8f9fa or
        // color:#... produces unreadable white-on-white in Splunk's dark theme.
        // Same pattern as accounts_sync_cell.js's "Primary" pill.
        const resultBox = el('pre', {
            style: 'margin-top:16px;padding:12px;' +
                   'background:rgba(127,127,127,0.08);' +
                   'border:1px solid rgba(127,127,127,0.35);' +
                   'border-radius:4px;white-space:pre-wrap;word-break:break-word;display:none;' +
                   'font-family:monospace;font-size:12px;color:inherit;',
        });

        wrap.appendChild(form);
        wrap.appendChild(sendBtn);
        wrap.appendChild(resultBox);
        this.el.appendChild(wrap);

        try {
            const [accts, convs] = await Promise.all([listAccounts(), listConversations()]);
            this._accounts = accts;
            this._conversations = convs;

            if (accts.length === 0) {
                this.el.innerHTML = '';
                const empty = el('div', {
                    style: 'max-width:720px;padding:24px;margin:16px;font-size:13px;' +
                           'background:rgba(241,196,15,0.12);border:1px solid rgba(241,196,15,0.6);' +
                           'border-radius:6px;color:inherit;',
                });
                empty.appendChild(el('h3', { style: 'margin:0 0 8px 0;' }, 'No accounts configured yet'));
                empty.appendChild(el('p', { style: 'margin:0;' },
                    'Add an account on the ',
                    el('strong', {}, 'Accounts'),
                    ' tab first, mark it as ',
                    el('strong', {}, 'Primary'),
                    ', then click ',
                    el('strong', {}, 'Sync now'),
                    ' to pull conversation IDs from the gateway. ' +
                    'The Send Test form will activate once that is done.'));
                this.el.appendChild(empty);
                return this;
            }

            accountSel.innerHTML = '';
            const primary = accts.find((a) => a.is_primary === '1' || a.is_primary === 'true');
            accountSel.appendChild(el('option', { value: '' },
                primary ? `Primary (${primary.name})` : 'Primary (none configured)'));
            for (const a of accts) {
                accountSel.appendChild(el('option', { value: a.name }, a.name));
            }

            convSel.innerHTML = '';
            if (convs.length === 0) {
                convSel.appendChild(el('option', { value: '' },
                    'No conversations registered. Use Sync now on the Accounts tab first.'));
                sendBtn.disabled = true;
            } else {
                for (const c of convs) {
                    convSel.appendChild(el('option', { value: c.id },
                        `${c.name} [${c.classification}]  -  ${c.id}`));
                }
            }
            status.textContent = '';
        } catch (e) {
            status.textContent = `Error loading: ${e && e.message ? e.message : e}`;
            status.style.color = '#c0392b';
        }

        sendBtn.addEventListener('click', async () => {
            sendBtn.disabled = true;
            const orig = sendBtn.textContent;
            sendBtn.textContent = 'Sending\u2026';
            resultBox.style.display = 'none';
            try {
                const result = await sendTest({
                    account: accountSel.value || '',
                    conversation_id: convSel.value,
                    message: messageInput.value,
                    dry_run: dryRun.checked,
                });
                resultBox.style.display = '';
                resultBox.textContent = JSON.stringify(result, null, 2);
                resultBox.style.borderColor = result.ok ? '#27ae60' : '#c0392b';
            } catch (e) {
                resultBox.style.display = '';
                resultBox.textContent = `Error: ${e && e.message ? e.message : e}`;
                resultBox.style.borderColor = '#c0392b';
            } finally {
                sendBtn.disabled = false;
                sendBtn.textContent = orig;
            }
        });
        return this;
    }
}

export default SendTestTab;
