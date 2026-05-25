// stale_badge_cell.js
// customCell on the Conversations tab "Last seen on gateway" column.
// Renders Fresh (< 24h) / Stale (>= 24h) / Never seen badges based on
// row.gateway_last_seen (ISO 8601). No network calls.

const FRESH_MS = 24 * 60 * 60 * 1000; // 24h

function parseIso(ts) {
    if (!ts) return null;
    const t = Date.parse(ts);
    return Number.isFinite(t) ? t : null;
}

function badgeFor(ts) {
    const t = parseIso(ts);
    if (t === null) {
        return { label: 'Never seen', tone: 'neutral', title: 'No gateway sync has stamped this row yet.' };
    }
    const age = Date.now() - t;
    if (age < FRESH_MS) {
        return { label: 'Fresh', tone: 'good', title: `Last seen ${ts} (< 24h)` };
    }
    return { label: 'Stale', tone: 'warning', title: `Last seen ${ts}` };
}

function render(el, ts) {
    const b = badgeFor(ts);
    const toneColors = {
        good:    { bg: 'rgba(46, 204, 113, 0.15)', fg: '#27ae60' },
        warning: { bg: 'rgba(241, 196, 15, 0.18)', fg: '#b9770e' },
        neutral: { bg: 'rgba(127, 140, 141, 0.15)', fg: '#7f8c8d' },
    };
    const c = toneColors[b.tone];
    el.innerHTML = '';
    const span = document.createElement('span');
    span.textContent = b.label;
    span.title = b.title;
    span.style.cssText =
        `display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;` +
        `background:${c.bg};color:${c.fg};font-weight:500;`;
    el.appendChild(span);
}

class StaleBadgeCell {
    constructor(globalConfig, serviceName, el, row, field) {
        this.globalConfig = globalConfig;
        this.serviceName = serviceName;
        this.el = el;
        this.row = row || {};
        this.field = field;
    }

    render() {
        render(this.el, this.row[this.field] || this.row.gateway_last_seen);
        return this;
    }
}

export default StaleBadgeCell;
