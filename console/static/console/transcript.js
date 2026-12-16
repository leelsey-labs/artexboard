// SPDX-FileCopyrightText: 2026 Leelsey
// SPDX-License-Identifier: MIT

// Polls the board for new transcript entries and appends them as plain text.
(() => {
  const box = document.querySelector('[data-transcript]');
  if (!box) return;
  const status = document.querySelector('[data-transcript-status]');
  const url = new URL(box.dataset.transcript, location.href);
  if (box.dataset.intent) url.searchParams.set('intent', box.dataset.intent);
  let cursor = 0;
  let wait = 3000;
  const MAX_ROWS = 2000;

  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text) e.textContent = text;
    return e;
  };

  const add = (a) => {
    const row = el('div', 'transcript-entry' + (a.is_error ? ' error' : ''));
    const head = el('div', 'muted small', `#${a.seq} · ${a.worker || 'main'}${a.intent_id ? ' · intent ' + a.intent_id : ''} · ${a.kind || ''}${a.tool ? ' · ' + a.tool : ''}`);
    row.append(head, el('div', 'summary prose', a.summary || ''));
    if (a.detail) {
      const d = el('details');
      d.append(el('summary', 'small', 'Detail'), el('pre', 'text', a.detail));
      row.append(d);
    }
    box.append(row);
    while (box.childElementCount > MAX_ROWS) box.firstElementChild.remove();
  };

  const tick = async () => {
    url.searchParams.set('since', cursor);
    try {
      const r = await fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' } });
      const body = await r.json();
      if (!r.ok) throw new Error(body.error || r.statusText);
      const atEnd = box.scrollTop + box.clientHeight >= box.scrollHeight - 40;
      body.items.forEach(add);
      cursor = Math.max(cursor, body.cursor || 0);
      if (atEnd) box.scrollTop = box.scrollHeight;
      if (status) status.textContent = `Updated ${new Date().toLocaleTimeString()}`;
      wait = body.items.length ? 2000 : Math.min(wait + 1000, 10000);
    } catch (e) {
      if (status) status.textContent = `Could not read ARTEX: ${e.message}`;
      wait = 15000;
    }
    if (!document.hidden) setTimeout(tick, wait);
  };
  document.addEventListener('visibilitychange', () => { if (!document.hidden) tick(); });
  tick();
})();
