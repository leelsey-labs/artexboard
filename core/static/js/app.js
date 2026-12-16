// SPDX-FileCopyrightText: 2025 Leelsey
// SPDX-License-Identifier: MIT

(() => {
  'use strict';

  // Words in the page's language, from the #ui-text JSON (accounts.context_processors.ui_text).
  let words;
  const say = (key, fallback, values = {}) => {
    words ||= JSON.parse(document.getElementById('ui-text')?.textContent || '{}');
    return (words[key] || fallback).replace(/\{(\w+)\}/g, (_, name) => values[name] ?? '');
  };

  // A form is sent once (see the submit handler below); a stopped sending may be sent again after a while.
  const sendTimers = new WeakMap();  // one per form: an earlier sending's timer never lifts a later one's guard
  const letSend = (form) => {
    clearTimeout(sendTimers.get(form));
    sendTimers.delete(form);
    delete form.dataset.submitting;
  };
  const markSent = (form) => {
    clearTimeout(sendTimers.get(form));
    form.dataset.submitting = 'true';
    sendTimers.set(form, setTimeout(() => letSend(form), 10000));
  };
  // Menus: [data-toggle="id"] opens and closes the element with that id.
  const toggles = () => document.querySelectorAll('[data-toggle]');
  const setOpen = (toggle, open) => {
    const target = document.getElementById(toggle.dataset.toggle);
    if (!target) return;
    target.classList.toggle('open', open);
    toggle.setAttribute('aria-expanded', String(open));
  };
  document.addEventListener('click', (event) => {
    const toggle = event.target.closest('[data-toggle]');
    toggles().forEach((other) => {
      const target = document.getElementById(other.dataset.toggle);
      if (other !== toggle && target && !target.contains(event.target)) setOpen(other, false);
    });
    if (toggle) setOpen(toggle, toggle.getAttribute('aria-expanded') !== 'true');
  });
  document.addEventListener('focusout', (event) => {
    toggles().forEach((toggle) => {
      const target = document.getElementById(toggle.dataset.toggle);
      const next = event.relatedTarget;
      if (target && next && next !== toggle && !target.contains(next)) setOpen(toggle, false);
    });
  });
  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    toggles().forEach((toggle) => {
      if (toggle.getAttribute('aria-expanded') !== 'true') return;
      setOpen(toggle, false);
      toggle.focus();
    });
  });

  // Forms, or the buttons that send them, with data-confirm ask in a dialog before submitting; {count} becomes
  // the number of rows ticked in the form. Browsers without <dialog> use their own prompt.
  const dialog = document.getElementById('confirm-dialog');
  let pending = null;
  const confirmText = (form, submitter) => {
    const text = (submitter && submitter.dataset.confirm) || form.dataset.confirm || '';
    const ticked = form.querySelectorAll('input[type="checkbox"]:checked:not([data-select-all])').length;
    return text.replace('{count}', String(ticked));
  };
  document.addEventListener('submit', (event) => {
    const form = event.target;
    const message = confirmText(form, event.submitter);
    if (!message || form.dataset.confirmed) return;
    if (!dialog || typeof dialog.showModal !== 'function' || typeof form.requestSubmit !== 'function') {
      if (!window.confirm(message)) event.preventDefault();
      return;
    }
    event.preventDefault();
    if (dialog.open) return;
    pending = { form, submitter: event.submitter };
    dialog.querySelector('#confirm-message').textContent = message;
    dialog.returnValue = '';
    dialog.showModal();
  }, true);
  // A second click while the first is on its way would send it again (a new record twice). Runs after confirm.
  document.addEventListener('submit', (event) => {
    const form = event.target;
    if (event.defaultPrevented || (form.method || '').toLowerCase() !== 'post') return;
    if (form.dataset.submitting) {
      event.preventDefault();
      return;
    }
    markSent(form);
  });
  // Coming back to the page (the browser's Back button, from the page cache) lets it be sent again.
  window.addEventListener('pageshow', (event) => {
    if (!event.persisted) return;
    document.querySelectorAll('form[data-submitting]').forEach(letSend);
  });
  if (dialog) {
    dialog.addEventListener('close', () => {
      const request = pending;
      pending = null;
      if (!request || dialog.returnValue !== 'confirm') return;
      const { form, submitter } = request;
      form.dataset.confirmed = 'true';
      try {
        if (submitter && submitter.form === form) form.requestSubmit(submitter);
        else form.requestSubmit();
      } finally {
        delete form.dataset.confirmed;  // the submit event has already run
      }
    });
    // A single click that starts and ends on the backdrop cancels; a double click or a drag out of the box does not.
    let pressedBackdrop = false;
    dialog.addEventListener('pointerdown', (event) => { pressedBackdrop = event.target === dialog; });
    dialog.addEventListener('click', (event) => {
      if (event.target === dialog && pressedBackdrop && event.detail === 1) dialog.close('cancel');
    });
  }

  // Bulk selection: [data-select-all="name"] and a bar that stays in place, active only while something is selected.
  const boxes = (name) => document.querySelectorAll(`input[type="checkbox"][name="${name}"]`);
  const refreshSelection = (name) => {
    const all = Array.from(boxes(name));
    const count = all.filter((box) => box.checked).length;
    document.querySelectorAll(`[data-selection-bar="${name}"]`).forEach((bar) => {
      bar.classList.toggle('active', count > 0);
      bar.querySelectorAll('button').forEach((button) => { button.disabled = count === 0; });
    });
    document.querySelectorAll(`[data-selection-label="${name}"]`).forEach((label) => {
      label.setAttribute('role', 'status');
      label.textContent = count ? say('selected', '{count} selected', { count }) : say('selectRows', 'Select rows to act on them.');
    });
    document.querySelectorAll(`[data-select-all="${name}"]`).forEach((master) => {
      master.checked = count > 0 && count === all.length;
      master.indeterminate = count > 0 && count < all.length;
    });
  };
  document.querySelectorAll('[data-select-all]').forEach((master) => {
    const name = master.dataset.selectAll;
    master.addEventListener('change', () => {
      boxes(name).forEach((box) => { box.checked = master.checked; });
      refreshSelection(name);
    });
    boxes(name).forEach((box) => box.addEventListener('change', () => refreshSelection(name)));
    refreshSelection(name);
  });

  // Rows with data-href open their record, unless a control was used or text was being selected.
  document.addEventListener('click', (event) => {
    const row = event.target.closest('tr[data-href]');
    if (!row || event.target.closest('a, button, input, label, select, textarea, td.check')) return;
    if (String(window.getSelection()).trim()) return;
    if (event.metaKey || event.ctrlKey || event.shiftKey) {
      window.open(row.dataset.href, '_blank', 'noopener');
    } else {
      window.location.href = row.dataset.href;
    }
  });

  // After a failed submit, move to the first visible field with an error.
  const focusFirstError = () => {
    const visible = (element) => element.getClientRects().length > 0;
    const invalid = Array.from(document.querySelectorAll('main form:not(.filters) [aria-invalid="true"]')).find(visible);
    const errorMessage = document.querySelector('.messages li.error');
    // Messages present when the page loads are not announced by live regions, so focus moves to them.
    const focusBox = (box) => {
      box.tabIndex = -1;
      box.focus({ preventScroll: true });
      box.scrollIntoView({ block: 'center' });
    };
    if (invalid) {
      invalid.focus();
    } else if (errorMessage) {
      focusBox(errorMessage.closest('.messages'));
    } else {
      // An error of the whole form, such as a wrong password, belongs to no field.
      const error = Array.from(document.querySelectorAll('main form:not(.filters) .errorlist')).find(visible);
      if (error) focusBox(error.closest('.form-errors') || error);
    }
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', focusFirstError);
  else focusFirstError();
  // The browser then scrolls to the address's #section; a page sent back there with an error still shows the error.
  if (window.location.hash && document.readyState !== 'complete') window.addEventListener('load', focusFirstError, { once: true });

  // A page with data-refresh checks itself every so many seconds while it is shown. Regions marked data-live take
  // the new content, as they hold links only. A page with data-stamp instead says that it changed and offers a
  // reload, so an Allow or Stop button never moves under the pointer.
  const every = Number(document.body.dataset.refresh) * 1000;
  if (every >= 10000) {
    const notice = document.getElementById('live-notice');
    let stopped = false;
    let running = false;
    const tell = (text) => {
      stopped = true;
      if (!notice) return;
      notice.querySelector('span').textContent = text;
      notice.hidden = false;
    };
    const busy = () => document.hidden || document.querySelector('dialog[open]')
      || String(window.getSelection()).trim() !== ''
      || (document.activeElement && document.activeElement.closest('[data-live]'));
    const check = async () => {
      if (stopped || running || busy()) return;
      running = true;
      try {
        const response = await fetch(window.location.href, { cache: 'no-store', headers: { 'X-Board-Refresh': '1' } });
        if (response.redirected || response.status === 403) {
          tell('This page is out of date: you were signed out or your access changed.');
          return;
        }
        if (!response.ok) return;
        const page = new DOMParser().parseFromString(await response.text(), 'text/html');
        if (busy()) return;
        document.querySelectorAll('[data-live][id]').forEach((region) => {
          const fresh = page.getElementById(region.id);
          if (fresh) region.replaceWith(fresh);
        });
        const stamp = document.body.dataset.stamp;
        if (stamp && page.body.dataset.stamp !== stamp) tell('This page has changed since it loaded.');
      } catch {
        // Offline, or the server is restarting: try again next time.
      } finally {
        running = false;
      }
    };
    setInterval(check, every);
    document.addEventListener('visibilitychange', check);
  }
})();
