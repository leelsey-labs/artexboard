// SPDX-FileCopyrightText: 2025 Leelsey
// SPDX-License-Identifier: MIT

// Colour theme for the app and the admin: light (default), dark or auto (follows the system).
// Loaded in <head> so the saved theme applies before the page is drawn. Uses the same storage key and
// values as Django's admin, so both stay in step.
(() => {
  'use strict';

  const KEY = 'theme';
  const NEXT = { light: 'dark', dark: 'auto', auto: 'light' };
  const root = document.documentElement;
  // Words in the page's language, from the #ui-text JSON (accounts.context_processors.ui_text).
  let words;
  const say = (key, fallback, values = {}) => {
    words ||= JSON.parse(document.getElementById('ui-text')?.textContent || '{}');
    return (words[key] || fallback).replace(/\{(\w+)\}/g, (_, name) => values[name] ?? '');
  };
  const label = (mode) => ({ light: say('light', 'Light'), dark: say('dark', 'Dark'), auto: say('system', 'System') })[mode];

  const stored = () => {
    try {
      const value = window.localStorage.getItem(KEY);
      return value in NEXT ? value : 'light';
    } catch (error) {
      return 'light';  // storage blocked: the default for this page only
    }
  };

  const showLabels = () => {
    const mode = root.dataset.theme;
    document.querySelectorAll('[data-theme-toggle]').forEach((button) => {
      const text = say('theme', 'Theme: {mode}. Change theme', { mode: label(mode) });
      const shown = button.querySelector('[data-theme-label]');
      if (shown) shown.textContent = label(mode);
      button.setAttribute('aria-label', text);
      if (button.title) button.title = text;
    });
  };

  const apply = (mode, save) => {
    root.dataset.theme = mode;
    if (save) {
      try {
        window.localStorage.setItem(KEY, mode);
      } catch (error) {
        // Not saved; the choice still applies until the page is left.
      }
    }
    showLabels();
  };

  apply(stored(), false);

  // The app's button and the admin's own toggle both cycle the theme.
  document.addEventListener('click', (event) => {
    if (!event.target.closest('[data-theme-toggle], .theme-toggle')) return;
    apply(NEXT[root.dataset.theme] || 'light', true);
  });
  // A change made in another tab.
  window.addEventListener('storage', (event) => {
    if (event.key === KEY) apply(stored(), false);
  });
  document.addEventListener('DOMContentLoaded', showLabels);
})();
