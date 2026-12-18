// SPDX-License-Identifier: Apache-2.0
const state = {
  theme: 'dark',
  tab: 'all',
  domain: 'all',
  query: '',
};

function applyTheme(nextTheme) {
  state.theme = nextTheme === 'light' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', state.theme);
  const sun = document.getElementById('pp-icon-sun');
  const moon = document.getElementById('pp-icon-moon');
  if (sun) sun.classList.toggle('jt-hidden', state.theme !== 'dark');
  if (moon) moon.classList.toggle('jt-hidden', state.theme === 'dark');
  const themeBtn = document.getElementById('pp-theme-btn');
  if (themeBtn) {
    const label = state.theme === 'dark' ? themeBtn.dataset.labelLight : themeBtn.dataset.labelDark;
    if (label) {
      themeBtn.setAttribute('aria-label', label);
      themeBtn.setAttribute('title', label);
    }
  }
}

function applyFilters() {
  const rows = document.querySelectorAll('#pp-table-body tr[data-tab]');
  const q = state.query.trim().toLowerCase();
  let visibleCount = 0;

  for (const row of rows) {
    const tab = row.dataset.tab || '';
    const domain = row.dataset.domain || '';
    const tabOk = state.tab === 'all' || tab === state.tab;
    const domainOk = state.domain === 'all' || domain === state.domain;
    const textOk = !q || (row.textContent || '').toLowerCase().includes(q);
    const show = tabOk && domainOk && textOk;
    row.classList.toggle('jt-hidden', !show);
    if (show) visibleCount += 1;
  }

  const emptyRow = document.getElementById('pp-empty-row');
  if (emptyRow) emptyRow.classList.toggle('jt-hidden', visibleCount > 0);
}

function wireControls() {
  const params = new URLSearchParams(window.location.search);
  const initialTheme = params.get('theme') === 'light' ? 'light' : document.documentElement.getAttribute('data-theme');
  applyTheme(initialTheme || 'dark');

  const printBtn = document.getElementById('pp-print-btn');
  if (printBtn) {
    printBtn.addEventListener('click', () => {
      if (typeof window.print === 'function') window.print();
    });
  }

  const themeBtn = document.getElementById('pp-theme-btn');
  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      applyTheme(state.theme === 'dark' ? 'light' : 'dark');
    });
  }

  const localeBtn = document.getElementById('pp-locale-btn');
  if (localeBtn) {
    localeBtn.addEventListener('click', () => {
      const targetHref = localeBtn.dataset.altHref;
      if (!targetHref) return;
      const suffix = state.theme === 'light' ? '?theme=light' : '';
      window.location.assign(`${targetHref}${suffix}`);
    });
  }

  const tabButtons = document.querySelectorAll('#pp-tabs .jt-tab-btn');
  for (const btn of tabButtons) {
    btn.addEventListener('click', () => {
      state.tab = btn.dataset.tabId || 'all';
      for (const other of tabButtons) {
        const active = other === btn;
        other.setAttribute('data-active', String(active));
        other.setAttribute('aria-selected', String(active));
      }
      applyFilters();
    });
  }

  const searchInput = document.getElementById('pp-search-input');
  if (searchInput) {
    searchInput.addEventListener('input', (ev) => {
      const target = ev.currentTarget;
      state.query = target && typeof target.value === 'string' ? target.value : '';
      applyFilters();
    });
  }

  const domainSelect = document.getElementById('pp-domain-select');
  if (domainSelect) {
    domainSelect.addEventListener('change', (ev) => {
      const target = ev.currentTarget;
      state.domain = target && typeof target.value === 'string' ? target.value : 'all';
      applyFilters();
    });
  }

  applyFilters();
}

wireControls();
