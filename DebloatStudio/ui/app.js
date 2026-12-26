'use strict';
/* Debloat Studio - local dashboard script. No dependencies, no network calls except same-origin APIs. */
(function () {
  const VERDICT = {
    REC: 'BLOAT-RECOMMENDED',
    CAU: 'BLOAT-CAUTION',
    HOLD: 'UNKNOWN-HOLD',
    KEEP_REQ: 'KEEP-REQUIRED',
    KEEP_USE: 'KEEP-IN-USE',
  };

  const ACTION_LABELS = {
    appx_remove: 'Remove AppX package (current user)',
    program_uninstall: 'Uninstall program',
    startup_disable: 'Disable at startup',
    startup_runonce_remove: 'Remove pending RunOnce entry',
    startup_shortcut_remove: 'Delete broken Startup shortcut',
    task_disable: 'Disable scheduled task',
    cleanup_temp_user: 'Delete %TEMP% files older than 7 days',
    cleanup_wu_download: 'Clear readable Windows Update download cache',
    service_startmode_manual: 'Set service start mode to Manual',
  };

  const VERDICT_TESTS = {
    review: (it) => it.selectable === true || it.verdict === VERDICT.HOLD,
    recommended: (it) => it.verdict === VERDICT.REC,
    caution: (it) => it.verdict === VERDICT.CAU,
    hold: (it) => it.verdict === VERDICT.HOLD,
    kept: (it) => it.verdict === VERDICT.KEEP_REQ || it.verdict === VERDICT.KEEP_USE,
    disabled: (it) => it.alreadyDisabled === true,
    all: () => true,
  };
  const VERDICT_CHIP_LABELS = {
    review: 'Needs review', recommended: 'Recommended', caution: 'Caution',
    hold: 'On hold', kept: 'Kept', disabled: 'Already disabled', all: 'All',
  };

  const ICON_PATHS = {
    lock: 'M12 2a5 5 0 0 0-5 5v3H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8a2 2 0 0 0-2-2h-1V7a5 5 0 0 0-5-5zm-3 8V7a3 3 0 0 1 6 0v3H9z',
    warning: 'M12 2 1 21h22L12 2zm1 7v5h-2v-5h2zm0 7v2h-2v-2h2z',
    check: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm-1.2 14.2-4-4 1.4-1.4 2.6 2.6 5.6-5.6 1.4 1.4-7 7z',
    info: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm-1 5h2v2h-2V7zm0 4h2v6h-2v-6z',
    chevron: 'M7.4 8.6 12 13.2l4.6-4.6L18 10l-6 6-6-6z',
  };

  const state = {
    report: null,
    items: [],
    itemById: new Map(),
    order: new Map(),
    categories: [],
    categoryById: new Map(),
    filters: { category: 'all', verdict: 'review', selectableOnly: false, query: '', tokens: [] },
    page: 1,
    pageSize: 25,
    expanded: new Set(),
    selected: new Set(),
    storageKey: null,
    modal: null,
    modalBusy: false,
    lastFocus: null,
    lastSubmission: null,
    searchTimer: null,
    booted: false,
    studio: {
      settings: null,
      scan: null,
      apply: null,
      hasReport: false,
      reportGeneratedAt: null,
      latestSubmission: null,
      runs: null,
      pollTimer: null,
      eventsBound: false,
      lastRunCount: -1,
    },
  };

  const dom = {};

  function $(id) { return document.getElementById(id); }

  function cacheDom() {
    [
      'hostPill', 'heroSub', 'statGrid', 'lastSubmission', 'loadError', 'loadErrorText', 'loadErrorTitle',
      'retryLoad', 'scanFromError', 'appBody', 'searchInput', 'searchClear', 'catChips', 'verdictChips',
      'selOnly', 'resultCount', 'resetFilters', 'list', 'pager', 'legendBody', 'methodBody', 'limitsBody',
      'telemetryBody', 'selCount', 'selMeta', 'selChips', 'addRecommended', 'clearSel', 'submitSel',
      'modalRoot', 'sr', 'stagePill', 'stagePillText', 'scanBtn', 'settingsBtn', 'scanBar', 'applyBar',
      'runsBody', 'refreshRuns',
    ].forEach((id) => { dom[id] = $(id); });
  }

  function appendChildren(node, children) {
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) appendChildren(node, child);
      else if (child instanceof Node) node.appendChild(child);
      else node.appendChild(document.createTextNode(String(child)));
    }
  }

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [key, value] of Object.entries(attrs)) {
        if (value === null || value === undefined || value === false) continue;
        if (key === 'class') node.className = value;
        else if (key === 'text') node.textContent = value;
        else if (key === 'dataset') { for (const [dk, dv] of Object.entries(value)) node.dataset[dk] = dv; }
        else if (value === true) node.setAttribute(key, '');
        else node.setAttribute(key, String(value));
      }
    }
    appendChildren(node, children);
    return node;
  }

  function svgIcon(name) {
    const NS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    svg.setAttribute('class', 'icon');
    const path = document.createElementNS(NS, 'path');
    path.setAttribute('d', ICON_PATHS[name] || ICON_PATHS.info);
    path.setAttribute('fill', 'currentColor');
    if (name !== 'chevron') path.setAttribute('fill-rule', 'evenodd');
    svg.appendChild(path);
    return svg;
  }

  function fmtNumber(n) { return Number(n || 0).toLocaleString(); }

  function fmtMB(mb) {
    if (typeof mb !== 'number' || !isFinite(mb)) return null;
    if (mb >= 1024) {
      const gb = mb / 1024;
      return (gb >= 100 ? gb.toFixed(1) : gb.toFixed(2)) + ' GB';
    }
    if (mb >= 10) return Math.round(mb) + ' MB';
    return mb.toFixed(1) + ' MB';
  }

  function fmtLocalDate(iso) {
    if (!iso) return 'unknown time';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    try {
      return d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    } catch (err) { return String(iso); }
  }

  function verdictTone(v) {
    if (v === VERDICT.REC) return 'v-rec';
    if (v === VERDICT.CAU) return 'v-caution';
    if (v === VERDICT.HOLD) return 'v-hold';
    return 'v-keep';
  }

  function shortVerdict(v) {
    if (v === VERDICT.REC) return 'Bloat · recommended';
    if (v === VERDICT.CAU) return 'Bloat · caution';
    if (v === VERDICT.HOLD) return 'Unknown · on hold';
    if (v === VERDICT.KEEP_USE) return 'Keep · in use';
    return 'Keep · required';
  }

  function usageSummary(usage) {
    if (!usage || typeof usage !== 'object') return '';
    const bits = [];
    if (usage.switched) bits.push(usage.switched + ' foreground switch' + (usage.switched === 1 ? '' : 'es'));
    if (usage.launch) bits.push(usage.launch + ' launch' + (usage.launch === 1 ? '' : 'es'));
    return bits.length ? 'FeatureUsage: ' + bits.join(', ') : '';
  }

  function announce(text) {
    if (!dom.sr) return;
    dom.sr.textContent = '';
    dom.sr.textContent = text;
  }

  function isDefaultFilters() {
    const f = state.filters;
    return f.category === 'all' && f.verdict === 'review' && !f.selectableOnly && !f.tokens.length;
  }

  /* ---------- filtering & chips ---------- */

  function matchesQuery(item, tokens) {
    if (!tokens.length) return true;
    const hay = item.searchText || '';
    for (const token of tokens) { if (!hay.includes(token)) return false; }
    return true;
  }

  function matchesBase(item, filters) {
    if (!VERDICT_TESTS[filters.verdict](item)) return false;
    if (filters.selectableOnly && item.selectable !== true) return false;
    return matchesQuery(item, filters.tokens);
  }

  function filteredItems() {
    const f = state.filters;
    return state.items.filter((it) => matchesBase(it, f) && (f.category === 'all' || it.category === f.category));
  }

  function categoryCounts() {
    const f = state.filters;
    const counts = { all: 0 };
    state.categories.forEach((c) => { counts[c.id] = 0; });
    for (const it of state.items) {
      if (!matchesBase(it, f)) continue;
      counts.all += 1;
      if (Object.prototype.hasOwnProperty.call(counts, it.category)) counts[it.category] += 1;
    }
    return counts;
  }

  function verdictCounts() {
    const f = state.filters;
    const base = state.items.filter((it) => (f.category === 'all' || it.category === f.category)
      && (!f.selectableOnly || it.selectable === true) && matchesQuery(it, f.tokens));
    const out = {};
    for (const key of Object.keys(VERDICT_TESTS)) out[key] = base.filter(VERDICT_TESTS[key]).length;
    return out;
  }

  function renderCategoryChips() {
    const counts = categoryCounts();
    const frag = document.createDocumentFragment();
    const mk = (id, label, title) => {
      const active = state.filters.category === id;
      return el('button', {
        class: 'chip' + (active ? ' is-active' : '') + (counts[id] === 0 ? ' is-zero' : ''),
        type: 'button', dataset: { category: id }, title: title || '',
        'aria-pressed': active ? 'true' : 'false',
      }, label, el('span', { class: 'n' }, fmtNumber(counts[id] || 0)));
    };
    frag.appendChild(mk('all', 'All categories', 'Show every category'));
    state.categories.forEach((c) => frag.appendChild(mk(c.id, c.label, c.description || c.label)));
    dom.catChips.replaceChildren(frag);
  }

  function renderVerdictChips() {
    const counts = verdictCounts();
    const tones = { review: 'v-review', recommended: 'v-rec', caution: 'v-caution', hold: 'v-hold', kept: 'v-keep' };
    const frag = document.createDocumentFragment();
    for (const key of Object.keys(VERDICT_TESTS)) {
      const active = state.filters.verdict === key;
      frag.appendChild(el('button', {
        class: 'chip' + (active ? ' is-active' : '') + (counts[key] === 0 ? ' is-zero' : ''),
        type: 'button', dataset: { verdict: key }, 'aria-pressed': active ? 'true' : 'false',
      },
        tones[key] ? el('span', { class: 'dot ' + tones[key], 'aria-hidden': 'true' }) : null,
        VERDICT_CHIP_LABELS[key],
        el('span', { class: 'n' }, fmtNumber(counts[key] || 0))));
    }
    dom.verdictChips.replaceChildren(frag);
    if (dom.statGrid) {
      for (const btn of dom.statGrid.querySelectorAll('.stat')) {
        const active = btn.dataset.verdict === state.filters.verdict;
        btn.classList.toggle('is-active', active);
        btn.setAttribute('aria-pressed', active ? 'true' : 'false');
      }
    }
  }

  function refreshFilters() {
    renderCategoryChips();
    renderVerdictChips();
    renderList();
    dom.resetFilters.hidden = isDefaultFilters();
  }

  function renderList() {
    const filtered = filteredItems();
    const total = filtered.length;
    const totalPages = Math.max(1, Math.ceil(total / state.pageSize));
    if (state.page > totalPages) state.page = totalPages;
    if (state.page < 1) state.page = 1;
    const start = (state.page - 1) * state.pageSize;
    const pageItems = filtered.slice(start, start + state.pageSize);
    const frag = document.createDocumentFragment();
    if (!pageItems.length) {
      frag.appendChild(renderEmpty());
    } else {
      pageItems.forEach((item, idx) => frag.appendChild(renderCard(item, start + idx)));
    }
    dom.list.replaceChildren(frag);
    dom.list.setAttribute('aria-busy', 'false');
    if (total) {
      dom.resultCount.textContent = 'Showing ' + fmtNumber(start + 1) + '–' + fmtNumber(Math.min(start + state.pageSize, total))
        + ' of ' + fmtNumber(total) + ' item' + (total === 1 ? '' : 's');
    } else {
      dom.resultCount.textContent = 'No items match the current search and filters.';
    }
    renderPager(totalPages);
    dom.resetFilters.hidden = isDefaultFilters();
  }

  function renderEmpty() {
    const wrap = el('div', { class: 'empty' },
      el('div', { class: 'empty-title' }, 'No matching items'),
      el('p', null, 'Try a different search term, or clear the category and verdict filters.'),
      el('button', { class: 'btn small', type: 'button', dataset: { action: 'reset-filters' } }, 'Reset filters'));
    return wrap;
  }

  function pageWindow(current, total) {
    if (total <= 7) {
      const all = [];
      for (let i = 1; i <= total; i += 1) all.push(i);
      return all;
    }
    const pages = new Set([1, total, current - 1, current, current + 1]);
    if (current <= 3) { pages.add(2); pages.add(3); pages.add(4); }
    if (current >= total - 2) { pages.add(total - 1); pages.add(total - 2); pages.add(total - 3); }
    const sorted = Array.from(pages).filter((p) => p >= 1 && p <= total).sort((a, b) => a - b);
    const out = [];
    let prev = 0;
    for (const p of sorted) {
      if (p - prev > 1) out.push('gap');
      out.push(p);
      prev = p;
    }
    return out;
  }

  function renderPager(totalPages) {
    dom.pager.replaceChildren();
    if (totalPages <= 1) return;
    const frag = document.createDocumentFragment();
    const mkBtn = (label, page, opts) => {
      const o = opts || {};
      return el('button', {
        class: 'page-btn' + (o.current ? ' is-current' : ''),
        type: 'button', dataset: { page: String(page) }, disabled: o.disabled || null,
        'aria-label': o.aria || null, 'aria-current': o.current ? 'page' : null,
      }, label);
    };
    frag.appendChild(mkBtn('‹ Prev', state.page - 1, { disabled: state.page <= 1, aria: 'Previous page' }));
    for (const p of pageWindow(state.page, totalPages)) {
      if (p === 'gap') frag.appendChild(el('span', { class: 'page-gap', 'aria-hidden': 'true' }, '…'));
      else frag.appendChild(mkBtn(String(p), p, { current: p === state.page, aria: 'Page ' + p }));
    }
    frag.appendChild(mkBtn('Next ›', state.page + 1, { disabled: state.page >= totalPages, aria: 'Next page' }));
    frag.appendChild(el('span', { class: 'page-info' }, 'Page ' + fmtNumber(state.page) + ' of ' + fmtNumber(totalPages)));
    dom.pager.appendChild(frag);
  }

  /* ---------- cards ---------- */

  function renderCard(item, flatIndex) {
    const selected = state.selected.has(item.id);
    const tone = verdictTone(item.verdict);
    const card = el('article', {
      class: 'card ' + tone + (selected ? ' is-selected' : '') + (item.selectable ? '' : ' is-locked'),
      dataset: { id: item.id },
    });

    const pick = el('div', { class: 'card-pick' });
    if (item.selectable) {
      const cb = el('input', {
        type: 'checkbox', class: 'cb',
        'aria-label': (item.confirmRequired ? 'Select caution item: ' : 'Select ') + item.name,
      });
      cb.checked = selected;
      pick.appendChild(cb);
    } else {
      const why = item.verdict === VERDICT.HOLD
        ? 'On hold — not selectable (fail-closed)'
        : (item.alreadyDisabled ? 'Already disabled — no action needed' : 'Kept — locked, not selectable');
      pick.appendChild(el('span', { class: 'lock', title: why, 'aria-label': why, role: 'img' }, svgIcon('lock')));
    }

    const detId = 'det-' + flatIndex;
    const badges = el('div', { class: 'badges' });
    badges.appendChild(el('span', { class: 'badge ' + tone }, shortVerdict(item.verdict)));
    if (item.confirmRequired) badges.appendChild(el('span', { class: 'badge warn' }, svgIcon('warning'), 'Needs confirmation'));
    if (item.alreadyDisabled) badges.appendChild(el('span', { class: 'badge ghost' }, 'Already disabled'));
    if (item.risk === 'medium' || item.risk === 'high') {
      badges.appendChild(el('span', { class: 'badge risk-' + item.risk }, 'Risk: ' + item.risk));
    }
    const cat = state.categoryById.get(item.category);
    badges.appendChild(el('span', { class: 'badge ghost' }, cat ? cat.label : item.category));

    const titleBtn = el('button', {
      class: 'card-title', type: 'button', 'aria-expanded': 'false', 'aria-controls': detId, title: item.name,
    }, item.name);
    const titleWrap = el('div', { class: 'card-title-wrap' }, titleBtn, badges);

    const sizeIsUnknown = !item.sizeLabel || /unknown|n\/a|not present/i.test(item.sizeLabel);
    const facts = el('div', { class: 'card-facts' },
      el('span', { class: 'size' + (sizeIsUnknown ? ' is-unknown' : '') }, item.sizeLabel || 'size unknown'),
      item.owner ? el('span', { class: 'owner', title: 'Owner: ' + item.owner }, item.owner) : null);

    const content = el('div', { class: 'card-content' },
      el('div', { class: 'card-top' }, titleWrap, facts),
      el('p', { class: 'reason' }, item.reason || ''));

    const metaBits = [];
    const usageText = usageSummary(item.usage);
    if (usageText) metaBits.push(el('span', { class: 'meta-item usage' }, usageText));
    const actionLabel = ACTION_LABELS[item.actionType];
    if (item.selectable && actionLabel) metaBits.push(el('span', { class: 'meta-item' }, 'Action: ' + actionLabel));
    if (item.status === 'already-disabled') metaBits.push(el('span', { class: 'meta-item' }, 'No action needed'));
    if (item.status === 'on-hold') metaBits.push(el('span', { class: 'meta-item' }, 'Needs manual verification or elevation'));

    content.appendChild(el('div', { class: 'card-foot' },
      el('div', { class: 'foot-meta' }, metaBits),
      el('button', {
        class: 'details-toggle', type: 'button', 'aria-expanded': 'false', 'aria-controls': detId,
      }, 'Details', el('span', { class: 'chev', 'aria-hidden': 'true' }, '▾'))));

    const main = el('div', { class: 'card-main' }, pick, content);
    const details = el('div', { class: 'card-details', id: detId, hidden: true });
    card.appendChild(main);
    card.appendChild(details);
    if (state.expanded.has(item.id)) setCardExpanded(card, item, true);
    return card;
  }

  function setCardExpanded(card, item, expanded) {
    const det = card.querySelector('.card-details');
    if (!det) return;
    if (expanded) {
      if (!det.dataset.built) {
        det.appendChild(buildDetails(item));
        det.dataset.built = '1';
      }
      det.hidden = false;
      state.expanded.add(item.id);
    } else {
      det.hidden = true;
      state.expanded.delete(item.id);
    }
    for (const btn of card.querySelectorAll('.card-title, .details-toggle')) {
      btn.setAttribute('aria-expanded', expanded ? 'true' : 'false');
    }
  }

  function toggleCardDetails(card) {
    const item = state.itemById.get(card.dataset.id);
    const det = card.querySelector('.card-details');
    if (!item || !det) return;
    setCardExpanded(card, item, det.hidden);
  }

  const KEY_LABELS = {
    packageFullName: 'Package full name', packageFamilyName: 'Package family name', pid: 'PID', parentPid: 'Parent PID',
    sizeKB: 'Size (KB)', sizeMB: 'Size (MB)', registryKey: 'Registry key', registryHive: 'Registry hive',
    registryView: 'Registry view', uninstallString: 'Uninstall string', quietUninstallString: 'Quiet uninstall string',
    fullName: 'Full name', isMicrosoftFlag: 'IsMicrosoft flag', win11Debloat: 'Win11Debloat reference',
    selectedByDefault: 'Selected by default', removalMethod: 'Removal method', targetExists: 'Target exists',
    accessDenied: 'Access denied', signatureStatus: 'Signature status', approvedRaw: 'StartupApproved raw bytes',
    approvedState: 'StartupApproved state', hasVisibleWindow: 'Has visible window', executablePath: 'Executable path',
    pathName: 'Path', installLocation: 'Install location', displayName: 'Display name', displayVersion: 'Display version',
    estimatedSizeKB: 'Estimated size (KB)', isFramework: 'Is framework', signatureKind: 'Signature kind',
    startMode: 'Start mode', serviceType: 'Service type', delayedAutoStart: 'Delayed auto-start', isDriver: 'Is driver',
    lastRunTime: 'Last run time', nextRunTime: 'Next run time', lastTaskResult: 'Last task result',
    principalUser: 'Principal user', runLevel: 'Run level', taskPath: 'Task path', taskName: 'Task name',
    windowsInstaller: 'Windows Installer', fileCount: 'File count', residueId: 'Residue ID',
  };

  function humanKey(key) {
    if (KEY_LABELS[key]) return KEY_LABELS[key];
    return key.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/^./, (c) => c.toUpperCase());
  }

  function formatDetailValue(value) {
    if (value === null || value === undefined) return null;
    if (typeof value === 'boolean') return { text: value ? 'yes' : 'no', block: false };
    if (typeof value === 'number') return { text: String(value), block: false };
    if (typeof value === 'string') {
      if (!value.trim()) return null;
      return { text: value, block: value.length > 80 || value.includes('\n') };
    }
    if (Array.isArray(value)) {
      if (!value.length) return null;
      if (value.every((x) => x === null || ['string', 'number', 'boolean'].includes(typeof x))) {
        const joined = value.map((x) => String(x)).join(', ');
        return { text: joined, block: joined.length > 80 };
      }
      return { text: JSON.stringify(value, null, 2), block: true };
    }
    if (typeof value === 'object') {
      if (!Object.keys(value).length) return null;
      return { text: JSON.stringify(value, null, 2), block: true };
    }
    return null;
  }

  function buildDetails(item) {
    const wrap = el('div');
    const section = (title, text) => el('div', { class: 'detail-section' },
      el('h4', null, title), el('p', null, text || '—'));
    wrap.appendChild(section('Proposed action', item.action));
    wrap.appendChild(section('Rollback', item.rollback));

    const ev = Array.isArray(item.evidence) ? item.evidence : [];
    if (ev.length) {
      const ul = el('ul', { class: 'evidence' });
      ev.forEach((t) => ul.appendChild(el('li', null, t)));
      wrap.appendChild(el('div', { class: 'detail-section' }, el('h4', null, 'Evidence (' + ev.length + ')'), ul));
    }

    if (item.tags && item.tags.length) {
      wrap.appendChild(el('div', { class: 'detail-section' },
        el('h4', null, 'Tags'),
        el('div', { class: 'tag-row' }, item.tags.map((t) => el('span', { class: 'tag' }, t)))));
    }

    const entries = Object.entries(item.details || {});
    if (entries.length) {
      const dl = el('dl', { class: 'kv' });
      let used = 0;
      for (const [k, v] of entries) {
        const formatted = formatDetailValue(v);
        if (!formatted) continue;
        used += 1;
        dl.appendChild(el('dt', null, humanKey(k)));
        const dd = el('dd');
        if (formatted.block) dd.appendChild(el('pre', null, formatted.text));
        else dd.textContent = formatted.text;
        dl.appendChild(dd);
      }
      if (used) {
        wrap.appendChild(el('div', { class: 'detail-section' }, el('h4', null, 'Record metadata'), dl));
      }
    }

    const raw = Object.assign({}, item);
    delete raw.searchText;
    wrap.appendChild(el('details', { class: 'raw' },
      el('summary', null, 'Raw report record (JSON)'),
      el('pre', null, JSON.stringify(raw, null, 2))));
    return wrap;
  }

  /* ---------- selection ---------- */

  function loadSelection() {
    try {
      const raw = localStorage.getItem(state.storageKey);
      if (!raw) return;
      const arr = JSON.parse(raw);
      if (!Array.isArray(arr)) return;
      for (const id of arr) {
        const it = state.itemById.get(id);
        if (it && it.selectable && !it.alreadyDisabled) state.selected.add(id);
      }
    } catch (err) { /* storage unavailable: start with an empty selection */ }
  }

  function saveSelection() {
    try {
      if (state.selected.size) localStorage.setItem(state.storageKey, JSON.stringify(Array.from(state.selected)));
      else localStorage.removeItem(state.storageKey);
    } catch (err) { /* ignore */ }
  }

  function selectedItems() {
    return Array.from(state.selected)
      .map((id) => state.itemById.get(id))
      .filter(Boolean)
      .sort((a, b) => (state.order.get(a.id) || 0) - (state.order.get(b.id) || 0));
  }

  function refreshCardSelection(id) {
    const selected = state.selected.has(id);
    for (const card of dom.list.querySelectorAll('.card')) {
      if (card.dataset.id !== id) continue;
      card.classList.toggle('is-selected', selected);
      const cb = card.querySelector('input.cb');
      if (cb) cb.checked = selected;
    }
  }

  function refreshAllVisibleCards() {
    for (const card of dom.list.querySelectorAll('.card')) {
      const selected = state.selected.has(card.dataset.id);
      card.classList.toggle('is-selected', selected);
      const cb = card.querySelector('input.cb');
      if (cb) cb.checked = selected;
    }
  }

  function addSelection(id) {
    const it = state.itemById.get(id);
    if (!it || !it.selectable) return false;
    state.selected.add(id);
    saveSelection();
    return true;
  }

  function removeSelection(id) {
    if (!state.selected.has(id)) return;
    state.selected.delete(id);
    saveSelection();
    refreshCardSelection(id);
    renderSelbar();
    const it = state.itemById.get(id);
    announce('Removed ' + (it ? it.name : 'item') + ' from selection.');
  }

  function clearSelection() {
    if (!state.selected.size) return;
    state.selected.clear();
    saveSelection();
    refreshAllVisibleCards();
    renderSelbar();
    announce('Selection cleared.');
  }

  function addAllRecommended() {
    let added = 0;
    for (const it of state.items) {
      if (it.verdict === VERDICT.REC && it.selectable && !state.selected.has(it.id)) {
        state.selected.add(it.id);
        added += 1;
      }
    }
    if (!added) return;
    saveSelection();
    refreshAllVisibleCards();
    renderSelbar();
    announce('Added ' + added + ' recommended item' + (added === 1 ? '' : 's') + ' to the selection.');
  }

  function onCheckboxChange(cb) {
    const card = cb.closest('.card');
    if (!card) return;
    const id = card.dataset.id;
    const item = state.itemById.get(id);
    if (!item || !item.selectable) { cb.checked = false; return; }
    if (cb.checked) {
      if (item.confirmRequired) {
        cb.checked = false;
        openCautionModal(item);
      } else if (addSelection(id)) {
        refreshCardSelection(id);
        renderSelbar();
        announce('Selected ' + item.name + '.');
      } else {
        cb.checked = false;
      }
    } else {
      state.selected.delete(id);
      saveSelection();
      refreshCardSelection(id);
      renderSelbar();
      announce('Removed ' + item.name + ' from selection.');
    }
  }

  function renderSelbar() {
    const chosen = selectedItems();
    const n = chosen.length;
    const recCount = chosen.filter((i) => i.verdict === VERDICT.REC).length;
    const cauCount = chosen.filter((i) => i.verdict === VERDICT.CAU).length;
    const sized = chosen.filter((i) => typeof i.sizeMB === 'number');
    const knownMB = sized.reduce((sum, i) => sum + i.sizeMB, 0);
    const unknownCount = n - sized.length;

    if (!n) {
      dom.selCount.textContent = 'No items selected';
      dom.selMeta.textContent = 'Tick recommended items, or caution items after confirming each warning. Locked items cannot be selected.';
    } else {
      dom.selCount.textContent = fmtNumber(n) + ' item' + (n === 1 ? '' : 's') + ' selected';
      let meta = recCount + ' recommended · ' + cauCount + ' caution';
      if (sized.length) meta += ' · known size ~' + fmtMB(knownMB);
      if (unknownCount) meta += ' (' + unknownCount + ' with unknown size excluded)';
      dom.selMeta.textContent = meta;
    }

    const frag = document.createDocumentFragment();
    chosen.forEach((it) => {
      frag.appendChild(el('span', { class: 'sel-chip', title: shortVerdict(it.verdict) + ': ' + it.name },
        el('span', { class: 'dot ' + verdictTone(it.verdict), 'aria-hidden': 'true' }),
        el('span', { class: 'name' }, it.name),
        el('button', {
          class: 'chip-x', type: 'button', dataset: { remove: it.id },
          'aria-label': 'Remove ' + it.name + ' from selection', title: 'Remove from selection',
        }, '×')));
    });
    dom.selChips.replaceChildren(frag);

    dom.submitSel.disabled = n === 0;
    dom.submitSel.textContent = n ? 'Review & submit (' + n + ')' : 'Review & submit';
    dom.clearSel.disabled = n === 0;

    const recSelectable = state.items.filter((i) => i.verdict === VERDICT.REC && i.selectable);
    const remaining = recSelectable.filter((i) => !state.selected.has(i.id)).length;
    dom.addRecommended.disabled = remaining === 0;
    dom.addRecommended.textContent = remaining === 0
      ? 'All ' + recSelectable.length + ' recommended selected'
      : 'Select all recommended (' + recSelectable.length + ')';
  }

  /* ---------- modals ---------- */

  function showModal(modalEl) {
    if (!state.modal) state.lastFocus = document.activeElement;
    state.modal = modalEl;
    dom.modalRoot.replaceChildren(modalEl);
    dom.modalRoot.hidden = false;
    document.documentElement.classList.add('modal-open');
    const target = modalEl.querySelector('[data-autofocus]') || modalEl.querySelector('button, input, [tabindex]');
    if (target) target.focus({ preventScroll: true });
  }

  function closeModal(force) {
    if (!state.modal) return;
    if (state.modalBusy && !force) return;
    dom.modalRoot.hidden = true;
    dom.modalRoot.replaceChildren();
    document.documentElement.classList.remove('modal-open');
    state.modal = null;
    const prev = state.lastFocus;
    state.lastFocus = null;
    if (prev && document.contains(prev) && typeof prev.focus === 'function') {
      try { prev.focus({ preventScroll: true }); } catch (err) { /* ignore */ }
    }
  }

  function trapTab(event) {
    if (!state.modal) return;
    const nodes = state.modal.querySelectorAll('button:not([disabled]), input:not([disabled]), summary, a[href]');
    const list = Array.from(nodes).filter((n) => !n.hidden && n.getAttribute('aria-hidden') !== 'true');
    if (!list.length) return;
    const first = list[0];
    const last = list[list.length - 1];
    if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
    else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
  }

  function openCautionModal(item) {
    const modal = el('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'cautionTitle' });
    modal.appendChild(el('div', { class: 'modal-head' },
      el('div', { class: 'modal-icon' }, svgIcon('warning')),
      el('div', null,
        el('h2', { id: 'cautionTitle' }, 'Add caution item to selection?'),
        el('p', { class: 'modal-sub' }, 'Optional item with trade-offs — confirm explicitly before adding it.'))));
    modal.appendChild(el('p', { class: 'modal-item-title' }, item.name));
    modal.appendChild(el('div', { class: 'fact-grid' },
      el('div', { class: 'fact' }, el('div', { class: 'k' }, 'Verdict'), el('div', { class: 'v' }, shortVerdict(item.verdict))),
      el('div', { class: 'fact' }, el('div', { class: 'k' }, 'Owner'), el('div', { class: 'v' }, item.owner || 'n/a')),
      el('div', { class: 'fact' }, el('div', { class: 'k' }, 'Risk'), el('div', { class: 'v' }, item.risk || 'low')),
      el('div', { class: 'fact' }, el('div', { class: 'k' }, 'Size'), el('div', { class: 'v' }, item.sizeLabel || 'size unknown')),
      el('div', { class: 'fact full' }, el('div', { class: 'k' }, 'Action if selected'), el('div', { class: 'v' }, item.action || '—')),
      el('div', { class: 'fact full' }, el('div', { class: 'k' }, 'Rollback'), el('div', { class: 'v' }, item.rollback || '—'))));
    modal.appendChild(el('h3', null, 'Why this is caution'));
    modal.appendChild(el('div', { class: 'quote-block' }, item.reason || ''));
    modal.appendChild(el('div', { class: 'modal-note warn', role: 'note' },
      'Only add this if the trade-off above is acceptable to you. You will be asked to confirm caution items again before the submission is recorded.'));
    modal.appendChild(el('div', { class: 'modal-actions' },
      el('button', { class: 'btn ghost', type: 'button', dataset: { modalAction: 'close' }, 'data-autofocus': true }, 'Cancel'),
      el('button', { class: 'btn caution', type: 'button', dataset: { modalAction: 'confirm-caution', id: item.id } }, 'Add to selection')));
    showModal(modal);
  }

  function submitLabel(n) {
    return 'Submit ' + fmtNumber(n) + ' selection' + (n === 1 ? '' : 's');
  }

  function openReviewModal() {
    const chosen = selectedItems();
    if (!chosen.length) return;
    const caution = chosen.filter((i) => i.confirmRequired || i.verdict === VERDICT.CAU);
    const recCount = chosen.filter((i) => i.verdict === VERDICT.REC).length;
    const cauCount = chosen.filter((i) => i.verdict === VERDICT.CAU).length;
    const sized = chosen.filter((i) => typeof i.sizeMB === 'number');
    const knownMB = sized.reduce((sum, i) => sum + i.sizeMB, 0);
    const unknownCount = chosen.length - sized.length;

    const modal = el('div', { class: 'modal wide', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'reviewTitle' });
    modal.appendChild(el('div', { class: 'modal-head' },
      el('div', { class: 'modal-icon info' }, svgIcon('info')),
      el('div', null,
        el('h2', { id: 'reviewTitle' }, 'Review & submit selection'),
        el('p', { class: 'modal-sub' }, 'Record your choices only — nothing is removed, disabled or uninstalled by submitting.'))));
    modal.appendChild(el('div', { class: 'modal-note' },
      'Pressing Submit records your intent as a JSON file under the app\'s submissions/ folder and nothing else. '
      + 'Changes begin only when you explicitly press Apply later: backups and rollback artifacts first, UAC only then, '
      + 'and no open app is ever closed. You can Cancel at any point during an apply without losing anything.'));

    const summary = el('div', { class: 'review-summary' },
      el('span', { class: 'sum-pill' }, fmtNumber(chosen.length) + ' item' + (chosen.length === 1 ? '' : 's')),
      el('span', { class: 'sum-pill' }, recCount + ' recommended'),
      el('span', { class: 'sum-pill' }, cauCount + ' caution'),
      sized.length ? el('span', { class: 'sum-pill' }, 'Known size ~' + fmtMB(knownMB)) : null,
      unknownCount ? el('span', { class: 'sum-pill' }, unknownCount + ' unknown size excluded') : null);
    modal.appendChild(summary);

    const list = el('div', { class: 'review-list' });
    state.categories.forEach((cat) => {
      const items = chosen.filter((it) => it.category === cat.id);
      if (!items.length) return;
      const group = el('div', { class: 'review-group' }, el('h4', null, cat.label + ' (' + items.length + ')'));
      items.forEach((it) => {
        const actionText = ACTION_LABELS[it.actionType] || it.actionType || 'No action';
        group.appendChild(el('div', { class: 'review-row' },
          el('span', { class: 'dot ' + verdictTone(it.verdict), 'aria-hidden': 'true' }),
          el('div', null,
            el('div', { class: 'review-name' }, it.name, it.confirmRequired ? el('span', { class: 'badge warn' }, 'Caution') : null),
            el('div', { class: 'review-action' }, 'Action: ' + actionText + (it.risk && it.risk !== 'none' ? ' · risk: ' + it.risk : ''))),
          el('span', { class: 'review-size' }, it.sizeLabel || 'size unknown')));
      });
      list.appendChild(group);
    });
    modal.appendChild(list);

    if (caution.length) {
      modal.appendChild(el('label', { class: 'confirm-line', for: 'reviewCautionConfirm' },
        el('input', { type: 'checkbox', id: 'reviewCautionConfirm' }),
        el('span', null, 'I understand the ' + caution.length + ' caution item' + (caution.length === 1 ? '' : 's')
          + ' above and want to include ' + (caution.length === 1 ? 'it' : 'them')
          + ' in this submission. I accept the trade-offs and rollback notes.')));
    }
    const optDefaults = (state.studio.settings && state.studio.settings.apply) || {};
    const optBlock = el('div', { class: 'opt-block' }, el('h3', null, 'Pre-apply options (saved with this submission)'));
    const optGrid = el('div', { class: 'opt-grid' });
    optGrid.appendChild(el('label', { class: 'opt' },
      el('span', { class: 'opt-label' }, 'Log level'),
      el('select', { id: 'revLogLevel', class: 'input' },
        el('option', { value: 'standard', selected: (optDefaults.logLevel || 'standard') === 'standard' }, 'Standard'),
        el('option', { value: 'verbose', selected: optDefaults.logLevel === 'verbose' }, 'Verbose (per-file cleanup lines)'))));
    optGrid.appendChild(el('label', { class: 'opt' },
      el('span', { class: 'opt-label' }, 'Keep recent runs'),
      el('input', { id: 'revKeepRuns', class: 'input', type: 'number', min: '1', max: '100',
        value: String(optDefaults.keepRecentRuns != null ? optDefaults.keepRecentRuns : 10) })));
    optGrid.appendChild(el('label', { class: 'opt check' },
      el('input', { id: 'revPrepareOnly', type: 'checkbox', checked: optDefaults.prepareOnly === true }),
      el('span', null, 'Prepare-only: write backups and stop (change nothing)')));
    optGrid.appendChild(el('label', { class: 'opt check' },
      el('input', { id: 'revOpenLogs', type: 'checkbox', checked: optDefaults.openLogsAfterApply === true }),
      el('span', null, 'Open the logs folder after apply')));
    optBlock.appendChild(optGrid);
    modal.appendChild(optBlock);
    modal.appendChild(el('div', { class: 'alert', id: 'reviewError', role: 'alert', hidden: true }));
    modal.appendChild(el('div', { class: 'modal-actions' },
      el('button', { class: 'btn ghost', type: 'button', dataset: { modalAction: 'close' }, disabled: false, 'data-autofocus': true }, 'Cancel'),
      el('button', {
        class: 'btn primary', type: 'button', id: 'reviewSubmitBtn', dataset: { modalAction: 'review-submit' },
        disabled: caution.length > 0,
      }, submitLabel(chosen.length))));
    showModal(modal);
  }

  function showReviewError(message, details, offerReload) {
    const box = document.getElementById('reviewError');
    if (!box) return;
    box.hidden = false;
    box.replaceChildren(el('div', null, message));
    if (Array.isArray(details) && details.length) {
      const ul = el('ul');
      details.slice(0, 12).forEach((d) => ul.appendChild(el('li', null, String(d))));
      if (details.length > 12) ul.appendChild(el('li', null, '…and ' + (details.length - 12) + ' more.'));
      box.appendChild(ul);
    }
    if (offerReload) {
      box.appendChild(el('div', null, el('button', {
        class: 'btn danger-ghost small', type: 'button', dataset: { modalAction: 'reload' },
      }, 'Reload dashboard')));
    }
    box.scrollIntoView({ block: 'nearest' });
  }

  async function submitReview() {
    if (state.modalBusy) return;
    const chosen = selectedItems();
    if (!chosen.length) { closeModal(true); return; }
    const caution = chosen.filter((i) => i.confirmRequired);
    const confirmBox = document.getElementById('reviewCautionConfirm');
    if (caution.length && (!confirmBox || !confirmBox.checked)) {
      showReviewError('Please tick the caution acknowledgement before submitting.');
      return;
    }
    const submitBtn = document.getElementById('reviewSubmitBtn');
    const cancelBtn = state.modal ? state.modal.querySelector('[data-modal-action="close"]') : null;
    const errorBox = document.getElementById('reviewError');
    if (errorBox) { errorBox.hidden = true; errorBox.replaceChildren(); }

    state.modalBusy = true;
    if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = 'Submitting…'; }
    if (cancelBtn) cancelBtn.disabled = true;

    let result = null;
    let failure = null;
    try {
      const res = await fetch('/api/submit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Debloat-Request': 'submit' },
        body: JSON.stringify({
          reportGeneratedAt: state.report.generatedAt,
          client: 'debloat-studio',
          items: chosen.map((it) => ({ id: it.id, confirmed: it.confirmRequired ? true : false })),
          options: readReviewOptions(),
        }),
      });
      let data = null;
      try { data = await res.json(); } catch (err) { data = null; }
      if (res.ok && data && data.ok) result = data;
      else failure = { status: res.status, data: data || { error: 'Unexpected server response (HTTP ' + res.status + ').' } };
    } catch (err) {
      failure = { status: 0, data: { error: 'Could not reach the local dashboard server. Is it still running?' } };
    }
    state.modalBusy = false;

    if (result) { onSubmissionSuccess(result); return; }
    if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = submitLabel(chosen.length); }
    if (cancelBtn) cancelBtn.disabled = false;
    const reload = failure && failure.status === 409;
    const message = (failure && failure.data && failure.data.error) || 'Submission failed.';
    showReviewError(message, failure && failure.data ? failure.data.details : null, reload);
  }

  function saveLastSubmission(sub) {
    state.lastSubmission = sub;
    try { sessionStorage.setItem('debloat-last-submission', JSON.stringify(sub)); } catch (err) { /* ignore */ }
  }

  function loadLastSubmission() {
    try {
      const raw = sessionStorage.getItem('debloat-last-submission');
      if (raw) state.lastSubmission = JSON.parse(raw);
    } catch (err) { /* ignore */ }
  }

  function renderLastSubmission() {
    const sub = state.lastSubmission;
    if (!sub || !sub.fileName) {
      dom.lastSubmission.hidden = true;
      dom.lastSubmission.replaceChildren();
      return;
    }
    const c = sub.counts || {};
    dom.lastSubmission.hidden = false;
    dom.lastSubmission.replaceChildren(
      el('strong', null, 'Last submission from this browser: '),
      el('code', null, sub.fileName),
      ' · ' + fmtLocalDate(sub.createdAt) + ' · ' + fmtNumber(c.total || 0) + ' item' + ((c.total || 0) === 1 ? '' : 's')
        + ' · intent recorded — press Apply to begin (nothing has been changed yet).');
  }

  async function onSubmissionSuccess(result) {
    const sub = {
      submissionId: result.submissionId || '',
      fileName: result.fileName || '',
      path: result.path || '',
      createdAt: result.createdAt || '',
      counts: result.counts || {},
      options: result.options || {},
    };
    saveLastSubmission(sub);
    // Selections are deliberately PRESERVED: the user may still adjust them,
    // re-submit, or press Apply. Cancel during an apply also preserves them.
    renderLastSubmission();
    await refreshState();

    const c = result.counts || {};
    const o = result.options || {};
    const modal = el('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'successTitle' });
    const wrap = el('div', { class: 'success-wrap' });
    wrap.appendChild(el('div', { class: 'success-icon' }, svgIcon('check')));
    wrap.appendChild(el('h2', { id: 'successTitle' }, 'Intent recorded'));
    wrap.appendChild(el('p', null, 'Your selection has been recorded. No system changes have been made — nothing was removed, disabled, uninstalled or closed. Your ticked items stay selected so you can keep reviewing or adjust them.'));
    const summary = el('div', { class: 'review-summary' },
      el('span', { class: 'sum-pill' }, fmtNumber(c.total || 0) + ' item' + ((c.total || 0) === 1 ? '' : 's')),
      el('span', { class: 'sum-pill' }, (c.recommended || 0) + ' recommended'),
      el('span', { class: 'sum-pill' }, (c.caution || 0) + ' caution (confirmed)'),
      c.knownSizeMB ? el('span', { class: 'sum-pill' }, 'Known size ~' + fmtMB(c.knownSizeMB)) : null,
      o.prepareOnly ? el('span', { class: 'sum-pill' }, 'prepare-only') : null);
    wrap.appendChild(summary);
    wrap.appendChild(el('div', { class: 'file-box' },
      el('div', { class: 'file-label' }, 'Submission file'),
      el('code', null, result.fileName || ''),
      el('code', { class: 'file-path' }, result.path || '')));
    wrap.appendChild(el('p', null, 'Next step: press Apply in the bar above when you are ready. The engine re-validates every item against live state, writes backups/rollback artifacts first, requests UAC only then, and applies the approved changes without closing any open app. Cancel stops safely at the next point and preserves this report, your selections and your settings.'));
    wrap.appendChild(el('div', { class: 'modal-actions' },
      el('button', { class: 'btn primary', type: 'button', dataset: { modalAction: 'close' }, 'data-autofocus': true }, 'Got it')));
    modal.appendChild(wrap);
    showModal(modal);
    announce('Intent recorded. Nothing has been changed. Press Apply when ready.');
  }

  /* ---------- studio: scan / apply / runs / settings ---------- */

  async function apiJson(path, opts) {
    const res = await fetch(path, opts || { cache: 'no-store' });
    let data = null;
    try { data = await res.json(); } catch (err) { data = null; }
    if (!res.ok || !data || data.ok === false) {
      const err = new Error((data && data.error) || ('HTTP ' + res.status));
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  async function mutation(path, header, body) {
    return apiJson(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Debloat-Request': header },
      body: JSON.stringify(body || {}),
    });
  }

  function renderStagePill(st) {
    const pill = dom.stagePill;
    const text = dom.stagePillText;
    if (!pill || !text) return;
    pill.classList.remove('is-busy', 'is-active');
    let label = 'No scan yet';
    if (st.apply && st.apply.state === 'running') {
      label = st.apply.cancelRequested ? 'Cancelling apply…' : 'Apply in progress…';
      pill.classList.add('is-busy');
    } else if (st.scan && st.scan.state === 'running') {
      label = st.scan.state === 'cancelling' ? 'Cancelling scan…' : 'Scanning…';
      pill.classList.add('is-busy');
    } else if (st.scan && st.scan.state === 'error') {
      label = 'Scan failed';
    } else if (st.hasReport) {
      label = 'Report ready';
      pill.classList.add('is-active');
    }
    text.textContent = label;
    const busy = (st.scan && st.scan.state === 'running') || (st.apply && st.apply.state === 'running');
    if (dom.scanBtn) dom.scanBtn.disabled = !!busy;
    if (dom.scanBtn) dom.scanBtn.textContent = busy ? 'Working…' : 'Scan now';
  }

  const SCAN_PHASE_TEXT = {
    starting: 'Starting…',
    collecting: 'Collecting system evidence (read-only)…',
    usage: 'Reading usage counters (read-only)…',
    building: 'Building the evidence report…',
  };

  function renderScanBar(st) {
    const bar = dom.scanBar;
    if (!bar) return;
    const scan = st.scan || {};
    if (scan.state === 'idle' || scan.state === 'done') { bar.hidden = true; bar.replaceChildren(); return; }
    bar.hidden = false;
    bar.className = 'job-bar scan' + (scan.state === 'error' ? ' is-error' : '') + (scan.state === 'cancelled' ? ' is-cancelled' : '');
    const phaseText = SCAN_PHASE_TEXT[scan.phase] || 'Working…';
    bar.appendChild(el('div', { class: 'job-main' },
      el('strong', null,
        scan.state === 'running' ? (scan.state === 'cancelling' ? 'Cancelling scan…' : 'Scan in progress')
          : (scan.state === 'error' ? 'Scan failed' : 'Scan cancelled')),
      el('span', { class: 'job-sub' },
        scan.state === 'error'
          ? ((scan.error || 'Unknown error') + (scan.logFile ? ' · ' + scan.logFile : ''))
          : phaseText)));
    const actions = [];
    if (scan.state === 'running' && scan.state !== 'cancelling') {
      actions.push(el('button', { class: 'btn danger small', type: 'button', dataset: { studioAction: 'scan-cancel' } }, 'Cancel scan'));
    }
    if (scan.state === 'error' || scan.state === 'cancelled') {
      actions.push(el('button', { class: 'btn small', type: 'button', dataset: { studioAction: 'scan-retry' } }, 'Scan again'));
    }
    if (actions.length) bar.appendChild(el('div', { class: 'job-actions' }, actions));
  }

  function applyResultTitle(ap) {
    if (ap.prepareOnly) return 'Prepare-only run finished — backups written, nothing changed.';
    switch (ap.status) {
      case 'completed': return 'Apply completed.';
      case 'completed-with-failures': return 'Apply completed with some failures (see logs).';
      case 'cancelled': return 'Apply cancelled at a safe point. Report, selections and settings are preserved.';
      case 'aborted': case 'aborted-safety': return 'Apply aborted by a safety check (drift detected). No further changes made.';
      case 'elevation-cancelled': return 'UAC elevation was cancelled — no changes were made.';
      case 'validation-failed': return 'Validation failed — no changes were made.';
      case 'prepare-failed': return 'Prepare phase failed — no changes were made.';
      case 'nothing-to-apply': return 'Nothing to apply — every item was already handled.';
      case 'launcher-error': return 'Apply could not be started.';
      default: return 'Apply finished (' + (ap.status || 'unknown') + ').';
    }
  }

  function renderApplyBar(st) {
    const bar = dom.applyBar;
    if (!bar) return;
    const ap = st.apply || {};
    const sub = st.latestSubmission;
    bar.replaceChildren();
    if (ap.state === 'running') {
      bar.hidden = false;
      bar.className = 'job-bar apply is-running';
      bar.appendChild(el('div', { class: 'job-main' },
        el('strong', null, ap.prepareOnly ? 'Preparing backups (prepare-only)…' : 'Apply in progress…'),
        el('span', { class: 'job-sub' }, ap.cancelRequested
          ? 'Cancellation requested — the engine stops at the next safe point. Your scan results, selections and settings are preserved.'
          : 'Backups and rollback artifacts are written before any change. UAC may prompt. No open app is closed.')));
      bar.appendChild(el('div', { class: 'job-actions' },
        el('button', { class: 'btn danger', type: 'button', dataset: { studioAction: 'apply-cancel' }, disabled: !!ap.cancelRequested || null },
          ap.cancelRequested ? 'Cancelling…' : 'Cancel')));
      return;
    }
    if (ap.state === 'done') {
      bar.hidden = false;
      bar.className = 'job-bar apply is-done' + (ap.status === 'cancelled' ? ' is-cancelled' : (ap.error ? ' is-error' : ''));
      const s = ap.summary || {};
      const bits = [];
      if (s.total != null) bits.push(s.total + ' item' + (s.total === 1 ? '' : 's'));
      if (s.applied) bits.push(s.applied + ' applied');
      if (s.failed) bits.push(s.failed + ' failed');
      if (s.cancelled) bits.push(s.cancelled + ' cancelled/skipped');
      if (s.skippedLive) bits.push(s.skippedLive + ' skipped (state changed)');
      if (s.skippedBackup) bits.push(s.skippedBackup + ' skipped (backup failed)');
      bar.appendChild(el('div', { class: 'job-main' },
        el('strong', null, applyResultTitle(ap)),
        el('span', { class: 'job-sub' },
          bits.join(' · ') + (ap.runId ? ' · run ' + ap.runId : '') + (ap.error ? ' · ' + ap.error : ''))));
      const actions = [];
      if (ap.runId) {
        actions.push(el('button', { class: 'btn ghost small', type: 'button', dataset: { studioAction: 'apply-logs' } }, 'View logs'));
        actions.push(el('button', { class: 'btn ghost small', type: 'button', dataset: { studioAction: 'apply-runs' } }, 'Runs & rollback'));
      }
      actions.push(el('button', { class: 'btn ghost small', type: 'button', dataset: { studioAction: 'apply-dismiss' } }, 'Dismiss'));
      bar.appendChild(el('div', { class: 'job-actions' }, actions));
      return;
    }
    if (sub && sub.counts && sub.counts.total) {
      bar.hidden = false;
      bar.className = 'job-bar apply is-pending';
      const c = sub.counts;
      const o = sub.options || {};
      bar.appendChild(el('div', { class: 'job-main' },
        el('strong', null, 'Intent recorded — nothing has been changed yet.'),
        el('span', { class: 'job-sub' },
          fmtNumber(c.total || 0) + ' item' + ((c.total || 0) === 1 ? '' : 's')
          + ' · ' + (c.recommended || 0) + ' recommended · ' + (c.caution || 0) + ' caution'
          + (c.knownSizeMB ? ' · known size ~' + fmtMB(c.knownSizeMB) : '')
          + ' · log: ' + (o.logLevel || 'standard')
          + (o.prepareOnly ? ' · prepare-only' : '')
          + ' · keep runs: ' + (o.keepRecentRuns != null ? o.keepRecentRuns : 10))));
      bar.appendChild(el('div', { class: 'job-actions' },
        el('button', { class: 'btn primary', type: 'button', dataset: { studioAction: 'apply-now' } },
          o.prepareOnly ? 'Prepare backups only' : 'Apply now'),
        el('button', { class: 'btn ghost small', type: 'button', dataset: { studioAction: 'apply-runs' } }, 'Runs')));
      return;
    }
    bar.hidden = true;
  }

  async function refreshState(opts) {
    const o = opts || {};
    const st0 = state.studio;
    try {
      const st = await apiJson('/api/state');
      const scanWasRunning = st0.scan && st0.scan.state === 'running';
      st0.scan = st.scan;
      st0.apply = st.apply;
      st0.hasReport = !!st.hasReport;
      st0.latestSubmission = st.latestSubmission || null;
      const reportChanged = !!st.reportGeneratedAt && st.reportGeneratedAt !== st0.reportGeneratedAt;
      st0.reportGeneratedAt = st.reportGeneratedAt || null;
      renderStagePill(st0);
      renderScanBar(st0);
      renderApplyBar(st0);
      if (st.scan && st.scan.state === 'running' && dom.loadError) dom.loadError.hidden = true;
      if (st.apply && st.apply.state === 'done' && st.apply.runId && st0.lastApplyDoneRunId !== st.apply.runId) {
        st0.lastApplyDoneRunId = st.apply.runId;
        renderRuns();
      }
      if (state.booted && ((scanWasRunning && st.scan && st.scan.state === 'done') || reportChanged)) {
        await loadReport();
      } else if (!state.booted && st0.hasReport && !(st.scan && st.scan.state === 'running')) {
        await loadReport();
      }
      return st;
    } catch (err) {
      if (dom.stagePillText) dom.stagePillText.textContent = 'Server offline';
      return null;
    }
  }

  async function startScanClick() {
    const st = state.studio;
    if (st.scan && st.scan.state === 'running') return;
    try {
      await mutation('/api/scan', 'scan', {});
      announce('Scan started. This is read-only; nothing is changed.');
      await refreshState();
      schedulePoll();
    } catch (err) {
      alert('Could not start the scan: ' + err.message);
    }
  }

  async function cancelScanClick() {
    try { await mutation('/api/scan/cancel', 'scan-cancel', {}); announce('Scan cancellation requested.'); }
    catch (err) { alert('Could not cancel the scan: ' + err.message); }
    await refreshState();
  }

  function applyNowClick() {
    const sub = state.studio.latestSubmission;
    if (!sub) return;
    openApplyConfirmModal(sub);
  }

  function openApplyConfirmModal(sub) {
    const c = sub.counts || {};
    const o = sub.options || {};
    const modal = el('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'applyTitle' });
    modal.appendChild(el('div', { class: 'modal-head' },
      el('div', { class: 'modal-icon' + (o.prepareOnly ? ' info' : '') }, svgIcon(o.prepareOnly ? 'info' : 'warning')),
      el('div', null,
        el('h2', { id: 'applyTitle' }, o.prepareOnly ? 'Prepare backups only?' : 'Apply the recorded selection?'),
        el('p', { class: 'modal-sub' }, o.prepareOnly
          ? 'Backups and rollback artifacts will be written. No system changes will be made.'
          : 'Backups are written first, then UAC is requested, then only the approved actions run.'))));
    modal.appendChild(el('div', { class: 'review-summary' },
      el('span', { class: 'sum-pill' }, fmtNumber(c.total || 0) + ' item' + ((c.total || 0) === 1 ? '' : 's')),
      el('span', { class: 'sum-pill' }, (c.recommended || 0) + ' recommended'),
      el('span', { class: 'sum-pill' }, (c.caution || 0) + ' caution (confirmed)'),
      c.knownSizeMB ? el('span', { class: 'sum-pill' }, 'Known size ~' + fmtMB(c.knownSizeMB)) : null));
    modal.appendChild(el('div', { class: 'modal-note' + (o.prepareOnly ? '' : ' warn') },
      o.prepareOnly
        ? 'Prepare-only mode: the engine validates, re-checks live state and writes backups under backups/, then stops. Nothing is changed. Turn prepare-only off in the submission options to apply for real.'
        : 'Safety: every item is re-validated against live state, backups/rollback are written before any change, no open app is closed or terminated, and Cancel stops at the next safe point while preserving your report, selections and settings.'));
    if (!o.prepareOnly) {
      modal.appendChild(el('label', { class: 'confirm-line', for: 'applyConfirm' },
        el('input', { type: 'checkbox', id: 'applyConfirm' }),
        el('span', null, 'I understand what will change and I approve applying the recorded selection now.')));
    }
    modal.appendChild(el('div', { class: 'alert', id: 'applyError', role: 'alert', hidden: true }));
    modal.appendChild(el('div', { class: 'modal-actions' },
      el('button', { class: 'btn ghost', type: 'button', dataset: { modalAction: 'close' }, 'data-autofocus': true }, 'Cancel'),
      el('button', {
        class: 'btn ' + (o.prepareOnly ? 'primary' : 'danger'), type: 'button',
        id: 'applyGoBtn', dataset: { modalAction: 'apply-go' },
        disabled: !o.prepareOnly || null,
      }, o.prepareOnly ? 'Prepare backups' : 'Apply now')));
    showModal(modal);
    if (!o.prepareOnly) {
      const box = modal.querySelector('#applyConfirm');
      const btn = modal.querySelector('#applyGoBtn');
      if (box && btn) box.addEventListener('change', () => { btn.disabled = !box.checked; });
    }
  }

  async function doApply() {
    if (state.modalBusy) return;
    const sub = state.studio.latestSubmission;
    if (!sub) return;
    state.modalBusy = true;
    const btn = document.getElementById('applyGoBtn');
    if (btn) { btn.disabled = true; btn.textContent = 'Starting…'; }
    try {
      await mutation('/api/apply', 'apply', { submissionId: sub.submissionId });
      closeModal(true);
      announce('Apply started.');
      await refreshState();
      schedulePoll();
    } catch (err) {
      state.modalBusy = false;
      const box = document.getElementById('applyError');
      if (box) { box.hidden = false; box.replaceChildren(el('div', null, err.message || 'Apply could not be started.')); }
      if (btn) {
        btn.disabled = false;
        btn.textContent = sub.options && sub.options.prepareOnly ? 'Prepare backups' : 'Apply now';
      }
    }
  }

  async function cancelApplyClick() {
    try { await mutation('/api/apply/cancel', 'apply-cancel', {}); announce('Cancellation requested.'); }
    catch (err) { alert('Could not cancel: ' + err.message); }
    await refreshState();
  }

  async function renderRuns() {
    const body = dom.runsBody;
    if (!body) return;
    body.replaceChildren(el('p', { class: 'muted' }, 'Loading runs…'));
    try {
      const data = await apiJson('/api/runs');
      state.studio.runs = data.runs || [];
      const runs = state.studio.runs;
      if (!runs.length) {
        body.replaceChildren(el('p', { class: 'muted' },
          'No apply runs yet. Backups and rollback artifacts appear here after the first Apply.'));
        return;
      }
      const table = el('table', { class: 'mini-table runs-table' });
      table.appendChild(el('thead', null, el('tr', null,
        ['Run', 'Created', 'Status', 'Items', 'Actions'].map((h) => el('th', null, h)))));
      const tbody = el('tbody');
      runs.forEach((r) => {
        const c = r.counts || {};
        const s = r.applySummary || {};
        const items = [
          c.total != null ? c.total + ' total' : null,
          s.applied ? s.applied + ' applied' : null,
          s.failed ? s.failed + ' failed' : null,
          s.cancelled ? s.cancelled + ' cancelled' : null,
        ].filter(Boolean).join(' · ');
        tbody.appendChild(el('tr', null,
          el('td', null, el('code', null, r.runId)),
          el('td', null, r.createdAt ? fmtLocalDate(r.createdAt) : '—'),
          el('td', null, el('span', {
            class: 'badge ' + (r.status === 'completed' ? 'v-rec' : (r.status === 'cancelled' ? 'v-hold' : 'v-caution')),
          }, String(r.status || 'unknown'))),
          el('td', null, items || '—'),
          el('td', null, el('div', { class: 'row-actions' },
            el('button', { class: 'btn ghost small', type: 'button', dataset: { runAction: 'log-prepare', run: r.runId } }, 'Prepare log'),
            el('button', { class: 'btn ghost small', type: 'button', dataset: { runAction: 'log-apply', run: r.runId } }, 'Apply log'),
            r.hasRollback ? el('button', { class: 'btn danger-ghost small', type: 'button', dataset: { runAction: 'rollback', run: r.runId } }, 'Rollback…') : null))));
      });
      table.appendChild(tbody);
      body.replaceChildren(table);
    } catch (err) {
      body.replaceChildren(el('p', { class: 'muted' }, 'Could not load runs: ' + err.message));
    }
  }

  async function openLogModal(runId, phase) {
    const modal = el('div', { class: 'modal wide', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'logTitle' });
    modal.appendChild(el('div', { class: 'modal-head' },
      el('div', null,
        el('h2', { id: 'logTitle' }, runId + ' — ' + phase + ' log'),
        el('p', { class: 'modal-sub' }, 'Loading…'))));
    const pre = el('pre', { class: 'log-viewer' }, 'Loading…');
    modal.appendChild(pre);
    modal.appendChild(el('div', { class: 'modal-actions' },
      el('button', { class: 'btn ghost', type: 'button', dataset: { modalAction: 'close' }, 'data-autofocus': true }, 'Close')));
    showModal(modal);
    try {
      const data = await apiJson('/api/runs/log?runId=' + encodeURIComponent(runId) + '&phase=' + encodeURIComponent(phase));
      const sub = modal.querySelector('.modal-sub');
      if (sub) sub.textContent = data.path + (data.truncated ? ' (showing tail)' : '');
      pre.textContent = data.text || '(empty log)';
    } catch (err) {
      pre.textContent = 'Could not load the log: ' + err.message;
    }
  }

  function rollbackClick(runId) {
    const modal = el('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'rbTitle' });
    modal.appendChild(el('div', { class: 'modal-head' },
      el('div', { class: 'modal-icon' }, svgIcon('warning')),
      el('div', null,
        el('h2', { id: 'rbTitle' }, 'Rollback run ' + runId + '?'),
        el('p', { class: 'modal-sub' }, 'An elevated PowerShell window will open (UAC prompt).'))));
    modal.appendChild(el('div', { class: 'modal-note warn' },
      'Rollback restores what it can automatically (startup entries, RunOnce, shortcuts, tasks, service start mode, staged AppX packages). Uninstalls and cleanup are manual or irreversible by design — the window prints [MANUAL]/[IRREVERSIBLE] steps. Review the window output before closing it.'));
    modal.appendChild(el('div', { class: 'alert', id: 'rbError', role: 'alert', hidden: true }));
    modal.appendChild(el('div', { class: 'modal-actions' },
      el('button', { class: 'btn ghost', type: 'button', dataset: { modalAction: 'close' }, 'data-autofocus': true }, 'Cancel'),
      el('button', { class: 'btn danger', type: 'button', dataset: { modalAction: 'rollback-go', run: runId } }, 'Launch rollback')));
    showModal(modal);
  }

  async function doRollback(runId, btn) {
    if (state.modalBusy) return;
    state.modalBusy = true;
    if (btn) { btn.disabled = true; btn.textContent = 'Launching…'; }
    try {
      const data = await mutation('/api/rollback', 'rollback', { runId: runId, confirm: true });
      closeModal(true);
      announce(data.message || 'Rollback launched.');
      alert(data.message || 'Rollback launched in an elevated window.');
    } catch (err) {
      state.modalBusy = false;
      const box = document.getElementById('rbError');
      if (box) { box.hidden = false; box.replaceChildren(el('div', null, err.message)); }
      if (btn) { btn.disabled = false; btn.textContent = 'Launch rollback'; }
    }
  }

  function openSettingsModal() {
    const s = (state.studio.settings && state.studio.settings.apply) || {};
    const modal = el('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'setTitle' });
    modal.appendChild(el('div', { class: 'modal-head' },
      el('div', null,
        el('h2', { id: 'setTitle' }, 'Settings & defaults'),
        el('p', { class: 'modal-sub' }, 'Defaults for new submissions. Saved on this PC under data/settings.json.'))));
    const grid = el('div', { class: 'opt-grid' });
    grid.appendChild(el('label', { class: 'opt' },
      el('span', { class: 'opt-label' }, 'Log level'),
      el('select', { id: 'setLogLevel', class: 'input' },
        el('option', { value: 'standard', selected: (s.logLevel || 'standard') === 'standard' }, 'Standard'),
        el('option', { value: 'verbose', selected: s.logLevel === 'verbose' }, 'Verbose (per-file cleanup lines)'))));
    grid.appendChild(el('label', { class: 'opt' },
      el('span', { class: 'opt-label' }, 'Keep recent runs'),
      el('input', { id: 'setKeepRuns', class: 'input', type: 'number', min: '1', max: '100',
        value: String(s.keepRecentRuns != null ? s.keepRecentRuns : 10) })));
    grid.appendChild(el('label', { class: 'opt check' },
      el('input', { id: 'setPrepareDefault', type: 'checkbox', checked: s.prepareOnly === true }),
      el('span', null, 'Default new submissions to prepare-only (write backups, change nothing)')));
    grid.appendChild(el('label', { class: 'opt check' },
      el('input', { id: 'setOpenLogs', type: 'checkbox', checked: s.openLogsAfterApply === true }),
      el('span', null, 'Open the logs folder after an apply finishes')));
    modal.appendChild(grid);
    modal.appendChild(el('div', { class: 'alert', id: 'setError', role: 'alert', hidden: true }));
    modal.appendChild(el('div', { class: 'modal-actions' },
      el('button', { class: 'btn ghost', type: 'button', dataset: { modalAction: 'close' }, 'data-autofocus': true }, 'Cancel'),
      el('button', { class: 'btn primary', type: 'button', dataset: { modalAction: 'settings-save' } }, 'Save settings')));
    showModal(modal);
  }

  async function saveSettingsClick() {
    const lvlEl = document.getElementById('setLogLevel');
    const keepEl = document.getElementById('setKeepRuns');
    const prepEl = document.getElementById('setPrepareDefault');
    const logsEl = document.getElementById('setOpenLogs');
    const keep = parseInt(keepEl && keepEl.value, 10);
    try {
      const res = await fetch('/api/settings', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', 'X-Debloat-Request': 'settings' },
        body: JSON.stringify({
          apply: {
            logLevel: lvlEl && lvlEl.value === 'verbose' ? 'verbose' : 'standard',
            keepRecentRuns: isFinite(keep) ? keep : 10,
            prepareOnly: !!(prepEl && prepEl.checked),
            openLogsAfterApply: !!(logsEl && logsEl.checked),
          },
        }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok || !data || data.ok === false) throw new Error((data && data.error) || 'HTTP ' + res.status);
      state.studio.settings = data.settings;
      closeModal(true);
      announce('Settings saved.');
    } catch (err) {
      const box = document.getElementById('setError');
      if (box) { box.hidden = false; box.replaceChildren(el('div', null, err.message)); }
    }
  }

  function readReviewOptions() {
    const lvlEl = document.getElementById('revLogLevel');
    const keepEl = document.getElementById('revKeepRuns');
    const prepEl = document.getElementById('revPrepareOnly');
    const logsEl = document.getElementById('revOpenLogs');
    const keep = parseInt(keepEl && keepEl.value, 10);
    return {
      logLevel: lvlEl && lvlEl.value === 'verbose' ? 'verbose' : 'standard',
      keepRecentRuns: isFinite(keep) ? Math.max(1, Math.min(100, keep)) : 10,
      prepareOnly: !!(prepEl && prepEl.checked),
      openLogsAfterApply: !!(logsEl && logsEl.checked),
    };
  }

  function bindStudioEvents() {
    const st = state.studio;
    if (st.eventsBound) return;
    st.eventsBound = true;
    if (dom.scanBtn) dom.scanBtn.addEventListener('click', startScanClick);
    if (dom.scanFromError) dom.scanFromError.addEventListener('click', startScanClick);
    if (dom.settingsBtn) dom.settingsBtn.addEventListener('click', openSettingsModal);
    if (dom.refreshRuns) dom.refreshRuns.addEventListener('click', renderRuns);
    const runsPanel = dom.runsBody ? dom.runsBody.closest('details') : null;
    if (runsPanel) runsPanel.addEventListener('toggle', () => { if (runsPanel.open) renderRuns(); });
    const jobClick = (e) => {
      const btn = e.target.closest('[data-studio-action]');
      if (!btn || btn.disabled) return;
      const action = btn.dataset.studioAction;
      if (action === 'scan-cancel') cancelScanClick();
      else if (action === 'scan-retry') startScanClick();
      else if (action === 'apply-cancel') cancelApplyClick();
      else if (action === 'apply-now') applyNowClick();
      else if (action === 'apply-logs') {
        const rid = state.studio.apply && state.studio.apply.runId;
        if (rid) openLogModal(rid, 'apply');
      } else if (action === 'apply-runs') {
        const panel = dom.runsBody && dom.runsBody.closest('details');
        if (panel) { panel.open = true; try { panel.scrollIntoView({ block: 'nearest' }); } catch (err) { /* ignore */ } }
        renderRuns();
      } else if (action === 'apply-dismiss') {
        state.studio.apply = { state: 'idle' };
        renderApplyBar(state.studio);
      }
    };
    if (dom.scanBar) dom.scanBar.addEventListener('click', jobClick);
    if (dom.applyBar) dom.applyBar.addEventListener('click', jobClick);
    if (dom.runsBody) dom.runsBody.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-run-action]');
      if (!btn || btn.disabled) return;
      const action = btn.dataset.runAction;
      const runId = btn.dataset.run;
      if (action === 'log-prepare') openLogModal(runId, 'prepare');
      else if (action === 'log-apply') openLogModal(runId, 'apply');
      else if (action === 'rollback') rollbackClick(runId);
    });
  }

  function schedulePoll() {
    const st = state.studio;
    if (st.pollTimer) { clearTimeout(st.pollTimer); st.pollTimer = null; }
    const busy = (st.scan && (st.scan.state === 'running' || st.scan.state === 'cancelling'))
      || (st.apply && st.apply.state === 'running');
    st.pollTimer = setTimeout(async () => {
      st.pollTimer = null;
      await refreshState();
      schedulePoll();
    }, busy ? 1500 : 12000);
  }

  async function initStudio() {
    bindStudioEvents();
    try {
      state.studio.settings = await apiJson('/api/settings');
    } catch (err) {
      state.studio.settings = null;
    }
    await refreshState();
    schedulePoll();
  }

  function showNoScan(message) {
    if (!dom.loadError) return;
    dom.appBody.hidden = true;
    dom.lastSubmission.hidden = true;
    dom.statGrid.replaceChildren();
    dom.heroSub.textContent = 'No scan report yet.';
    dom.loadErrorTitle.textContent = 'No scan yet';
    dom.loadErrorText.textContent = message || 'Run the one-click read-only scan to collect evidence. Scanning never changes anything.';
    dom.scanFromError.hidden = false;
    dom.loadError.hidden = false;
  }

  /* ---------- static info panels ---------- */

  function renderStaticInfo() {
    const report = state.report;
    const host = report.host || {};
    const sys = host.system || {};
    dom.hostPill.textContent = [sys.computerName, sys.userName].filter(Boolean).join(' · ');
    document.title = 'Debloat Studio · ' + (sys.computerName || 'Local scan');
    dom.heroSub.textContent = 'Evidence-based classification of ' + fmtNumber(state.items.length)
      + ' items across Store apps, installed programs, startup, tasks, cleanup, services, drivers and running processes. Report generated '
      + fmtLocalDate(report.generatedAt) + ' · read-only scan.';

    const summary = report.summary || {};
    const by = summary.byVerdict || {};
    const reviewCount = state.items.filter(VERDICT_TESTS.review).length;
    const stats = [
      { verdict: 'review', tone: 'v-review', label: 'Needs review', num: reviewCount,
        sub: fmtNumber(summary.selectableTotal || 0) + ' selectable · ' + fmtNumber(summary.onHold || 0) + ' on hold' },
      { verdict: 'recommended', tone: 'v-rec', label: 'Recommended', num: by[VERDICT.REC] || 0,
        sub: fmtNumber(summary.selectableRecommended || 0) + ' selectable now' },
      { verdict: 'caution', tone: 'v-caution', label: 'Caution', num: by[VERDICT.CAU] || 0,
        sub: fmtNumber(summary.selectableCaution || 0) + ' selectable after confirming' },
      { verdict: 'hold', tone: 'v-hold', label: 'On hold', num: by[VERDICT.HOLD] || 0,
        sub: 'locked · fail-closed' },
      { verdict: 'kept', tone: 'v-keep', label: 'Kept', num: summary.lockedKeep || 0,
        sub: 'locked · required or in use' },
    ];
    const frag = document.createDocumentFragment();
    stats.forEach((s) => {
      frag.appendChild(el('button', {
        class: 'stat', type: 'button', dataset: { verdict: s.verdict }, 'aria-pressed': 'false',
        title: 'Show ' + s.label.toLowerCase() + ' items',
      },
        el('div', { class: 'stat-top' },
          el('span', { class: 'stat-label' }, s.label),
          el('span', { class: 'stat-dot ' + s.tone, 'aria-hidden': 'true' })),
        el('div', { class: 'stat-num' }, fmtNumber(s.num)),
        el('div', { class: 'stat-sub' }, s.sub)));
    });
    dom.statGrid.replaceChildren(frag);
    renderLegend();
    renderMethodology();
    renderLimitations();
    renderTelemetry();
  }

  function renderLegend() {
    const report = state.report;
    const frag = document.createDocumentFragment();
    frag.appendChild(el('p', null, 'Every classified item carries exactly one verdict. Only BLOAT-RECOMMENDED and BLOAT-CAUTION items can be ticked; everything else is locked.'));
    const legend = el('div', { class: 'legend-list' });
    (report.verdictDefinitions || []).forEach((vd) => {
      legend.appendChild(el('div', { class: 'legend-row' },
        el('span', { class: 'badge ' + verdictTone(vd.verdict) }, shortVerdict(vd.verdict)),
        el('span', { class: 'desc' }, vd.definition || '')));
    });
    frag.appendChild(legend);
    frag.appendChild(el('h3', null, 'Status notes'));
    const notes = el('ul');
    [
      'Already disabled — the startup entry or task was already switched off. It is listed for transparency, has no checkbox and needs no action.',
      'Needs confirmation — selecting a caution item opens a warning describing the trade-off, risk, action and rollback. Caution items are confirmed again before the submission is recorded.',
      'Locked — kept and on-hold items have no checkbox. Unknown or unverified things fail closed (UNKNOWN-HOLD), and live processes are never terminated.',
    ].forEach((t) => notes.appendChild(el('li', null, t)));
    frag.appendChild(notes);
    frag.appendChild(el('h3', null, 'How the studio flow works'));
    const steps = el('ul');
    [
      'Press Scan now. The scan is read-only: it collects evidence (registry, AppX metadata, services, tasks, startup, processes, disk footprints, usage counters) and builds report.json. Nothing is changed.',
      'Tick the items you approve. Selections are kept in this browser (localStorage) for this report only, and survive page reloads and cancellations.',
      'Press Review & submit, set the pre-apply options (log level, keep-recent-runs, prepare-only, open-logs) and confirm caution items. Submit records your intent as a JSON file under submissions/ — still nothing changed.',
      'Press Apply when you are ready. The engine re-validates every item against live state, writes backups/rollback artifacts first, requests UAC only then, and applies approved actions without closing any open app.',
      'Cancel stops cooperatively at the next safe point (between items/files, never mid-action). Your scan report, selections and settings are always preserved.',
    ].forEach((t) => steps.appendChild(el('li', null, t)));
    frag.appendChild(steps);
    dom.legendBody.replaceChildren(frag);
  }

  function renderMethodology() {
    const report = state.report;
    const scan = report.scan || {};
    const frag = document.createDocumentFragment();
    frag.appendChild(el('p', null,
      'Scan window: ' + (scan.startedAt || 'unknown') + ' → ' + (scan.finishedAt || 'unknown')
      + (scan.durationSeconds != null ? ' (' + scan.durationSeconds + ' s)' : '')
      + '. Collector: ' + (scan.collector || 'unknown') + '. Usage counters: ' + (scan.usageTool || 'unknown')
      + (scan.usageCollectedAt ? ' collected ' + scan.usageCollectedAt : '') + '.'));
    if (scan.rawCounts) {
      const parts = Object.entries(scan.rawCounts).map(([k, v]) => humanKey(k) + ': ' + fmtNumber(v));
      frag.appendChild(el('p', null, 'Raw items: ' + parts.join(' · ') + '.'));
    }
    const wm = (report.win11Debloat && report.win11Debloat.meta) || {};
    frag.appendChild(el('p', null,
      'Win11Debloat reference data: ' + (wm.loaded
        ? 'loaded (' + wm.appEntries + ' app entries) from ' + (wm.referencePath || 'reference path')
        : 'not loaded (rules remain explicit and fail-closed)')
      + '. Reference data was read only; no Win11Debloat script was executed.'));
    const list = el('ul');
    (report.methodology || []).forEach((t) => list.appendChild(el('li', null, t)));
    frag.appendChild(list);
    dom.methodBody.replaceChildren(frag);
  }

  function renderLimitations() {
    const report = state.report;
    const scan = report.scan || {};
    const frag = document.createDocumentFragment();
    const list = el('ul');
    const lims = report.limitations || [];
    if (lims.length) lims.forEach((t) => list.appendChild(el('li', null, t)));
    else list.appendChild(el('li', null, 'No limitations recorded.'));
    frag.appendChild(list);
    if (scan.errors && scan.errors.length) {
      frag.appendChild(el('h3', null, 'Collector errors recorded in _meta.json'));
      const errs = el('ul');
      scan.errors.forEach((t) => errs.appendChild(el('li', null, t)));
      frag.appendChild(errs);
    }
    dom.limitsBody.replaceChildren(frag);
  }

  function renderTelemetry() {
    const report = state.report;
    const cov = report.telemetryCoverage || [];
    const frag = document.createDocumentFragment();
    frag.appendChild(el('p', null, 'The 8 scheduled tasks listed in Win11Debloat Scripts/Features/Telemetry-ScheduledTasks.ps1, checked against the live task scan. Tasks that are absent or already disabled are not offered for selection.'));
    const table = el('table', { class: 'mini-table' });
    table.appendChild(el('thead', null, el('tr', null, ['Task', 'Present', 'State', 'Verdict', 'Status'].map((h) => el('th', null, h)))));
    const tbody = el('tbody');
    cov.forEach((c) => {
      tbody.appendChild(el('tr', null,
        el('td', null, c.name),
        el('td', null, c.present ? 'yes' : 'no'),
        el('td', null, c.state || '—'),
        el('td', null, c.verdict || '—'),
        el('td', null, c.status || '—')));
    });
    table.appendChild(tbody);
    frag.appendChild(table);
    if (!cov.length) frag.appendChild(el('p', null, 'No telemetry coverage data in the report.'));
    dom.telemetryBody.replaceChildren(frag);
  }

  /* ---------- events ---------- */

  function scrollToList() {
    const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    try { dom.list.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' }); } catch (err) { /* ignore */ }
  }

  function applySearch() {
    const q = dom.searchInput.value.trim().toLowerCase();
    state.filters.query = q;
    state.filters.tokens = q ? q.split(/\s+/).filter(Boolean) : [];
    dom.searchClear.hidden = !dom.searchInput.value;
    state.page = 1;
    refreshFilters();
  }

  function resetFilters() {
    state.filters = { category: 'all', verdict: 'review', selectableOnly: false, query: '', tokens: [] };
    dom.searchInput.value = '';
    dom.searchClear.hidden = true;
    dom.selOnly.checked = false;
    state.page = 1;
    refreshFilters();
  }

  function bindEvents() {
    if (state.eventsBound) return;
    state.eventsBound = true;

    dom.statGrid.addEventListener('click', (e) => {
      const btn = e.target.closest('.stat');
      if (!btn) return;
      state.filters.verdict = btn.dataset.verdict;
      state.filters.category = 'all';
      state.page = 1;
      refreshFilters();
      scrollToList();
    });
    dom.catChips.addEventListener('click', (e) => {
      const btn = e.target.closest('button.chip');
      if (!btn) return;
      state.filters.category = btn.dataset.category;
      state.page = 1;
      refreshFilters();
    });
    dom.verdictChips.addEventListener('click', (e) => {
      const btn = e.target.closest('button.chip');
      if (!btn) return;
      state.filters.verdict = btn.dataset.verdict;
      state.page = 1;
      refreshFilters();
    });
    dom.selOnly.addEventListener('change', () => {
      state.filters.selectableOnly = dom.selOnly.checked;
      state.page = 1;
      refreshFilters();
    });
    dom.searchInput.addEventListener('input', () => {
      dom.searchClear.hidden = !dom.searchInput.value;
      if (state.searchTimer) clearTimeout(state.searchTimer);
      state.searchTimer = setTimeout(() => { state.searchTimer = null; applySearch(); }, 140);
    });
    dom.searchInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        if (state.searchTimer) { clearTimeout(state.searchTimer); state.searchTimer = null; }
        applySearch();
      } else if (e.key === 'Escape' && dom.searchInput.value) {
        e.stopPropagation();
        dom.searchInput.value = '';
        applySearch();
      }
    });
    dom.searchClear.addEventListener('click', () => {
      dom.searchInput.value = '';
      applySearch();
      dom.searchInput.focus();
    });
    dom.resetFilters.addEventListener('click', resetFilters);

    dom.list.addEventListener('click', (e) => {
      const actionEl = e.target.closest('[data-action]');
      if (actionEl && actionEl.dataset.action === 'reset-filters') { resetFilters(); return; }
      const card = e.target.closest('.card');
      if (!card) return;
      if (e.target.closest('.card-title, .details-toggle')) toggleCardDetails(card);
    });
    dom.list.addEventListener('change', (e) => {
      const cb = e.target.closest('input.cb');
      if (cb) onCheckboxChange(cb);
    });
    dom.pager.addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-page]');
      if (!btn || btn.disabled) return;
      const p = Number(btn.dataset.page);
      if (!isFinite(p) || p < 1) return;
      state.page = p;
      renderList();
      scrollToList();
    });

    dom.selChips.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-remove]');
      if (btn) removeSelection(btn.dataset.remove);
    });
    dom.clearSel.addEventListener('click', clearSelection);
    dom.addRecommended.addEventListener('click', addAllRecommended);
    dom.submitSel.addEventListener('click', openReviewModal);

    dom.modalRoot.addEventListener('click', (e) => {
      if (e.target === dom.modalRoot) { closeModal(); return; }
      const actionEl = e.target.closest('[data-modal-action]');
      if (!actionEl || actionEl.disabled) return;
      const action = actionEl.dataset.modalAction;
      if (action === 'close') {
        closeModal();
      } else if (action === 'confirm-caution') {
        const id = actionEl.dataset.id;
        const item = state.itemById.get(id);
        closeModal();
        if (item && addSelection(id)) {
          refreshCardSelection(id);
          renderSelbar();
          announce('Caution item ' + item.name + ' added to selection.');
        }
      } else if (action === 'review-submit') {
        submitReview();
      } else if (action === 'apply-go') {
        doApply();
      } else if (action === 'rollback-go') {
        doRollback(actionEl.dataset.run, actionEl);
      } else if (action === 'settings-save') {
        saveSettingsClick();
      } else if (action === 'reload') {
        window.location.reload();
      }
    });
    dom.modalRoot.addEventListener('change', (e) => {
      if (e.target && e.target.id === 'reviewCautionConfirm') {
        const submitBtn = document.getElementById('reviewSubmitBtn');
        if (submitBtn) submitBtn.disabled = !e.target.checked;
      }
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && state.modal) {
        if (!state.modalBusy) { e.preventDefault(); closeModal(); }
        return;
      }
      if (e.key === 'Tab' && state.modal) trapTab(e);
    });
  }

  /* ---------- boot & load ---------- */

  function boot(report) {
    state.report = report;
    state.items = report.items;
    state.categories = report.categories || [];
    state.categoryById = new Map(state.categories.map((c) => [c.id, c]));
    state.itemById = new Map();
    state.order = new Map();
    state.items.forEach((it, idx) => { state.itemById.set(it.id, it); state.order.set(it.id, idx); });
    state.storageKey = 'debloat-selection-v1:' + (report.generatedAt || 'report');
    state.expanded = new Set();
    state.selected = new Set();
    state.page = 1;
    state.filters = { category: 'all', verdict: 'review', selectableOnly: false, query: '', tokens: [] };
    loadSelection();
    loadLastSubmission();
    renderStaticInfo();
    bindEvents();
    dom.searchInput.value = '';
    dom.searchClear.hidden = true;
    dom.selOnly.checked = false;
    dom.loadError.hidden = true;
    dom.scanFromError.hidden = true;
    dom.appBody.hidden = false;
    renderCategoryChips();
    renderVerdictChips();
    renderList();
    renderSelbar();
    renderLastSubmission();
    dom.list.setAttribute('aria-busy', 'false');
    state.booted = true;
  }

  async function loadReport() {
    dom.loadError.hidden = true;
    dom.scanFromError.hidden = true;
    dom.loadErrorTitle.textContent = 'Could not load the report';
    dom.appBody.hidden = true;
    dom.lastSubmission.hidden = true;
    dom.statGrid.replaceChildren();
    dom.heroSub.textContent = 'Loading scan report…';
    try {
      const res = await fetch('/api/report', { cache: 'no-store' });
      if (!res.ok) {
        let detail = 'HTTP ' + res.status;
        let noReport = false;
        try {
          const data = await res.json();
          if (data && data.error) detail = data.error;
          if (data && data.noReport) noReport = true;
        } catch (err) { /* non-JSON error body */ }
        if (noReport) { showNoScan(); return; }
        throw new Error(detail);
      }
      const report = await res.json();
      if (!report || !Array.isArray(report.items) || !report.summary) {
        throw new Error('Report file has an unexpected shape.');
      }
      boot(report);
    } catch (err) {
      dom.heroSub.textContent = 'Report not loaded.';
      dom.appBody.hidden = true;
      dom.loadErrorTitle.textContent = 'Could not load the report';
      dom.loadError.hidden = false;
      dom.scanFromError.hidden = true;
      dom.loadErrorText.textContent = 'The dashboard could not load /api/report from the local server ('
        + (err && err.message ? err.message : 'unknown error')
        + '). Make sure the DebloatStudio server is still running, then retry.';
      announce('Could not load the scan report.');
    }
  }

  function init() {
    cacheDom();
    if (dom.retryLoad) dom.retryLoad.addEventListener('click', () => {
      dom.loadError.hidden = true;
      loadReport();
    });
    initStudio().then(() => {
      if (!state.studio.hasReport && !(state.studio.scan && state.studio.scan.state === 'running')) {
        showNoScan();
      }
    });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();


