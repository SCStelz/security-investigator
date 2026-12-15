'use strict';
/* Security Investigator explorer - vanilla JS, hash-routed, no dependencies. */

const $ = (s, el = document) => el.querySelector(s);

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2).toLowerCase(), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

const S = {};
const SECTIONS = [
  ['', 'Home'], ['architecture', 'Architecture'], ['mcp', 'MCP & integrations'], ['skills', 'Skills'], ['queries', 'Queries'],
  ['mission-control', 'Mission Control'], ['mitre', 'MITRE coverage'], ['usecases', 'Use cases'], ['start', 'Get started'],
];
let timers = [];
const later = (fn, ms) => { const t = setTimeout(fn, ms); timers.push(t); return t; };
const clearTimers = () => { timers.forEach(clearTimeout); timers = []; };

async function getJson(path) {
  const r = await fetch(path);
  if (!r.ok) throw new Error(`${path}: ${r.status}`);
  return r.json();
}

function ghUrl(path) { return `https://github.com/${S.meta.repo}/blob/${S.meta.branch}/${path}`; }
function toast(msg) {
  const t = $('#toast'); t.textContent = msg; t.classList.add('on');
  clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove('on'), 1600);
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); }
  catch { const ta = h('textarea', { style: 'position:fixed;opacity:0' }); ta.value = text; document.body.append(ta); ta.select(); document.execCommand('copy'); ta.remove(); }
  toast('Copied to clipboard');
}
const copyBtn = (text, label = 'Copy') => h('button', { class: 'btn sm', onclick: (e) => { e.stopPropagation(); copy(text); } }, label);
const domTag = (d) => h('span', { class: `tag dom d-${d}` }, d);
const plural = (n, w) => `${n} ${n === 1 ? w : /[^aeiou]y$/.test(w) ? w.slice(0, -1) + 'ies' : w + 's'}`;
const skillById = (id) => S.skills.find((s) => s.id === id || s.name === id);
const queryById = (id) => S.queries.find((q) => q.id === id);

/* ── KQL highlighting ─────────────────────────────────────────── */
const KQL_KW = 'where|project|project-away|project-rename|extend|summarize|join|union|let|take|top|order|sort|by|on|kind|inner|leftouter|leftanti|rightanti|leftsemi|mv-expand|mv-apply|parse|evaluate|distinct|count|dcount|make_set|make_list|arg_max|arg_min|bin|ago|datetime|between|and|or|not|in|has|has_any|has_all|contains|startswith|endswith|case|iff|iif|isnotempty|isempty|tostring|toint|tolong|todouble|parse_json|strcat|split|render|lookup|materialize|invoke|as|asc|desc|with|print|range|serialize|prev|next|row_number|coalesce|format_datetime|startofday|dynamic|true|false|null';
const KQL_RE = new RegExp(`(\\/\\/[^\\n]*)|("(?:[^"\\\\]|\\\\.)*"|'(?:[^'\\\\]|\\\\.)*'|@"[^"]*")|\\b(${KQL_KW})\\b(?![\\w-])|(\\b\\d+(?:\\.\\d+)?[a-z]{0,2}\\b)|(\\|)`, 'gi');
function highlightKql(text) {
  const frag = document.createDocumentFragment();
  let last = 0; KQL_RE.lastIndex = 0; let m;
  while ((m = KQL_RE.exec(text))) {
    if (m.index > last) frag.append(text.slice(last, m.index));
    const cls = m[1] ? 'tk-c' : m[2] ? 'tk-s' : m[3] ? 'tk-k' : m[4] ? 'tk-n' : 'tk-p';
    frag.append(h('span', { class: cls }, m[0]));
    last = m.index + m[0].length;
    if (m[0].length === 0) KQL_RE.lastIndex++;
  }
  if (last < text.length) frag.append(text.slice(last));
  return frag;
}
const WIZ_PREFIX = 'https://security.microsoft.com/v2/custom_detection#customDetectionRule=';
const wizOk = (u) => typeof u === 'string' && u.startsWith(WIZ_PREFIX) && /^[A-Za-z0-9_\-%=]+$/.test(u.slice(WIZ_PREFIX.length));
function wizSchedule(s) { return !s ? '' : s === 'NRT' ? 'Near real-time (NRT)' : `Runs ${s}`; }
function kqlBlock(text, wiz) {
  const pre = h('pre', { class: 'code' }); const code = h('code'); code.append(highlightKql(text)); pre.append(code);
  const ok = wiz && wizOk(wiz.url);
  const actions = h('div', { class: 'kql-actions' },
    ok ? h('a', { class: 'btn sm primary deploy', href: wiz.url, target: '_blank', rel: 'noopener noreferrer', title: 'Opens the Microsoft Defender Detection Wizard in a new tab, prefilled. Nothing is deployed until you click Save.' }, 'Deploy to Defender ↗') : null,
    copyBtn(text, 'Copy KQL'));
  const note = ok ? h('div', { class: 'deploy-note' },
    h('div', { class: 'deploy-meta' }, wiz.schedule ? h('span', { class: 'tag good' }, wizSchedule(wiz.schedule)) : null,
      h('span', null, 'Opens the Detection Wizard prefilled (an adapted detection version of this query). Review and Save; nothing is deployed until you do. Confirm you are in the right tenant.')),
    wiz.addColumns && wiz.addColumns.length ? h('div', { class: 'deploy-warn' }, '⚠ Before saving, add to the query’s final projection: ', wiz.addColumns.map((c) => h('code', null, c))) : null) : null;
  return h('div', null, actions, note, pre);
}

/* ── Drawer ───────────────────────────────────────────────────── */
let drawerSection = null;
function openDrawer(section, node) {
  const d = $('#drawer'); d.replaceChildren(h('button', { class: 'btn sm close', onclick: () => closeDrawer(true) }, 'Close ✕'), node);
  d.hidden = false; $('#drawerMask').hidden = false; d.scrollTop = 0; drawerSection = section; d.focus?.();
}
function closeDrawer(navigate) {
  $('#drawer').hidden = true; $('#drawerMask').hidden = true;
  if (navigate && drawerSection === 'queries' && mapReturn) { mapReturn = false; drawerSection = null; location.hash = '#/mitre'; return; }
  if (navigate && drawerSection) { const base = `#/${drawerSection}`; const qs = location.hash.split('?')[1]; history.replaceState(null, '', base + (qs ? '?' + qs : '')); }
  drawerSection = null;
}

/* ── Router ───────────────────────────────────────────────────── */
let current = { key: null };
function setMenu(open) {
  document.body.classList.toggle('menu-open', open);
  const b = $('#menuBtn'); if (b) b.setAttribute('aria-expanded', String(open));
}
function parseHash() {
  const raw = location.hash.replace(/^#\/?/, '');
  const [path, qs] = raw.split('?');
  const parts = path.split('/').filter(Boolean);
  const params = Object.fromEntries(new URLSearchParams(qs || ''));
  return { section: parts[0] || '', arg: parts.slice(1).join('/'), params, qs: qs || '' };
}
const SECTION_ACCENT = { '': '#4493f8', architecture: '#4493f8', skills: '#a371f7', queries: '#3fb950', mcp: '#d29922', 'mission-control': '#f0883e', mitre: '#39c5cf', usecases: '#db61a2', start: '#a371f7' };
const MCP_LAYER_ACCENT = { data: '#4493f8', knowledge: '#3fb950', agentic: '#a371f7', visual: '#f0883e' };
function route() {
  const { section, arg, params, qs } = parseHash();
  const view = VIEWS[section] || VIEWS[''];
  const key = `${section}?${qs}`;
  $('#nav').querySelectorAll('a').forEach((a) => a.classList.toggle('active', a.dataset.s === section));
  const secLabel = (SECTIONS.find(([s]) => s === section) || SECTIONS[0])[1];
  $('#menuLabel').textContent = secLabel;
  setMenu(false);
  document.documentElement.style.setProperty('--sec', SECTION_ACCENT[section] || SECTION_ACCENT['']);
  if (current.key !== key) {
    clearTimers(); closeDrawer(false); document.body.classList.remove('sheet-open', 'map-full');
    if (section !== 'queries') mapReturn = false;
    if (section !== 'mitre' && !(section === 'queries' && mapReturn)) mapFullState = false;
    const main = $('#main'); main.replaceChildren();
    view.render(main, params);
    main.querySelectorAll('.cards').forEach((grid) => [...grid.children].forEach((c, i) => {
      if (c.classList.contains('card') && !c.classList.contains('accent') && !c.classList.contains('soft') && !c.classList.contains('click')) { c.classList.add('accent'); c.style.setProperty('--c', ACCENTS[i % ACCENTS.length]); }
    }));
    current = { key };
    if (!arg) window.scrollTo(0, 0);
  }
  if (arg && view.detail) view.detail(arg); else if (!arg) closeDrawer(false);
}

/* ── Home ─────────────────────────────────────────────────────── */
const EXAMPLES = [
  { label: 'Investigate a user', uc: 'compromised-user', prompt: 'Investigate alex@contoso.com for the last 7 days', skill: 'user-investigation',
    steps: ['Skill loaded: user-investigation', 'Graph MCP → roles, PIM eligibility, auth methods', 'Sentinel MCP → sign-ins, risk events, anomalies', 'Enrichment → 3 unfamiliar IPs checked (VPN, abuse score)'],
    color: '#a371f7',
    answer: '🟢 Passkey-protected account · 🟠 1 VPN exit IP · 🔴 unresolved risk detection. Evidence cited for each.',
    chips: [['good', '🟢 Passkey-protected'], ['warn', '🟠 1 VPN exit IP'], ['bad', '🔴 Unresolved risk detection']] },
  { label: 'Check an IP', uc: 'suspicious-ioc', prompt: 'Is this IP malicious? 203.0.113.42', skill: 'ioc-investigation',
    steps: ['Skill loaded: ioc-investigation', 'Enrichment → reputation, ISP, open ports', 'Triage MCP → did any device or sign-in touch it?'],
    color: '#f0883e',
    answer: '🔴 Abuse score 87/100 and 2 devices connected in the last 7 days. Recommends device investigation.',
    chips: [['bad', '🔴 Abuse score 87/100'], ['bad', '🔴 2 devices connected'], ['info', '🔵 Next: device investigation']] },
  { label: 'Morning scan', uc: 'morning-triage', prompt: 'Run a threat pulse scan', skill: 'threat-pulse',
    steps: ['Skill loaded: threat-pulse', '12 verified queries run in parallel across 7 domains', 'Findings scored: Escalate / Investigate / Monitor / Clear'],
    color: '#3fb950',
    answer: '1 Escalate, 2 Investigate, 3 Monitor. Each with a one-click prompt for the right deep-dive skill.',
    chips: [['bad', '🔴 1 Escalate'], ['warn', '🟠 2 Investigate'], ['mute', '🟡 3 Monitor'], ['good', '✅ Everything else clear']] },
];
let exIdx = 0;
const ACCENTS = ['#4493f8', '#a371f7', '#3fb950', '#d29922', '#f0883e', '#39c5cf'];
function playExample(box, i) {
  clearTimers(); exIdx = i; const ex = EXAMPLES[i]; box.replaceChildren();
  const card = box.closest('.flowcard'); if (card) card.style.setProperty('--ex', ex.color || '#4493f8');
  const link = card && card.querySelector('.ex-link'); if (link) { link.href = `#/usecases?case=${ex.uc}`; }
  const add = (cls, tag, text, delay, extra) => later(() => box.append(h('div', { class: `bubble ${cls}` }, h('span', { class: 'tag' }, tag), text, extra || null)), delay);
  add('you', 'You', ex.prompt, 100);
  ex.steps.forEach((s, n) => add('sys', 'GitHub Copilot works', s, 700 + n * 650));
  const chips = ex.chips ? h('div', { class: 'rchips' }, ex.chips.map(([k, t]) => h('span', { class: `rchip ${k}` }, t))) : null;
  add('sys answer', 'Answer', ex.answer, 700 + ex.steps.length * 650, chips);
}
const VIEWS = {};
VIEWS[''] = {
  render(main) {
    const c = S.meta.counts;
    const box = h('div');
    const tabs = h('div', { class: 'tabs' }, EXAMPLES.map((ex, i) => h('button', { class: 'chip-btn' + (i === 0 ? ' on' : ''), style: `--ex:${ex.color || '#4493f8'}`, onclick: (e) => {
      tabs.querySelectorAll('.chip-btn').forEach((b) => b.classList.remove('on')); e.currentTarget.classList.add('on'); playExample(box, i);
    } }, ex.label)));
    const stats = [['skills', 'Agent Skills', '#/skills'], ['queries', 'KQL queries', '#/queries'], ['queryFiles', 'Query files', '#/queries'], ['mitreTechniques', 'ATT&CK techniques covered', '#/mitre'], ['mcpServers', 'MCP servers', '#/mcp']];
    main.append(
      h('section', { class: 'hero' },
        h('div', null,
          h('h1', null, 'Natural-language ', h('span', { class: 'grad' }, 'security investigations'), ' with GitHub Copilot'),
          h('p', { class: 'lead' }, 'Explore how Agent Skills, MCP servers and a verified KQL library turn questions like “Is this user compromised?” into evidence-backed answers across Sentinel, Defender XDR, Entra and Azure, enriched with third-party threat intel.*'),
          h('div', { class: 'cta' },
            h('a', { class: 'btn primary', href: '#/start' }, 'Get started'),
            h('a', { class: 'btn', href: '#/architecture' }, 'See the architecture'),
            h('a', { class: 'btn', href: `https://github.com/${S.meta.repo}`, target: '_blank', rel: 'noopener' }, 'View on GitHub')),
          h('p', { class: 'fine' }, '*Built, tested and tuned with Anthropic models in GitHub Copilot.')),
        h('div', { class: 'flowcard', 'aria-live': 'polite' }, tabs, box, h('a', { class: 'ex-link', href: `#/usecases?case=${EXAMPLES[0].uc}` }, 'See the full walkthrough and example finding →'))),
      h('div', { class: 'stats' }, stats.map(([k, label, href], i) => h('a', { class: 'stat card', href }, h('b', { 'data-n': c[k] }, '0'), h('span', null, label)))),
      h('div', { class: 'section' }, h('h2', null, 'Explore'),
        h('div', { class: 'cards' }, [
          ['Architecture', 'How a question flows from you to GitHub Copilot, skills, MCP servers and data, and back.', '#/architecture'],
          ['MCP & integrations', 'Which servers provide data and knowledge, what they can do and which skills use them.', '#/mcp'],
          ['Skills explorer', 'Filter investigation, posture, visualization and tooling skills. Copy ready-made prompts.', '#/skills'],
          ['Query library', 'Browse verified, pitfall-aware KQL with tables, MITRE mapping and detection readiness.', '#/queries'],
          ['Mission Control', 'The GitHub Copilot app canvas that launches skills, collects findings and tracks cost.', '#/mission-control'],
          ['MITRE coverage', 'A heatmap of ATT&CK techniques covered by the query library.', '#/mitre'],
          ['Use cases', 'Guided walkthroughs: triage, compromised user, IoC, posture, threat-intel campaigns.', '#/usecases'],
        ].map(([t, d, href], i) => h('a', { class: 'card soft', href }, h('h3', null, t), h('p', null, d))))),
      h('div', { class: 'section' }, h('h2', null, 'Design principles'),
        h('div', { class: 'cards' }, [
          ['Evidence over guesses', 'Every finding must come from tool output. Absence is stated explicitly and risk ratings cite their evidence.'],
          ['Verified queries first', 'Skills reuse schema-checked KQL with documented table pitfalls instead of improvising.'],
          ['Human-approved remediation', 'No state-changing commands: the agent hands you audited portal paths instead.'],
          ['Composable skills', 'Small workflows chain together: a pulse scan points to a user investigation, which points to session tracing.'],
        ].map(([t, d]) => h('div', { class: 'card soft' }, h('h3', null, t), h('p', null, d))))));
    playExample(box, 0);
    main.querySelectorAll('[data-n]').forEach((el) => {
      const target = +el.dataset.n; const t0 = performance.now();
      const tick = (t) => { const p = Math.min(1, (t - t0) / 700); el.textContent = Math.round(target * p).toLocaleString(); if (p < 1) requestAnimationFrame(tick); };
      requestAnimationFrame(tick);
    });
  },
};

/* ── Architecture ─────────────────────────────────────────────── */
VIEWS.architecture = {
  render(main) {
    const A = S.arch;
    const catCounts = {}; S.skills.forEach((s) => { catCounts[s.category] = (catCounts[s.category] || 0) + 1; });
    const folderCounts = {}; S.queries.forEach((q) => { folderCounts[q.folder] = (folderCounts[q.folder] || 0) + 1; });
    const dyn = {
      skills: () => [
        ...Object.entries(catCounts).sort().map(([c, n]) => ({ name: `${c} (${n})`, detail: S.skills.filter((s) => s.category === c).map((s) => s.name).join(', '), href: '#/skills' })),
      ],
      queries: () => Object.entries(folderCounts).sort().map(([f, n]) => ({ name: `${f} (${plural(n, 'file')})`, detail: S.queries.filter((q) => q.folder === f).slice(0, 4).map((q) => q.title).join(' · '), href: '#/queries' })),
      mcp: () => S.mcp.servers.map((s) => ({ name: s.name, detail: s.summary, href: '#/mcp' })),
      data: () => [...S.mcp.dataSources.map((d) => ({ name: d.name, detail: d.detail })), ...S.mcp.enrichment.map((e) => ({ name: `Enrichment: ${e.name}`, detail: e.detail }))],
    };
    const panel = h('div', { class: 'panel' });
    const sheetBg = h('div', { class: 'sheet-bg', onclick: () => closeSheet() });
    const narrow = () => window.matchMedia('(max-width: 900px)').matches;
    function closeSheet() { panel.classList.remove('open'); sheetBg.classList.remove('on'); document.body.classList.remove('sheet-open'); }
    const stack = h('div', { class: 'stack' });
    const layerEls = {};
    const counts = { skills: S.skills.length, queries: S.queries.length, mcp: S.mcp.servers.length };
    const layerColor = {}; A.layers.forEach((L, i) => { layerColor[L.id] = ACCENTS[i % ACCENTS.length]; });
    // open: true on a user tap. On narrow screens the panel is a bottom sheet, so it only appears for a tap.
    function select(id, open) {
      Object.entries(layerEls).forEach(([k, el]) => el.classList.toggle('on', k === id));
      panel.style.setProperty('--lc', layerColor[id]);
      const L = A.layers.find((l) => l.id === id); const items = L.items.length ? L.items : (dyn[id] ? dyn[id]() : []);
      panel.replaceChildren(h('button', { class: 'sheet-close', 'aria-label': 'Close details', onclick: closeSheet }, '×'),
        h('span', { class: 'layer-tag' }, L.tagline), h('h2', null, L.name), h('p', null, L.detail),
        L.link ? h('a', { class: 'btn sm src-link', href: ghUrl(L.link.path), target: '_blank', rel: 'noopener' }, `${L.link.label} ↗`) : '',
        h('div', { class: 'items' }, items.map((it) => h('div', { class: 'item' }, h('b', null, it.name), h('span', null, it.detail), it.href ? h('div', null, h('a', { href: it.href }, 'Explore →')) : null))));
      panel.scrollTop = 0;
      if (open && narrow()) { panel.classList.add('open'); sheetBg.classList.add('on'); document.body.classList.add('sheet-open'); }
      else if (!narrow()) closeSheet();
    }
    A.layers.forEach((L, i) => {
      const el = h('div', { class: 'layer', style: `--lc:${layerColor[L.id]}`, tabindex: 0, role: 'button', onclick: () => select(L.id, true), onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); select(L.id, true); } } },
        counts[L.id] ? h('span', { class: 'tag n' }, counts[L.id]) : null, h('b', null, L.name), h('small', null, L.tagline));
      layerEls[L.id] = el; stack.append(el); if (i < A.layers.length - 1) stack.append(h('div', { class: 'arrow', style: `--lc:${layerColor[A.layers[i + 1].id]}`, 'aria-hidden': 'true' }, '↓'));
    });
    const groups = [['analyst'], ['copilot', 'instructions'], ['skills', 'queries'], ['mcp', 'data'], ['outputs']];
    const flowEls = A.flow.map((t, i) => h('li', { style: `--lc:${layerColor[(groups[i] || groups[groups.length - 1])[0]]}` }, t));
    function play() {
      clearTimers(); const btn = $('#playFlow'); btn.disabled = true;
      groups.forEach((g, i) => later(() => {
        flowEls.forEach((li, n) => li.classList.toggle('on', n === i));
        g.forEach((id) => { layerEls[id].classList.remove('pulse'); void layerEls[id].offsetWidth; layerEls[id].classList.add('pulse'); });
        select(g[0]);
        if (narrow()) layerEls[g[0]].scrollIntoView({ block: 'center', behavior: 'smooth' });
      }, i * 1500));
      later(() => { btn.disabled = false; flowEls.forEach((li) => li.classList.remove('on')); }, groups.length * 1500);
    }
    main.append(
      h('div', { class: 'page-head' }, h('h1', null, 'Architecture'), h('p', null, 'Tap any layer to see what it does and what it contains, or follow a single request end to end.')),
      h('div', { class: 'arch' }, h('div', null, stack,
          h('div', { class: 'card accent', style: `margin-top:14px;--c:${ACCENTS[1]}` }, h('h3', null, 'Follow a request'), h('ol', { class: 'flowlist' }, flowEls),
            h('div', { style: 'margin-top:10px' }, h('button', { class: 'btn primary', id: 'playFlow', onclick: play }, '▶ Play')))),
        h('div', { class: 'arch-side' }, panel)), sheetBg);
    document.addEventListener('keydown', function esc(e) { if (!sheetBg.isConnected) { document.removeEventListener('keydown', esc); return; } if (e.key === 'Escape') closeSheet(); });
    select('copilot');
  },
};

/* ── Skills ───────────────────────────────────────────────────── */
const FS = { q: '', cat: '', dom: '', mcp: '' };
VIEWS.skills = {
  render(main, params) {
    if (params.domain || params.mcp) { Object.assign(FS, { q: '', cat: '', dom: params.domain || '', mcp: params.mcp || '' }); }
    const list = h('div', { class: 'cards' }); const count = h('div', { class: 'count' });
    const catChips = h('div', { class: 'chips' }); const domChips = h('div', { class: 'chips' });
    const mkChips = (host, label, values, key) => {
      host.replaceChildren(h('span', { class: 'count', style: 'margin:0 4px 0 0' }, label), ...values.map((v) => h('button', { class: 'chip-btn' + (FS[key] === v ? ' on' : ''), onclick: () => { FS[key] = FS[key] === v ? '' : v; refresh(); } }, v)));
    };
    const search = h('input', { type: 'search', placeholder: 'Search skills, trigger phrases, descriptions…', 'aria-label': 'Search skills', value: FS.q, oninput: (e) => { FS.q = e.target.value; refresh(); } });
    const sel = h('select', { 'aria-label': 'Filter by MCP server', onchange: (e) => { FS.mcp = e.target.value; refresh(); } }, h('option', { value: '' }, 'Any MCP server'),
      ...S.mcp.servers.map((s) => h('option', { value: s.id, selected: FS.mcp === s.id }, s.name)), h('option', { value: 'enrichment', selected: FS.mcp === 'enrichment' }, 'IP enrichment APIs'));
    function refresh() {
      mkChips(catChips, 'Category', S.meta.categories, 'cat'); mkChips(domChips, 'Domain', S.meta.domains, 'dom'); sel.value = FS.mcp;
      const q = FS.q.trim().toLowerCase();
      const rows = S.skills.filter((s) => (!FS.cat || s.category === FS.cat) && (!FS.dom || s.domains.includes(FS.dom)) && (!FS.mcp || s.mcp.includes(FS.mcp)) &&
        (!q || [s.name, s.description, s.triggers.join(' '), s.category, s.domains.join(' ')].join(' ').toLowerCase().includes(q)));
      count.textContent = `${plural(rows.length, 'skill')} shown`;
      list.replaceChildren(...(rows.length ? rows.map(skillCard) : [h('div', { class: 'empty' }, 'No skills match these filters.')]));
    }
    main.append(h('div', { class: 'page-head' }, h('h1', null, 'Skills explorer'), h('p', null, 'Each skill is a reusable investigation workflow. GitHub Copilot picks one from your wording, or you can ask for it by name.')),
      h('div', { class: 'toolbar' }, search, sel, h('button', { class: 'btn', onclick: () => { Object.assign(FS, { q: '', cat: '', dom: '', mcp: '' }); search.value = ''; refresh(); } }, 'Reset')),
      catChips, domChips, count, list);
    refresh();
  },
  detail(id) {
    const s = skillById(id); if (!s) return;
    const prompts = s.triggers.slice(0, 5);
    const same = S.queries.filter((q) => s.domains.some((d) => q.domains.includes(d))).slice(0, 8);
    openDrawer('skills', h('div', null,
      h('span', { class: 'layer-tag' }, s.category), h('h2', null, s.title),
      h('div', { class: 'meta' }, s.domains.map(domTag), s.mcp.map((m) => h('a', { class: 'tag', href: '#/mcp' }, mcpName(m)))),
      h('p', null, s.purpose || s.short),
      s.drillDownPrompt ? [h('h3', null, 'Example prompt'), promptRow(s.drillDownPrompt.replace('{entity}', '<entity>'))] : null,
      s.triggers.length ? [h('h3', null, 'Phrases that trigger this skill'), h('div', { class: 'meta' }, prompts.map((p) => h('span', { class: 'tag' }, p)))] : null,
      s.outline.length ? [h('h3', null, 'What the workflow covers'), h('ul', null, s.outline.slice(0, 16).map((o) => h('li', null, o)))] : null,
      s.queries.length ? [h('h3', null, 'Queries this skill uses'), h('ul', null, s.queries.map((q) => h('li', null, h('a', { href: `#/queries/${q}` }, queryById(q)?.title || q))))] :
        same.length ? [h('h3', null, 'Related query files (same domains)'), h('ul', null, same.map((q) => h('li', null, h('a', { href: `#/queries/${q.id}` }, q.title))))] : null,
      h('h3', null, 'Source'), h('p', null, h('a', { href: ghUrl(s.path), target: '_blank', rel: 'noopener' }, s.path))));
  },
};
function mcpName(id) { return id === 'enrichment' ? 'IP enrichment' : (S.mcp.servers.find((x) => x.id === id)?.name || id); }
function promptRow(text) { return h('div', { class: 'prompt' }, h('code', null, text), copyBtn(text)); }
function skillCard(s) {
  const c = ACCENTS[Math.max(0, S.meta.categories.indexOf(s.category)) % ACCENTS.length];
  return h('div', { class: 'card click accent', style: `--c:${c}`, tabindex: 0, role: 'button', onclick: () => { location.hash = `#/skills/${s.id}`; }, onkeydown: (e) => { if (e.key === 'Enter') location.hash = `#/skills/${s.id}`; } },
    h('span', { class: 'layer-tag', style: `color:${c}` }, s.category), h('h3', null, s.title), h('p', null, s.short),
    h('div', { class: 'foot' }, s.domains.map(domTag), s.mcp.length ? h('span', null, plural(s.mcp.length, 'integration')) : null));
}

/* ── Queries ──────────────────────────────────────────────────── */
const FQ = { q: '', folder: '', dom: '', mitre: '', table: '', sort: 'newest', ready: false };
const QSORTS = {
  newest: ['Newest first', (a, b) => (b.created || '').localeCompare(a.created || '') || a.title.localeCompare(b.title)],
  oldest: ['Oldest first', (a, b) => (a.created || '9999').localeCompare(b.created || '9999') || a.title.localeCompare(b.title)],
  title: ['Title A–Z', (a, b) => a.title.localeCompare(b.title)],
  count: ['Most queries', (a, b) => b.queryCount - a.queryCount || a.title.localeCompare(b.title)],
};
const qIndex = () => { if (!S._qi) S._qi = new Map(S.queries.map((q) => [q.id, [q.title, q.tables.join(' '), q.keywords.join(' '), q.mitre.join(' '), q.domains.join(' '), q.overview, q.queries.map((x) => x.title + ' ' + x.purpose).join(' ')].join(' ').toLowerCase()])); return S._qi; };
VIEWS.queries = {
  render(main, params) {
    if (params.mitre || params.table || params.ready) { Object.assign(FQ, { q: '', folder: '', dom: '', mitre: params.mitre || '', table: params.table || '', sort: 'newest', ready: params.ready === '1' }); }
    const list = h('div', { class: 'cards' }); const count = h('div', { class: 'count' });
    const folders = [...new Set(S.queries.map((q) => q.folder))].sort();
    const tableCounts = {}; S.queries.forEach((q) => q.tables.forEach((t) => { tableCounts[t] = (tableCounts[t] || 0) + 1; }));
    const tables = Object.entries(tableCounts).sort((a, b) => a[0].localeCompare(b[0], undefined, { sensitivity: 'base' }));
    const fChips = h('div', { class: 'chips' }); const dChips = h('div', { class: 'chips' });
    const mkChips = (host, label, values, key) => host.replaceChildren(h('span', { class: 'count', style: 'margin:0 4px 0 0' }, label), ...values.map((v) => h('button', { class: 'chip-btn' + (FQ[key] === v ? ' on' : ''), onclick: () => { FQ[key] = FQ[key] === v ? '' : v; refresh(); } }, v)));
    const search = h('input', { type: 'search', placeholder: 'Search queries, tables, techniques, keywords…', 'aria-label': 'Search queries', value: FQ.q, oninput: (e) => { FQ.q = e.target.value; refresh(); } });
    const tsel = h('select', { 'aria-label': 'Filter by table', onchange: (e) => { FQ.table = e.target.value; refresh(); } }, h('option', { value: '' }, 'Any table'), ...tables.map(([t, n]) => h('option', { value: t }, `${t} (${n})`)));
    const ssel = h('select', { 'aria-label': 'Sort queries', onchange: (e) => { FQ.sort = e.target.value; refresh(); } }, ...Object.entries(QSORTS).map(([k, [label]]) => h('option', { value: k }, label)));
    const mitreChip = h('span');
    const readyBtn = h('button', { class: 'chip-btn ready-chip', 'aria-pressed': 'false', title: 'Only query files with detection-ready queries (Deploy to Defender available)', onclick: () => { FQ.ready = !FQ.ready; refresh(); } }, 'Detection-ready only');
    function refresh() {
      ssel.value = FQ.sort;
      readyBtn.classList.toggle('on', FQ.ready); readyBtn.setAttribute('aria-pressed', String(FQ.ready));
      mkChips(fChips, 'Folder', folders, 'folder'); mkChips(dChips, 'Domain', S.meta.domains.filter((d) => S.queries.some((q) => q.domains.includes(d))), 'dom'); tsel.value = FQ.table;
      mitreChip.replaceChildren(FQ.mitre ? h('button', { class: 'chip-btn on', onclick: () => { FQ.mitre = ''; refresh(); } }, `MITRE ${FQ.mitre} ✕`) : '');
      const terms = FQ.q.trim().toLowerCase().split(/\s+/).filter(Boolean); const idx = qIndex();
      const rows = S.queries.filter((q) => (!FQ.ready || q.cdReadyCount > 0) && (!FQ.folder || q.folder === FQ.folder) && (!FQ.dom || q.domains.includes(FQ.dom)) && (!FQ.table || q.tables.includes(FQ.table)) &&
        (!FQ.mitre || q.mitre.some((m) => m === FQ.mitre || m.startsWith(FQ.mitre + '.'))) && terms.every((t) => idx.get(q.id).includes(t))).sort(QSORTS[FQ.sort][1]);
      count.textContent = `${plural(rows.length, 'file')} · ${plural(rows.reduce((n, q) => n + q.queryCount, 0), 'query')}`;
      list.replaceChildren(...(rows.length ? rows.map(queryCard) : [h('div', { class: 'empty' }, 'No query files match these filters.')]));
    }
    main.append(h('div', { class: 'page-head' }, h('h1', null, 'Query library'), h('p', null, 'Verified KQL grouped by scenario. Each file documents its tables, MITRE techniques and known pitfalls. Open a file to read and copy individual queries.')),
      h('div', { class: 'toolbar' }, search, tsel, ssel, readyBtn, mitreChip, h('button', { class: 'btn', onclick: () => { Object.assign(FQ, { q: '', folder: '', dom: '', mitre: '', table: '', sort: 'newest', ready: false }); search.value = ''; refresh(); } }, 'Reset')), fChips, dChips, count, list);
    refresh();
  },
  async detail(id) {
    const q = queryById(id); if (!q) return;
    const body = h('div', null, h('p', { class: 'loading' }, 'Loading queries…'));
    openDrawer('queries', h('div', null,
      h('span', { class: 'layer-tag' }, q.folder), h('h2', null, q.title),
      h('div', { class: 'meta' }, q.domains.map(domTag), q.platform ? h('span', { class: 'tag' }, q.platform) : null, q.timeframe ? h('span', { class: 'tag' }, q.timeframe) : null,
        q.cdReadyCount ? h('span', { class: 'tag good' }, `${q.cdReadyCount} detection-ready`) : null),
      h('p', null, q.overview),
      h('dl', { class: 'kv' },
        h('dt', null, 'Tables'), h('dd', null, q.tables.map((t) => h('a', { class: 'tag tbl', href: `#/queries?table=${encodeURIComponent(t)}`, style: 'margin-right:4px' }, t))),
        q.mitre.length ? [h('dt', null, 'MITRE'), h('dd', null, q.mitre.map((m) => h('a', { class: 'tag mitre', href: `#/queries?mitre=${m}`, style: 'margin-right:4px' }, m)))] : null,
        q.skills.length ? [h('dt', null, 'Used by skills'), h('dd', null, q.skills.map((s) => h('a', { class: 'tag', href: `#/skills/${s}`, style: 'margin-right:4px' }, s)))] : null,
        h('dt', null, 'Source'), h('dd', null, h('a', { href: ghUrl(q.path), target: '_blank', rel: 'noopener' }, q.path))),
      h('h3', null, plural(q.queryCount, 'query')), body));
    try {
      const d = await getJson(`data/queries/${q.id}.json`);
      if (drawerSection !== 'queries') return;
      body.replaceChildren(...d.queries.map((x, i) => {
        const det = h('details', { class: 'qitem' }, h('summary', null, h('b', null, x.title), x.cdReady ? h('span', { class: 'tag good' }, 'detection-ready') : null, x.category ? h('span', { class: 'tag' }, x.category) : null));
        const holder = h('div', { class: 'qbody' }); det.append(holder);
        det.addEventListener('toggle', () => { if (det.open && !holder.childNodes.length) holder.append(x.purpose ? h('p', { class: 'purpose' }, x.purpose) : '', kqlBlock(x.kql, x.wizard)); });
        if (d.queries.length === 1) { det.open = true; }
        return det;
      }));
      if (d.queries.length === 1) body.firstChild.dispatchEvent(new Event('toggle'));
    } catch (e) { body.replaceChildren(h('p', null, 'Could not load queries: ' + e.message)); }
  },
};
function queryCard(q) {
  const folders = [...new Set(S.queries.map((x) => x.folder))].sort();
  const c = ACCENTS[Math.max(0, folders.indexOf(q.folder)) % ACCENTS.length];
  return h('div', { class: 'card click accent', style: `--c:${c}`, tabindex: 0, role: 'button', onclick: () => { location.hash = `#/queries/${q.id}`; }, onkeydown: (e) => { if (e.key === 'Enter') location.hash = `#/queries/${q.id}`; } },
    h('span', { class: 'layer-tag', style: `color:${c}` }, q.folder), h('h3', null, q.title), h('p', null, q.overview.slice(0, 150) + (q.overview.length > 150 ? '…' : '')),
    h('div', { class: 'foot' }, q.created ? h('span', null, q.created) : null, h('span', null, plural(q.queryCount, 'query')), q.cdReadyCount ? h('span', { class: 'tag good' }, `${q.cdReadyCount} CD`) : null, q.tables.slice(0, 2).map((t) => h('span', { class: 'tag tbl' }, t)), q.tables.length > 2 ? `+${q.tables.length - 2}` : null));
}

/* ── MCP ──────────────────────────────────────────────────────── */
VIEWS.mcp = {
  render(main) {
    const card = (s) => h('div', { class: 'card mcp-card accent', style: `--c:${MCP_LAYER_ACCENT[s.layer] || '#4493f8'}` }, h('span', { class: 'layer-tag', style: `color:${MCP_LAYER_ACCENT[s.layer] || 'var(--accent)'}` }, `${s.layer} · ${s.kind}`), h('h3', null, s.name), h('p', null, s.summary),
      h('dl', { class: 'kv' }, h('dt', null, 'Auth'), h('dd', null, s.auth), h('dt', null, 'Permissions'), h('dd', null, s.permissions), h('dt', null, 'Docs'), h('dd', null, h('a', { href: s.docs, target: '_blank', rel: 'noopener' }, 'Documentation'))),
      h('div', { class: 'tools' }, s.tools.map((t) => h('span', { class: 'pill tool' }, t))),
      h('div', { class: 'foot' }, h('a', { href: `#/skills?mcp=${s.id}` }, `Used by ${plural(s.usedBy.length, 'skill')} →`)));
    main.append(h('div', { class: 'page-head' }, h('h1', null, 'MCP servers & integrations'), h('p', null, 'The Model Context Protocol gives GitHub Copilot controlled, authenticated access to data and knowledge, acting on your behalf (OBO) with your own Entra permissions. Skills declare which tools they need; nothing here changes tenant state.')),
      h('div', { class: 'callout' }, h('p', null, h('b', null, 'Microsoft-hosted, Entra ID authenticated. '), 'Sentinel, Defender, Perception, Graph and Azure MCP: nothing to install, no API keys, a much smaller supply chain.*'),
        h('p', { class: 'fine' }, '*Excluding optional local MCP Apps (heatmap, geomap).')),
      h('div', { class: 'mcp-grid' }, S.mcp.servers.map(card)),
      h('div', { class: 'section' }, h('h2', null, 'Data sources behind the servers'), h('div', { class: 'cards' }, S.mcp.dataSources.map((d) => h('div', { class: 'card' }, h('h3', null, d.name), h('p', null, d.detail))))),
      h('div', { class: 'section' }, h('h2', null, 'IP enrichment (enrich_ips.py)'), h('p', { class: 'count' }, `Local Python utility; API keys stay in a gitignored .env. Referenced by ${plural(S.mcp.enrichmentUsedBy.length, 'skill')}.`),
        h('div', { class: 'cards' }, S.mcp.enrichment.map((d) => h('div', { class: 'card' }, h('h3', null, d.name), h('p', null, d.detail))))));
  },
};

/* ── Mission Control ──────────────────────────────────────────── */
let mcTab = 'skills';
VIEWS['mission-control'] = {
  render(main) {
    const M = S.mc; const shot = h('div', { class: 'mc-pane' });
    const tabIcon = (t) => (t.iconImg ? h('img', { class: 'tab-ico', src: t.iconImg, alt: '' }) : document.createTextNode(t.icon));
    const tabs = h('div', { class: 'mc-tabs', role: 'tablist' });
    const imgTabs = M.tabs.filter((x) => x.image);
    function openLightbox(startId) {
      let i = Math.max(0, imgTabs.findIndex((x) => x.id === startId));
      const img = h('img', { alt: '' }); const cap = h('div', { class: 'lb-cap' }); const count = h('span', { class: 'lb-count' });
      const prev = h('button', { class: 'lb-nav prev', 'aria-label': 'Previous screenshot', onclick: (e) => { e.stopPropagation(); show(i - 1); } }, '‹');
      const next = h('button', { class: 'lb-nav next', 'aria-label': 'Next screenshot', onclick: (e) => { e.stopPropagation(); show(i + 1); } }, '›');
      const box = h('div', { class: 'lightbox', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Mission Control screenshot', onclick: () => close() },
        h('button', { class: 'lb-close', 'aria-label': 'Close', onclick: (e) => { e.stopPropagation(); close(); } }, '×'),
        prev, next, h('figure', { class: 'lb-fig', onclick: (e) => e.stopPropagation() }, img, h('figcaption', null, cap, count)));
      function show(n) {
        i = (n + imgTabs.length) % imgTabs.length; const t = imgTabs[i];
        img.src = t.image; img.alt = t.alt || t.label; cap.replaceChildren(tabIcon(t), ` ${t.label}: ${t.caption || ''}`);
        count.textContent = `${i + 1} / ${imgTabs.length}`;
        prev.hidden = next.hidden = imgTabs.length < 2;
      }
      function onKey(e) { if (e.key === 'Escape') close(); else if (e.key === 'ArrowLeft') show(i - 1); else if (e.key === 'ArrowRight') show(i + 1); }
      function close() { document.removeEventListener('keydown', onKey); box.remove(); document.body.classList.remove('lb-open'); }
      document.addEventListener('keydown', onKey); document.body.classList.add('lb-open'); document.body.append(box); show(i);
    }
    function pick(id) {
      mcTab = id; const t = M.tabs.find((x) => x.id === id);
      tabs.querySelectorAll('button').forEach((b) => { const on = b.dataset.id === id; b.classList.toggle('on', on); b.setAttribute('aria-selected', on); });
      shot.replaceChildren(
        h('div', { class: 'mc-pane-text' }, h('h3', null, t.headline), h('ul', null, t.points.map((p) => h('li', null, p)))),
        t.image ? h('figure', { class: 'shot' }, h('a', { href: t.image, title: 'Click to enlarge', onclick: (e) => { e.preventDefault(); openLightbox(t.id); } }, h('img', { src: t.image, alt: t.alt, loading: 'lazy' })), h('figcaption', null, t.caption, ' ', h('em', null, '(click to enlarge)')))
          : h('div', { class: 'shot placeholder' }, h('span', null, tabIcon(t)), h('p', null, `${t.label} tab`)));
    }
    M.tabs.forEach((t) => tabs.append(h('button', { class: 'mc-tab', role: 'tab', 'data-id': t.id, onclick: () => pick(t.id) }, tabIcon(t), ` ${t.label}`)));

    const steps = M.loop.steps.map((s, i) => h('div', { class: `loopstep w-${s.where}` }, h('span', { class: 'n' }, i + 1), h('b', null, s.title), h('p', null, s.detail), h('span', { class: 'tag' }, s.where)));
    const playLoop = () => { clearTimers(); steps.forEach((s) => s.classList.remove('on')); steps.forEach((s, i) => later(() => { steps.forEach((x) => x.classList.remove('on')); s.classList.add('on'); }, 200 + i * 1100)); later(() => steps.forEach((x) => x.classList.remove('on')), 200 + steps.length * 1100); };

    main.append(
      h('div', { class: 'page-head' }, h('span', { class: 'layer-tag' }, 'VS Code & GitHub Copilot app · canvas extension'), h('h1', null, 'Mission Control'), h('p', null, M.tagline)),
      h('div', { class: 'card', style: 'margin-bottom:18px' }, h('p', { style: 'color:var(--text)' }, M.intro),
        h('h3', { style: 'margin-top:8px' }, 'Start it'), promptRow(M.start.prompt), h('p', null, M.start.note)),
      h('h2', null, `${['Zero', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight'][M.tabs.length] || M.tabs.length} tabs, one surface`), tabs, shot,
      h('div', { class: 'section' }, h('h2', null, M.loop.title), h('p', { class: 'count' }, 'The human launches work and the agent reports back to the same surface.'),
        h('div', { class: 'loop' }, steps), h('div', { style: 'margin-top:12px' }, h('button', { class: 'btn', onclick: playLoop }, '▶ Walk through the loop'))),
      h('div', { class: 'section' }, h('h2', null, 'Features'), h('div', { class: 'cards' }, M.features.map((f) => h('div', { class: 'card' }, h('h3', null, `${f.icon} ${f.title}`), h('p', null, f.detail), f.bullets ? h('ul', { class: 'tight' }, f.bullets.map((b) => h('li', null, b))) : null)))),
      h('div', { class: 'section two' },
        h('div', { class: 'card' }, h('h3', null, M.internals.title), h('ul', { class: 'tight' }, M.internals.points.map((p) => h('li', null, p)))),
        h('div', { class: 'card' }, h('h3', null, 'Safety properties'), h('ul', { class: 'tight' }, M.safety.map((p) => h('li', null, p)))),
      ),
      h('p', { class: 'count', style: 'margin-top:16px' }, 'Source: ', h('a', { href: `https://github.com/${S.meta.repo}/tree/${S.meta.branch}/.github/extensions/skills-canvas`, target: '_blank', rel: 'noopener' }, '.github/extensions/skills-canvas'),
        ' · Canvas extensions: ', h('a', { href: 'https://docs.github.com/en/copilot/how-tos/github-copilot-app/working-with-canvas-extensions', target: '_blank', rel: 'noopener' }, 'GitHub docs')));
    pick(mcTab);
  },
};

/* ── MITRE ────────────────────────────────────────────────────── */
let mapFullState = false;   // full-screen state of the coverage map, kept across drawer / query round-trips
let mapReturn = false;      // a query was opened from a MITRE technique drawer: closing it goes back to the map
VIEWS.mitre = {
  render(main) {
    // Coming back from a query opened out of the map: restore the map (and its full-screen state) instead of the query list.
    const M = S.mitre; const max = Math.max(...M.techniques.map((t) => t.files.length));
    const cols = M.tactics.map((tac) => {
      const ts = M.techniques.filter((t) => t.tactics.includes(tac.shortname)).sort((a, b) => b.files.length - a.files.length || a.id.localeCompare(b.id));
      return h('div', { class: 'mcol' }, h('div', { class: 'mhead' }, tac.name, h('small', null, `${tac.id} · ${ts.length}/${tac.total}`)),
        ts.map((t) => h('button', { class: 'mcell', style: `--i:${(0.2 + 0.8 * t.files.length / max).toFixed(2)}`, title: `${t.id} ${t.name} · ${plural(t.files.length, 'file')}`, onclick: () => { location.hash = `#/mitre/${t.id}`; } }, h('i', null, t.id), t.name)));
    });
    const top = [...M.techniques].sort((a, b) => b.files.length - a.files.length).slice(0, 6);
    const fsBtn = h('button', { class: 'btn sm fs-btn', title: 'Toggle full screen', 'aria-pressed': 'false' }, '⤢ Full screen');
    const mapBox = h('div', { class: 'mapbox' },
      h('div', { class: 'legend' }, 'Fewer files', h('span', { class: 'bar' }), 'More files', h('span', { class: 'spacer' }), fsBtn),
      h('div', { class: 'matrix-wrap' }, h('div', { class: 'matrix' }, cols)));
    function setFull(on) {
      mapFullState = on;
      mapBox.classList.toggle('full', on); document.body.classList.toggle('map-full', on);
      fsBtn.textContent = on ? '⤡ Exit full screen' : '⤢ Full screen'; fsBtn.setAttribute('aria-pressed', on);
    }
    fsBtn.onclick = () => setFull(!mapBox.classList.contains('full'));
    document.addEventListener('keydown', function esc(e) { if (!mapBox.isConnected) { document.removeEventListener('keydown', esc); return; } if (e.key === 'Escape' && mapBox.classList.contains('full') && $('#drawer').hidden) setFull(false); });
    if (mapFullState) setFull(true);
    main.append(h('div', { class: 'page-head' }, h('h1', null, 'MITRE ATT&CK coverage'), h('p', null, `${M.totals.techniques} techniques and ${M.totals.subTechniques} sub-techniques are referenced by the query library. Darker cells are covered by more query files. Click a technique to see them.`)),
      mapBox,
      h('div', { class: 'section' }, h('h3', null, 'Most-covered techniques'),
        h('div', { class: 'meta' }, top.map((t) => h('a', { class: 'tag mitre', href: `#/mitre/${t.id}` }, `${t.id} ${t.name} · ${t.files.length}`)))),
      h('p', { class: 'count' }, M.attribution, ' Newer ATT&CK versions split Defense Evasion into Stealth and Defense Impairment; some techniques appear under more than one tactic. Coverage reflects what the query files declare, not detection quality.'));
  },
  detail(id) {
    const t = S.mitre.techniques.find((x) => x.id === id); if (!t) return;
    openDrawer('mitre', h('div', null, h('span', { class: 'layer-tag' }, t.tactics.join(' · ')), h('h2', null, `${t.id} ${t.name}`),
      h('p', null, h('a', { href: `https://attack.mitre.org/techniques/${t.id}/`, target: '_blank', rel: 'noopener' }, 'View on attack.mitre.org')),
      t.subs.length ? [h('h3', null, 'Sub-techniques referenced'), h('ul', null, t.subs.map((s) => h('li', null, h('a', { href: `https://attack.mitre.org/techniques/${s.id.replace('.', '/')}/`, target: '_blank', rel: 'noopener' }, s.id), ` ${s.name} · ${plural(s.files.length, 'file')}`)))] : null,
      h('h3', null, `Query files (${t.files.length})`), h('ul', null, t.files.map((f) => h('li', null, h('a', { href: `#/queries/${f}`, onclick: () => { mapReturn = true; } }, queryById(f)?.title || f)))),
      h('p', null, h('a', { class: 'btn sm', href: `#/queries?mitre=${t.id}` }, 'Filter the query library'))));
  },
};

/* ── Use cases ────────────────────────────────────────────────── */
function findingCard(f) {
  const sev = f.severity || 'info';
  return h('article', { class: `finding sev-${sev}` },
    h('div', { class: 'f-head' }, h('h4', { class: 'f-title' }, f.title),
      h('div', { class: 'f-tags' }, h('a', { class: 'pill skill', href: `#/skills/${f.skill}` }, f.skill), h('span', { class: `sevpill sev-${sev}` }, sev))),
    h('div', { class: 'f-scope' }, f.scope),
    h('p', { class: 'f-summary' }, f.summary),
    h('div', { class: 'f-chips' }, f.metrics.map((m) => h('span', { class: `mchip sev-${m.severity || 'info'}` }, m.label, ' ', h('b', null, m.value)))),
    h('div', { class: 'f-chips' }, f.entities.map((e) => h('span', { class: 'echip' }, `${e.type}: ${e.value}`))),
    f.reports && f.reports.length ? h('div', { class: 'f-reports' }, h('span', { class: 'f-label' }, 'Reports'), f.reports.map((r) => h('span', { class: 'repchip' }, '📄 ', r))) : null,
    h('div', { class: 'f-label' }, 'Recommended follow-ups'),
    h('div', { class: 'f-follow' }, f.followups.map((x) => h('div', { class: 'f-row' },
      h('a', { class: 'fbtn', href: `#/skills/${x.skill}` }, '▶ ', x.skill, ' → ', x.entity),
      h('span', { class: 'f-reason' }, x.reason)))));
}

let ucIdx = 0;
VIEWS.usecases = {
  render(main, params) {
    const U = S.uc; const pane = h('div');
    const want = U.useCases.findIndex((x) => x.id === (params && params.case));
    if (want >= 0) ucIdx = want;
    const list = h('div', { class: 'uc-list' });
    function pick(i) {
      ucIdx = i; clearTimers();
      list.querySelectorAll('button').forEach((b, n) => b.classList.toggle('on', n === i));
      const u = U.useCases[i];
      const steps = u.steps.map((st) => h('div', { class: 'step' }, h('b', null, st.title), h('p', null, st.detail),
        st.skill ? h('a', { class: 'pill skill', href: `#/skills/${st.skill}` }, st.skill) : null,
        st.mcp ? h('a', { class: 'pill tool', href: '#/mcp', title: mcpName(st.mcp) }, `${st.mcp} → ${st.tool}`) : null));
      const play = () => { clearTimers(); steps.forEach((s) => s.classList.remove('show')); steps.forEach((s, n) => later(() => s.classList.add('show'), 250 + n * 700)); };
      const f = u.finding;
      pane.replaceChildren(h('h2', null, u.title), h('p', { class: 'count' }, u.persona), h('p', null, u.summary),
        h('h3', null, 'You type'), promptRow(u.prompt),
        h('h3', null, 'What happens'), h('div', { class: 'timeline' }, steps), h('button', { class: 'btn', onclick: play }, '↻ Replay'),
        h('h3', { style: 'margin-top:22px' }, 'What you get back'), h('p', { class: 'count', style: 'margin-top:0' }, 'An example finding as Mission Control records it (synthetic data).'), findingCard(f),
        h('div', { class: 'callout' }, u.takeaway), h('h3', null, 'Skills involved'), h('div', { class: 'meta' }, u.skills.map((s) => h('a', { class: 'pill skill', href: `#/skills/${s}` }, s))));
      play();
    }
    U.useCases.forEach((u, i) => list.append(h('button', { onclick: () => pick(i) }, u.title, h('small', null, u.persona))));
    main.append(h('div', { class: 'page-head' }, h('h1', null, 'Use cases'), h('p', null, U.intro)), h('div', { class: 'uc' }, list, pane));
    pick(Math.min(ucIdx, U.useCases.length - 1));
  },
};

/* ── Get started ──────────────────────────────────────────────── */
VIEWS.start = {
  render(main) {
    const T = S.start; const G = T.guided;
    main.append(h('div', { class: 'page-head' }, h('h1', null, 'Get started'), h('p', null, 'From clone to first investigation. Full details live in the repository README.')),
      h('div', { class: 'card guided' }, h('span', { class: 'layer-tag' }, 'Fastest way in'), h('h2', { style: 'margin:0' }, G.title), h('p', { style: 'color:var(--text)' }, G.intro),
        h('div', { style: 'text-align:right' }, copyBtn(G.prompt, 'Copy prompt')), h('pre', { class: 'code prompt-block' }, h('code', null, G.prompt))),
      h('div', { class: 'section' }, h('h2', null, 'Or do it yourself'), h('h3', null, 'Prerequisites')), h('div', { class: 'cards' }, T.prereqs.map((p) => h('div', { class: 'card' }, h('h3', null, p.name), h('p', null, p.detail)))),
      h('div', { class: 'section' }, h('h2', null, 'Setup'), h('div', { class: 'steps' }, T.steps.map((s) => h('div', { class: 'stepcard' }, h('h3', null, s.title), kqlLess(s.code), h('p', null, s.note), s.link && h('a', { class: 'src-link', href: s.link.href, target: '_blank', rel: 'noopener noreferrer' }, s.link.label), s.alt && h('details', { class: 'alt' }, h('summary', null, s.alt.label), kqlLess(s.alt.code), s.alt.note && h('p', null, s.alt.note)))))),
      h('div', { class: 'section' }, h('h2', null, 'Prompts to try first'), T.prompts.map((p) => h('div', { class: 'prompt' }, h('code', null, p.prompt), p.skill ? h('a', { class: 'pill skill', href: `#/skills/${p.skill}` }, p.skill) : null, copyBtn(p.prompt)))),
      h('p', { class: 'count', style: 'margin-top:20px' }, h('a', { href: `https://github.com/${S.meta.repo}#readme`, target: '_blank', rel: 'noopener' }, 'Read the full README on GitHub →')));
  },
};
function kqlLess(code) { return h('div', null, h('div', { style: 'text-align:right' }, copyBtn(code)), h('pre', { class: 'code' }, h('code', null, code))); }

/* ── Global search ────────────────────────────────────────────── */
let searchIdx = null; let selIdx = 0; let curResults = [];
function buildSearch() {
  searchIdx = [
    ...S.skills.map((s) => ({ kind: 'Skill', title: s.title, sub: s.category, href: `#/skills/${s.id}`, hay: [s.name, s.description, s.triggers.join(' ')].join(' ').toLowerCase() })),
    ...S.queries.map((q) => ({ kind: 'Queries', title: q.title, sub: `${q.queryCount} queries`, href: `#/queries/${q.id}`, hay: qIndex().get(q.id) })),
    ...S.mitre.techniques.map((t) => ({ kind: 'MITRE', title: `${t.id} ${t.name}`, sub: `${t.files.length} files`, href: `#/mitre/${t.id}`, hay: `${t.id} ${t.name}`.toLowerCase() })),
    ...S.mcp.servers.map((s) => ({ kind: 'MCP', title: s.name, sub: s.layer, href: '#/mcp', hay: [s.name, s.summary, s.tools.join(' ')].join(' ').toLowerCase() })),
    ...S.mc.tabs.map((t) => ({ kind: 'Mission', title: `Mission Control: ${t.label}`, sub: 'canvas', href: '#/mission-control', hay: ['mission control canvas', t.label, t.headline, t.points.join(' ')].join(' ').toLowerCase() })),
    ...S.mc.features.map((f) => ({ kind: 'Mission', title: `Mission Control: ${f.title}`, sub: 'canvas', href: '#/mission-control', hay: ['mission control canvas', f.title, f.detail].join(' ').toLowerCase() })),
  ];
}
function runSearch() {
  const terms = $('#searchInput').value.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (!searchIdx) buildSearch();
  curResults = terms.length ? searchIdx.filter((r) => terms.every((t) => r.hay.includes(t))).sort((a, b) => (b.title.toLowerCase().includes(terms[0]) ? 1 : 0) - (a.title.toLowerCase().includes(terms[0]) ? 1 : 0)).slice(0, 30) : [];
  selIdx = 0; renderResults(terms.length > 0);
}
function renderResults(hasQuery) {
  $('#searchResults').replaceChildren(...(curResults.length ? curResults.map((r, i) => h('div', { class: 'res' + (i === selIdx ? ' sel' : ''), onclick: () => go(r) }, h('span', { class: 'kind' }, r.kind), h('span', null, r.title), h('small', null, r.sub)))
    : [h('div', { class: 'empty', style: 'border:0' }, hasQuery ? 'No matches' : 'Type to search skills, queries, techniques and MCP servers')]));
}
function go(r) { closeSearch(); location.hash = r.href; }
function openSearch() { $('#searchModal').hidden = false; const i = $('#searchInput'); i.value = ''; i.focus(); curResults = []; renderResults(false); }
function closeSearch() { $('#searchModal').hidden = true; }

/* ── Boot ─────────────────────────────────────────────────────── */
async function boot() {
  const nav = $('#nav'); SECTIONS.forEach(([s, label]) => nav.append(h('a', { href: s ? `#/${s}` : '#/', 'data-s': s }, label)));
  $('#menuBtn').addEventListener('click', (e) => { e.stopPropagation(); setMenu(!document.body.classList.contains('menu-open')); });
  document.addEventListener('click', (e) => { if (document.body.classList.contains('menu-open') && !e.target.closest('#nav')) setMenu(false); });
  $('#themeBtn').addEventListener('click', () => { const t = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'; document.documentElement.dataset.theme = t; localStorage.setItem('theme', t); });
  $('#searchBtn').addEventListener('click', openSearch);
  $('#drawerMask').addEventListener('click', () => closeDrawer(true));
  $('#searchModal').addEventListener('click', (e) => { if (e.target.id === 'searchModal') closeSearch(); });
  $('#searchInput').addEventListener('input', runSearch);
  document.addEventListener('keydown', (e) => {
    const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName || '');
    if (e.key === '/' && !typing && $('#searchModal').hidden) { e.preventDefault(); openSearch(); }
    else if (e.key === 'Escape') { if (document.body.classList.contains('menu-open')) setMenu(false); else if (!$('#searchModal').hidden) closeSearch(); else if (!$('#drawer').hidden) closeDrawer(true); }
    else if (!$('#searchModal').hidden && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) { e.preventDefault(); selIdx = Math.max(0, Math.min(curResults.length - 1, selIdx + (e.key === 'ArrowDown' ? 1 : -1))); renderResults(true); $('#searchResults .sel')?.scrollIntoView({ block: 'nearest' }); }
    else if (!$('#searchModal').hidden && e.key === 'Enter' && curResults[selIdx]) go(curResults[selIdx]);
  });
  try {
    const [meta, skills, queries, mcp, mitre, arch, uc, start, mc] = await Promise.all(['data/meta.json', 'data/skills.json', 'data/queries.json', 'data/mcp.json', 'data/mitre.json', 'content/architecture.json', 'content/usecases.json', 'content/start.json', 'content/missioncontrol.json'].map(getJson));
    Object.assign(S, { meta, skills, queries, mcp, mitre, arch, uc, start, mc });
  } catch (e) {
    $('#main').replaceChildren(h('div', { class: 'empty' }, h('h2', null, 'Site data not found'), h('p', null, 'Generate it first: python scripts/build_site_data.py, then serve the site/ folder over http.'), h('code', null, String(e.message))));
    return;
  }
  $('#footMeta').textContent = `Catalog generated ${S.meta.generated.replace('T', ' ').replace('Z', ' UTC')} from ${S.meta.repo}@${S.meta.branch}`;
  window.addEventListener('hashchange', route); route();
}
boot();
