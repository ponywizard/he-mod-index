'use strict';
const view = document.querySelector('#view');
const message = document.querySelector('#message');
const DEFAULT_MOD_IMAGE = '/default-mod.png';
let session = {user: null, csrf: ''};
let mods = [];
let routeVersion = 0;
let sort = {key: 'updated_at', direction: -1};
let filter = '';
const MODS_PER_PAGE = 10;
const INDEX_COLUMNS = [
  [['name', 'Description']],
  [['upvotes', 'Up', 'Upvotes'], ['rating', 'Net', 'Net score (upvotes minus downvotes)'], ['downvotes', 'Down', 'Downvotes']],
  [['created_at', 'Added']],
  [['updated_at', 'Updated']]
];
let indexPageNumber = 1;
let disposeEditor = null;
let disposeGallery = null;
const expandedMods = new Set();
let postObserver = null;
let postLayoutFrame = 0;
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const date = value => new Date(value * 1000).toLocaleDateString(undefined, {year: 'numeric', month: 'short', day: 'numeric'});
const signed = n => n > 0 ? `+${n}` : String(n);
const link = (url, label) => `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>`;
function notice(text, success = false) {message.textContent = text; message.className = success ? 'success' : ''; message.hidden = !text;}
async function api(path, options = {}) {
  const headers = {'X-CSRF-Token': session.csrf, ...options.headers};
  if (options.body && typeof options.body !== 'string' && !(options.body instanceof Blob)) {
    options.body = JSON.stringify(options.body); headers['Content-Type'] = 'application/json';
  }
  const response = await fetch(path, {...options, headers, credentials: 'same-origin'});
  const data = await response.json();
  if (!response.ok) {
    const retry = Number(response.headers.get('Retry-After'));
    throw new Error((data.error || 'Request failed.') + (retry ? ` Retry in ${Math.ceil(retry / 60)} minute(s).` : ''));
  }
  return data;
}
function nav() {
  const u = session.user;
  const header = document.querySelector('#nav');
  header.innerHTML = '<a href="/" data-nav>Index</a>';
  if (u) {
    header.insertAdjacentHTML('beforeend', `<a href="/submit" data-nav>Add mod</a><a href="/account" data-nav>Account</a>${u.role === 'admin' ? '<a href="/admin" data-nav>Admin</a>' : ''}<span class="identity">${esc(u.anonymous ? 'Anonymous' : u.username)}</span><button class="link-button" id="logout">Sign out</button>`);
  } else if (location.pathname !== '/login') {
    const path = location.pathname === '/register' ? nextPath() : location.pathname + location.search;
    header.insertAdjacentHTML('beforeend', `<a id="sign-in" href="${esc(signInURL(path))}" data-nav>Sign in</a>`);
  }
}
async function refreshSession() {session = await api('/api/session');}
function navigate(path, replace = false) {history[replace ? 'replaceState' : 'pushState']({}, '', path); render();}
function signInURL(path) {return path === '/' ? '/login' : `/login?next=${encodeURIComponent(path)}`;}
function nextPath() {const path = new URLSearchParams(location.search).get('next'); return path && /^\/(?:mod\/\d+|submit|account|admin)?(?:\?[^#]*)?$/.test(path) ? path : '/';}
function needUser() {if (session.user) return true; navigate(signInURL(location.pathname + location.search), true); return false;}
function badge(m) {
  if (m.approval === 'none') return '';
  const label = m.approval === 'current' ? `Approved by ${m.approved_by} for this release` : `Approved by ${m.approved_by} for an earlier release`;
  return `<span class="approval ${m.approval === 'stale' ? 'stale' : ''}" title="${esc(label)}" aria-label="${esc(label)}">✓</span>`;
}
function auditStatus(s = {}) {
  if (s.state === 'incomplete' && s.progress === 'queued') return {icon: '⏳', text: 'Queued for an automated review.'};
  const states = {
    no_findings: ['✅', 'ClamAV found no threat and the source review found no concerns.'],
    findings: ['⚠️', 'Automated review found concerns. Open the report for evidence.'],
    red_flag: ['🚩', 'ClamAV detection, encrypted content, or a serious security finding. Open the report.'],
    incomplete: ['❓', 'Review incomplete or awaiting a fresh download check.'],
    stale: ['❓', 'An earlier release was reviewed; this release needs a review.'],
    not_reviewed: ['❓', 'No automated security review published for this release.']
  };
  const progress = {
    running: 'Automated review is running.',
    needs_download: 'A direct package or source download is needed.',
    download_failed: 'The download could not be fetched or resolved.',
    inspection_failed: 'Isolated inspection could not complete.',
    review_failed: 'The review failed validation or could not complete.',
    inspection_limit: 'Package exceeds inspection limits; no model review was performed.',
    request_limit: 'Review input exceeds the request limit; no model review was performed.',
    clamav_incomplete: 'A completed ClamAV scan is needed for this download.',
    unreadable: 'No readable source was available for review.',
    partial_review: 'Source was reviewed, but some package content remains unassessed.',
    stale: 'The download needs a fresh check; an earlier report is available.',
    mixed: 'Downloads have different review statuses. Open the report for details.'
  };
  const [icon, fallback] = states[s.state] || states.not_reviewed;
  const text = s.state === 'incomplete' ? s.reason || progress[s.progress] || fallback : fallback;
  return {icon, text: text + ((s.state === 'findings' || s.state === 'red_flag') && !s.complete ? ' Coverage is also incomplete.' : '')};
}
function securityBadge(m) {
  const {icon, text} = auditStatus(m.security_review);
  return `<a class="audit-icon" href="/mod/${m.id}#security-review" data-nav title="${esc(text)}" aria-label="Agent Security Review: ${esc(text)}"><span aria-hidden="true">${icon}</span><span class="audit-tooltip" aria-hidden="true">${esc(text)}</span></a>`;
}
function securityReview(m) {
  return `<details id="security-review" class="release-history security-review"><summary><span aria-hidden="true">${auditStatus(m.security_review).icon}</span> Agent Security Review</summary><div data-audit-report><p>Loading review…</p></div></details>`;
}
function renderAuditCoverage(issues = []) {
  if (!issues.length) return '';
  const labels = {limit:'Inspection limits', unsupported:'Opaque resources', opaque_buffer:'Unreviewed buffers', recovery_failed:'Recovery errors', encrypted:'Encrypted content', cross_file_scope:'Cross-file coverage', release_source_only:'Release binaries not verified'};
  const groups = new Map();
  for (const issue of issues) {
    const key = issue.code || 'other';
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(issue);
  }
  return `<details class="audit-coverage"><summary>Coverage details · ${issues.length} ${issues.length === 1 ? 'entry' : 'entries'}</summary>${[...groups].map(([code, items]) => `<details><summary>${esc(labels[code] || code)} (${items.length})</summary><ul>${items.map(i => `<li><code>${esc(i.path)}</code>: ${esc(i.detail)}</li>`).join('')}</ul></details>`).join('')}</details>`;
}
function renderClamScan(r) {
  if (!r.sha256) return '';
  const s = r.clamav;
  if (!s) return '<p>ClamAV scan pending or unrecorded.</p>';
  const labels = {no_detection: 'No threat detected', detected: 'Threat detected', limit: 'Scan limit reached', unavailable: 'Scan unavailable'};
  const detail = [labels[s.status] || 'Unknown scan result', s.signature, s.engine && `Engine ${s.engine}`, s.daily_version && `Daily database ${s.daily_version}`];
  return `<p>ClamAV · ${detail.filter(Boolean).map(esc).join(' · ')}</p>`;
}
function renderAuditReports(data) {
  const status = auditStatus(data.summary);
  return `<p>${esc(status.text)}</p><p class="muted">Automated static analysis, separate from human approval. Applies to the file hashes below as downloaded at the stated time; remote files can change.</p>${data.reports.map(r => `<section class="audit-artifact"><h4>${esc(r.version)} · ${link(r.url, 'Listed download')}</h4>${r.resolved_url && r.resolved_url !== r.url ? `<p>${link(r.resolved_url, (r.issues || []).some(i => i.code === 'release_source_only') ? 'Release source archive' : 'Resolved package')}</p>` : ''}<p>${r.current_release ? r.fresh ? 'Current release · Download check current' : 'Current release · Needs a fresh or completed check' : 'Earlier release'}${r.checked_at ? ` · Downloaded ${esc(new Date(r.checked_at * 1000).toLocaleString())}` : ''}</p><p>${esc(r.summary || (r.state === 'running' ? 'Review running.' : 'Queued for review.'))}</p>${r.sha256 ? `<p class="audit-hash">SHA-256: <code>${esc(r.sha256)}</code></p>` : ''}${renderClamScan(r)}${r.model && r.model_reviewed !== false ? `<p class="muted">${esc(r.model)} · ${esc(r.reasoning)}${r.reviewed_at ? ` · Reviewed ${esc(new Date(r.reviewed_at * 1000).toLocaleString())}` : ''}</p><p>Coverage: ${r.complete ? 'Supplied source reviewed; assets are hashed, not executed or decoded by the model.' : 'Incomplete. Some content or behavior could not be assessed.'}</p>` : ''}${r.multi_pass ? `<p>${esc(r.multi_pass.source_passes)} source passes + cross-file synthesis</p>${r.multi_pass.open_questions?.length ? `<details class="audit-questions"><summary>Open questions</summary><ul>${r.multi_pass.open_questions.map(q => `<li>${esc(q)}</li>`).join('')}</ul></details>` : ''}` : ''}${renderAuditCoverage(r.issues)}${(r.findings || []).map(f => `<details class="audit-finding"><summary>${esc(f.severity)}${f.category ? ` · ${esc(f.category.replaceAll('_', ' '))}` : ''} · ${esc(f.title)}</summary><p>${esc(f.detail)}</p>${f.evidence.map(e => `<p><code>${esc(e.path)}:${e.line}</code></p><pre>${esc(e.quote)}</pre>`).join('')}</details>`).join('')}${r.scope ? `<p class="muted">${esc(r.scope)}</p>` : ''}</section>`).join('') || '<p>No reports yet.</p>'}`;
}

function wireSecurityReview(m) {
  const disclosure = view.querySelector('#security-review'), content = disclosure.querySelector('[data-audit-report]');
  let loaded = false;
  const load = async () => {
    if (!disclosure.open || loaded) return;
    loaded = true;
    try {
      const data = await api(`/api/mods/${m.id}/security-review`);
      if (!content.isConnected) return;
      disclosure.querySelector('summary > span').textContent = auditStatus(data.summary).icon;
      content.innerHTML = `<div class="actions"><button type="button" data-audit-copy>Copy for coding agent</button><a href="/api/mods/${m.id}/security-review.txt" download>Download report</a></div>` + renderAuditReports(data);
      content.querySelector('[data-audit-copy]').addEventListener('click', async event => {
        const button = event.currentTarget; button.disabled = true;
        try {
          if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable. Use Download report to save the text.');
          const response = await fetch(`/api/mods/${m.id}/security-review.txt`, {credentials:'same-origin'});
          if (!response.ok) throw new Error('Could not load the report.');
          await navigator.clipboard.writeText(await response.text());
          notice('Report copied.', true);
        } catch (error) {notice(error.message);}
        finally {button.disabled = false;}
      });
      if (location.hash === '#security-review') disclosure.scrollIntoView({block:'start'});
      if (session.user?.role === 'admin') {
        const proposals = await api(`/api/admin/mods/${m.id}/audit-editorial`);
        if (!content.isConnected) return;
        content.insertAdjacentHTML('beforeend', `<div class="actions"><button type="button" data-audit-recheck>Check downloads</button></div><p class="muted">Checks run in the background. Existing paid reviews are reused for identical bytes.</p>${proposals.length ? `<details><summary>Editorial suggestions (admin)</summary>${proposals.map(p => `<section><p>${esc(p.state)} · ${link(p.url, 'Download source')}</p><h4>${esc(p.proposal.name)}</h4><p>${esc(p.proposal.short_description)}</p><div class="description">${esc(p.proposal.description)}</div><p class="muted">${esc(p.proposal.rationale)}</p></section>`).join('')}</details>` : ''}`);
        content.querySelector('[data-audit-recheck]').addEventListener('click', async event => {
          event.target.disabled = true;
          try {await api(`/api/admin/mods/${m.id}/security-review`, {method:'POST', body:{revision:m.revision}}); notice('Download checks queued.', true);}
          catch (error) {notice(error.message); event.target.disabled = false;}
        });
      }
    } catch (error) {if (content.isConnected) content.textContent = error.message; loaded = false;}
  };
  disclosure.addEventListener('toggle', load);
  if (location.hash === '#security-review') {disclosure.open = true; load(); disclosure.scrollIntoView({block:'start'});}
}
function votes(m) {
  return `<div class="votes" data-mod="${m.id}">
    <button data-vote="1" aria-label="Upvote ${esc(m.name)}, ${m.upvotes} up" aria-pressed="${m.my_vote === 1}">▲ ${m.upvotes}</button>
    <span class="score" title="Net score (upvotes minus downvotes)">${signed(m.rating)}</span>
    <button data-vote="-1" aria-label="Downvote ${esc(m.name)}, ${m.downvotes} down" aria-pressed="${m.my_vote === -1}">▼ ${m.downvotes}</button>
  </div>`;
}
function authorWithSource(m) {
  return m.author_source === 'github' ? `${m.author} (GitHub repository owner)` : m.author;
}
function field(label, name, value = '', options = {}) {
  const id = `field-${name}`;
  const attrs = `${options.required ? ' required' : ''}${options.max ? ` maxlength="${options.max}"` : ''}${options.min ? ` minlength="${options.min}"` : ''}${options.autocomplete ? ` autocomplete="${options.autocomplete}"` : ''}`;
  return `<div class="field"><label for="${id}">${label}</label>${options.area ? `<textarea id="${id}" name="${name}" rows="${options.rows || 5}"${attrs}>${esc(value)}</textarea>` : `<input id="${id}" name="${name}" type="${options.type || 'text'}" value="${esc(value)}"${attrs}>`}${options.hint ? `<small>${options.hint}</small>` : ''}</div>`;
}
function wireForm(id, handler) {
  document.querySelector(id).addEventListener('submit', async event => {
    event.preventDefault(); notice('');
    const form = event.currentTarget, button = event.submitter;
    if (button) button.disabled = true;
    try {await handler(form, button);} catch (error) {notice(error.message);} finally {if (button) button.disabled = false;}
  });
}
function indexURL(page) {
  const query = new URLSearchParams();
  if (page > 1) query.set('page', page);
  if (filter) query.set('q', filter);
  if (sort.key !== 'updated_at' || sort.direction !== -1) {
    query.set('sort', sort.key); query.set('dir', sort.direction === 1 ? 'asc' : 'desc');
  }
  return '/' + (query.size ? `?${query}` : '');
}
function pageLink(page, label, control = '', disabled = false) {
  const attrs = control ? ` data-page-control="${control}"` : '';
  if (disabled) return `<span${attrs} aria-disabled="true">${label}</span>`;
  return `<a href="${esc(indexURL(page))}" data-index-page="${page}"${attrs}${page === indexPageNumber && !control ? ' aria-current="page"' : ''}>${label}</a>`;
}
function indexHeader(options) {
  const active = options.find(([key]) => key === sort.key);
  const order = active ? (sort.direction === 1 ? 'ascending' : 'descending') : 'none';
  const buttons = options.map(([key, label, description]) => {
    const hint = description ? ` title="${description}" aria-label="Sort by ${description}"` : '';
    const arrow = key === sort.key ? (sort.direction === 1 ? ' ↑' : ' ↓') : '';
    return `<button data-sort="${key}"${hint}>${label}${arrow}</button>`;
  }).join('');
  if (options.length === 1) return `<th scope="col" aria-sort="${order}">${buttons}</th>`;
  return `<th scope="col" aria-label="${active?.[2] || 'Votes'}" aria-sort="${order}"><div class="vote-sorts">${buttons}</div></th>`;
}
function indexTable() {
  const terms = filter.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const filtered = mods.filter(m => terms.every(t => `${m.name} ${m.author} ${m.short_description} ${m.description} ${m.version} ${m.game_version} ${(m.search_aliases || []).join(' ')} ${(m.downloads || []).map(d => d.filename).join(' ')}`.toLowerCase().includes(t)));
  filtered.sort((a, b) => {const av = a[sort.key], bv = b[sort.key]; const result = typeof av === 'string' ? av.localeCompare(bv) : av - bv; return result * sort.direction || b.id - a.id;});
  const pageCount = Math.max(1, Math.ceil(filtered.length / MODS_PER_PAGE));
  indexPageNumber = Math.min(Math.max(1, indexPageNumber), pageCount);
  const visible = filtered.slice((indexPageNumber - 1) * MODS_PER_PAGE, indexPageNumber * MODS_PER_PAGE);
  for (const pager of document.querySelectorAll('[data-pagination]')) {
    pager.hidden = pageCount <= 1;
    pager.innerHTML = pageLink(1, 'First', 'first', indexPageNumber === 1) + pageLink(indexPageNumber - 1, 'Previous', 'previous', indexPageNumber === 1)
      + Array.from({length: pageCount}, (_, i) => pageLink(i + 1, `[${i + 1}]`)).join('')
      + pageLink(indexPageNumber + 1, 'Next', 'next', indexPageNumber === pageCount) + pageLink(pageCount, 'Last', 'last', indexPageNumber === pageCount);
  }
  const url = indexURL(indexPageNumber);
  history.replaceState({}, '', url);
  const signIn = document.querySelector('#sign-in');
  if (signIn) signIn.href = signInURL(url);
  document.querySelector('#mod-count').textContent = `${filtered.length} / ${mods.length} mods`;
  document.querySelector('#mod-table').innerHTML = `<table class="index">
    <colgroup><col class="index-image"><col><col class="index-rating"><col class="index-date"><col class="index-date"></colgroup>
    <thead><tr><th scope="col" aria-label="Image"></th>${INDEX_COLUMNS.map(indexHeader).join('')}</tr></thead>
    <tbody>${visible.length ? visible.map(m => {
      const expanded = expandedMods.has(m.id);
      const version = `${m.version}${m.game_version ? ` · HE ${m.game_version}` : ''}`;
      return `<tr data-index-mod="${m.id}"${expanded ? ' class="is-expanded"' : ''}>
        <td class="mod-image-cell"><div class="image-content"><a href="/mod/${m.id}" data-nav class="thumbnail-link" aria-label="View ${esc(m.name)}"><img class="thumbnail" src="${esc(m.thumbnail_url || DEFAULT_MOD_IMAGE)}" alt="" width="96" height="96" loading="lazy"></a></div></td>
        <td class="description-cell"><div class="post-preview" id="mod-post-${m.id}"><div class="name-heading"><a class="mod-name" href="/mod/${m.id}" data-nav title="${esc(m.name)}">${esc(m.name)}</a>${badge(m)}<div class="post-header">${securityBadge(m)}<span class="post-author" title="${esc(authorWithSource(m))}">${esc(m.author)}</span><span class="post-version" title="${esc(version)}">${esc(version)}</span></div></div><div class="post-subject">${esc(m.short_description)}</div><div class="post-body">${esc(m.description)}</div><button type="button" class="link-button post-more" data-expand-mod="${m.id}" aria-expanded="${expanded}" aria-controls="mod-post-${m.id}" hidden>${expanded ? 'Show less' : 'Show more'}</button></div></td>
        <td>${votes(m)}</td><td class="date">${date(m.created_at)}</td><td class="date">${date(m.updated_at)}</td>
      </tr>`;
    }).join('') : `<tr><td colspan="5" class="empty">${mods.length ? 'No matches.' : 'No mods yet.'}</td></tr>`}</tbody>
  </table>`;
  queuePostLayout();
}
function queuePostLayout() {
  cancelAnimationFrame(postLayoutFrame);
  postLayoutFrame = requestAnimationFrame(fitPostPreviews);
}
function fitPostPreviews() {
  postLayoutFrame = 0;
  for (const row of document.querySelectorAll('[data-index-mod]')) {
    const body = row.querySelector('.post-body');
    const subject = row.querySelector('.post-subject');
    const button = row.querySelector('.post-more');
    const expanded = row.classList.contains('is-expanded');
    body.style.webkitLineClamp = 'unset';
    body.style.maxHeight = '';
    button.textContent = expanded ? 'Show less' : 'Show more';
    button.setAttribute('aria-expanded', String(expanded));
    button.hidden = !expanded;
    if (expanded) continue;
    const overflows = body.scrollHeight > body.clientHeight + 1 || subject.scrollHeight > subject.clientHeight + 1;
    if (overflows) {
      button.hidden = false;
      const lineHeight = parseFloat(getComputedStyle(body).lineHeight);
      const lines = Math.max(1, Math.floor(body.clientHeight / lineHeight));
      body.style.webkitLineClamp = String(lines);
      body.style.maxHeight = `${lines * lineHeight}px`;
    }
  }
}
async function indexPage(current) {
  const query = new URLSearchParams(location.search), page = Number(query.get('page') || 1);
  indexPageNumber = Number.isSafeInteger(page) && page > 0 ? page : 1;
  filter = query.get('q') || '';
  const key = query.get('sort');
  sort = {key: INDEX_COLUMNS.flat().some(([field]) => field === key) ? key : 'updated_at', direction: query.get('dir') === 'asc' ? 1 : query.get('dir') === 'desc' ? -1 : key === 'name' ? 1 : -1};
  const loaded = await api('/api/mods'); if (current !== routeVersion) return; mods = loaded;
  view.innerHTML = `<div class="toolbar"><label for="filter">Filter</label><input id="filter" type="search" placeholder="Name, author, description…" value="${esc(filter)}" autocomplete="off"><span class="count" id="mod-count" role="status"></span></div><nav class="pagination" data-pagination aria-label="Mod pages"></nav><div class="scroll" id="mod-table"></div><nav class="pagination" data-pagination aria-label="Mod pages at bottom"></nav>`;
  document.querySelector('#filter').addEventListener('input', event => {filter = event.target.value; indexPageNumber = 1; indexTable();});
  indexTable();
  if (typeof ResizeObserver !== 'undefined') {
    postObserver = new ResizeObserver(queuePostLayout);
    postObserver.observe(document.querySelector('#mod-table'));
  }
}
function authPage(register) {
  view.innerHTML = `<section class="panel narrow"><h2>${register ? 'Register' : 'Sign in'}</h2><form id="auth-form">${field('Username', 'username', '', {required: true, max: 32, autocomplete: 'username'})}${field('Password', 'password', '', {required: true, type: 'password', max: 128, min: register ? 10 : undefined, autocomplete: register ? 'new-password' : 'current-password', hint: register ? 'At least 10 characters.' : ''})}<button type="submit">${register ? 'Register' : 'Sign in'}</button></form></section>`;
  wireForm('#auth-form', async form => {await api(`/api/${register ? 'register' : 'login'}`, {method: 'POST', body: Object.fromEntries(new FormData(form))}); await refreshSession(); navigate(nextPath(), true);});
}
async function editorPage(id, current) {
  if (!needUser()) return;
  const m = id ? await api(`/api/mods/${id}`) : {}; if (current !== routeVersion) return;
  if (id && m.id !== Number(id)) {
    id = m.id;
    history.replaceState({}, '', `/mod/${id}/edit${location.search}${location.hash}`);
  }
  if (id && m.user_id !== session.user.id && session.user.role !== 'admin') throw new Error('You do not own this mod.');
  view.innerHTML = `<section class="panel editor"><h2>${id ? 'Edit mod' : 'Add mod'}</h2><form id="mod-form">
    ${field('Name', 'name', m.name, {required: true, max: 100})}
    <div class="fields">${field('Mod version', 'version', m.version, {required: true, max: 64})}${field('Home: Equestria version', 'game_version', m.game_version, {max: 64})}</div>
    <fieldset class="download-editor" id="download-editor"><legend>Downloads</legend><div data-download-rows></div><button type="button" data-add-link>Add link</button></fieldset>
    ${field('Repository URL', 'repository_url', m.repository_url, {type: 'url', max: 2048})}
    ${field('Short description', 'short_description', m.short_description, {required: true, max: 240})}
    ${field('Description', 'description', m.description, {area: true, rows: 9, max: 20000})}
    <fieldset class="image-editor" id="image-editor"><legend>Image (optional)</legend>
      <div class="field"><label for="image-file">Upload</label><input id="image-file" data-image-file type="file" accept="image/png,image/jpeg,image/gif"><small>PNG, JPEG, GIF · up to 4 MiB</small></div>
      <div class="field"><label for="image-url">Or import from URL</label><div class="image-url-row"><input id="image-url" data-image-url type="url" maxlength="2048"><button type="button" data-load-image>Load</button></div></div>
      <div data-crop-panel hidden><label for="crop-canvas">Thumbnail</label><div class="crop-layout"><canvas id="crop-canvas" width="256" height="256" tabindex="0" role="img" aria-label="Square thumbnail crop. Drag or use arrow keys to move."></canvas><div class="crop-controls"><label for="crop-zoom">Zoom</label><input id="crop-zoom" data-crop-zoom type="range" min="1" max="4" step="0.01" value="1"><label for="crop-x">Horizontal</label><input id="crop-x" data-crop-x type="range" min="0" max="100" step="0.1" value="50"><label for="crop-y">Vertical</label><input id="crop-y" data-crop-y type="range" min="0" max="100" step="0.1" value="50"><small>Drag to position.</small></div></div></div>
      <button type="button" class="link-button danger" data-remove-image hidden>Remove image</button>
    </fieldset>
    <div class="actions"><button type="submit">Save</button><a href="${id ? `/mod/${id}` : '/'}" data-nav>Cancel</a></div>
  </form></section>`;
  const downloads = new DownloadEditor(document.querySelector('#download-editor'), m.downloads || []);
  const image = new ImageEditor(document.querySelector('#image-editor'), m);
  disposeEditor = () => image.dispose();
  wireForm('#mod-form', async form => {
    await image.prepare();
    const data = new FormData(form);
    const input = Object.fromEntries(['name', 'version', 'game_version', 'repository_url', 'short_description', 'description'].map(key => [key, data.get(key)]));
    input.downloads = downloads.values(); input.image_url = image.imageURL();
    const saved = await api(id ? `/api/mods/${id}` : '/api/mods', {method: id ? 'PUT' : 'POST', body: input});
    // Retain a newly created listing ID if saving its image fails, so retrying
    // the form updates that listing rather than creating a duplicate.
    id = saved.id; image.mod = saved; history.replaceState({}, '', `/mod/${id}/edit`);
    try {await image.save(saved.id);} catch (error) {throw new Error(`Mod saved. Image save failed: ${error.message}`);}
    navigate(`/mod/${saved.id}`);
  });
}
function sourcePost(post) {
  const lines = post.text.split('\n').map(line => `<span${line.trimStart().startsWith('>') ? ' class="source-quote"' : ''}>${esc(line)}</span>`).join('\n');
  const image = post.image && /\.(?:png|jpe?g|gif)(?:\?|$)/i.test(post.image) ? `/api/source-posts/${Number(post.id)}/image` : '';
  return `<article class="source-post"><div class="source-heading"><span class="post-author">${esc(post.author || 'Anonymous')}</span><time datetime="${new Date(post.time * 1000).toISOString()}">${date(post.time)}</time>${link(post.url, `No. ${post.id}`)}</div>${image ? `<a class="source-attachment" href="${image}" target="_blank" rel="noopener noreferrer"><img src="${image}" alt="Post attachment" loading="lazy" data-source-image><span hidden>Attachment unavailable</span></a>` : ''}<div class="source-body">${lines}</div></article>`;
}
document.addEventListener('error', event => {
  if (!event.target.matches?.('[data-source-image]')) return;
  event.target.hidden = true;
  event.target.nextElementSibling.hidden = false;
}, true);
function releaseHistory(releases) {
  if (!releases.length) return '';
  return `<details class="release-history"><summary>Post history (${releases.length})</summary><ol>${releases.map(r => `<li><div class="history-heading">${link(r.source_url, r.version)} · <time datetime="${new Date(r.posted_at * 1000).toISOString()}">${date(r.posted_at)}</time></div><p>${esc(r.short_description)}</p>${r.description ? `<div class="description">${esc(r.description)}</div>` : ''}${r.source ? sourcePost(r.source) : ''}<ul class="downloads">${r.downloads.map(d => `<li>${link(d.url, d.filename)}</li>`).join('')}</ul></li>`).join('')}</ol></details>`;
}
function imageCaption(im) {
  return `<p>${esc(im.description)}</p><div class="image-source"><span>${im.version === 'Unversioned' ? 'Unversioned' : `Version ${esc(im.version)}`}</span> · ${link(im.source_url, 'Desuarchive post')} · ${date(im.posted_at)}</div>`;
}
function modGallery(images, name) {
  if (!images.length) return '';
  return `<section class="mod-gallery" aria-labelledby="gallery-title"><h3 id="gallery-title" class="section-title">Images</h3><div class="gallery-grid">${images.map((im, index) => `<figure><button type="button" class="gallery-open" data-gallery-image="${index}" aria-label="View ${esc(name)} image ${index + 1}"><img src="${esc(im.image_url)}" alt="${esc(name)} · ${esc(im.version)}" loading="lazy"></button><figcaption>${imageCaption(im)}</figcaption></figure>`).join('')}</div></section>`;
}
function wireGallery(images, name) {
  if (!images.length) return;
  view.insertAdjacentHTML('beforeend', `<dialog class="image-viewer" aria-labelledby="viewer-title"><div class="viewer-header"><h2 id="viewer-title">${esc(name)} images</h2><button type="button" data-viewer-close autofocus>Close</button></div><figure><img class="viewer-image" alt=""><figcaption></figcaption></figure><div class="viewer-controls"><button type="button" data-viewer-previous${images.length < 2 ? ' hidden' : ''}>Previous</button><span class="viewer-position" role="status"></span><button type="button" data-viewer-next${images.length < 2 ? ' hidden' : ''}>Next</button><button type="button" data-viewer-play aria-pressed="false"${images.length < 2 ? ' hidden' : ''}>Start slideshow</button><a class="viewer-original" target="_blank" rel="noopener">Open original</a></div></dialog>`);
  const dialog = view.querySelector('.image-viewer');
  const photo = dialog.querySelector('.viewer-image');
  const play = dialog.querySelector('[data-viewer-play]');
  let index = 0, timer = 0, opener = null;
  function show(next) {
    index = (next + images.length) % images.length;
    const im = images[index];
    photo.src = im.image_url;
    photo.alt = `${name} · ${im.version} · image ${index + 1} of ${images.length}`;
    dialog.querySelector('figcaption').innerHTML = imageCaption(im);
    dialog.querySelector('.viewer-position').textContent = `${index + 1} / ${images.length}`;
    dialog.querySelector('.viewer-original').href = im.image_url;
  }
  function pause() {
    clearInterval(timer); timer = 0;
    play.textContent = 'Start slideshow'; play.setAttribute('aria-pressed', 'false');
    dialog.querySelector('.viewer-position').setAttribute('aria-live', 'polite');
  }
  for (const button of view.querySelectorAll('[data-gallery-image]')) button.addEventListener('click', () => {
    opener = button;
    show(Number(button.dataset.galleryImage));
    dialog.showModal(); document.body.classList.add('viewer-open');
  });
  dialog.querySelector('[data-viewer-close]').addEventListener('click', () => dialog.close());
  dialog.querySelector('[data-viewer-previous]').addEventListener('click', () => {pause(); show(index - 1);});
  dialog.querySelector('[data-viewer-next]').addEventListener('click', () => {pause(); show(index + 1);});
  play.addEventListener('click', () => {
    if (timer) {pause(); return;}
    play.textContent = 'Pause slideshow'; play.setAttribute('aria-pressed', 'true');
    dialog.querySelector('.viewer-position').setAttribute('aria-live', 'off');
    timer = setInterval(() => show(index + 1), 4000);
  });
  dialog.addEventListener('keydown', event => {
    if (event.key === 'ArrowLeft' || event.key === 'ArrowRight') {
      event.preventDefault(); pause(); show(index + (event.key === 'ArrowLeft' ? -1 : 1));
    }
  });
  dialog.addEventListener('click', event => {
    if (event.target !== dialog) return;
    const box = dialog.getBoundingClientRect();
    if (event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom) dialog.close();
  });
  dialog.addEventListener('close', () => {pause(); document.body.classList.remove('viewer-open'); if (opener?.isConnected) opener.focus();});
  const onVisibility = () => {if (document.hidden) pause();};
  document.addEventListener('visibilitychange', onVisibility);
  disposeGallery = () => {
    pause(); dialog.close(); dialog.remove(); document.body.classList.remove('viewer-open');
    document.removeEventListener('visibilitychange', onVisibility);
  };
}
function claimModButton(m) {
  return `<button type="button" data-claim-mod="${m.id}">Claim listing</button>`;
}
function deleteModButton(m) {
  return `<button type="button" class="link-button danger" data-delete-mod="${m.id}" data-name="${esc(m.name)}">Delete listing</button>`;
}
function patchLinks(links = []) {
  return links.map(item => `<p><strong>${item.relation === 'requires' ? 'Requires' : 'Available patch'}</strong> <a href="/mod/${item.id}" data-nav>${esc(item.name)} · ${esc(item.version)}</a></p>`).join('');
}
async function detailPage(id, current) {
  const listing = api(`/api/mods/${id}`);
  const [m, releases, images, updates] = await Promise.all([
    listing, api(`/api/mods/${id}/history`), api(`/api/mods/${id}/images`),
    session.user?.role === 'admin' ? listing.then(m => api(`/api/admin/mods/${m.id}/thread-updates`)) : null
  ]);
  if (current !== routeVersion) return;
  if (m.id !== Number(id)) history.replaceState({}, '', `/mod/${m.id}${location.search}${location.hash}`);
  const u = session.user, owner = u && (m.user_id === u.id || u.role === 'admin');
  document.title = `${m.name} — Home: Equestria mods`;
  view.innerHTML = `<section class="panel"><div class="detail-header"><h2>${esc(m.name)}${badge(m)}</h2><span>${esc(m.version)}</span></div><p class="detail-meta">${esc(authorWithSource(m))} · Added ${date(m.created_at)} · Updated ${date(m.updated_at)}${m.game_version ? ` · Home: Equestria ${esc(m.game_version)}` : ''}</p><p>${esc(m.short_description)}</p><div class="actions">${m.repository_url ? link(m.repository_url, 'Repository') : ''}${m.source_url ? link(m.source_url, 'Source post') : ''}${votes(m)}${m.can_claim ? claimModButton(m) : ''}${owner ? `<a href="/mod/${m.id}/edit" data-nav>Edit</a>${deleteModButton(m)}` : ''}</div><h3 class="section-title">Downloads</h3>${patchLinks(m.patch_links)}<ul class="downloads">${m.downloads.map(d => `<li>${link(d.url, d.filename)}</li>`).join('')}</ul>${m.description ? `<div class="description">${esc(m.description)}</div>` : ''}${releaseHistory(releases)}${securityReview(m)}${m.approval !== 'none' ? `<p class="muted">${m.approval === 'current' ? 'Approved' : 'Earlier release approved'} by ${esc(m.approved_by)} · ${date(m.approved_at)}</p>` : ''}${u?.role === 'reviewer' ? `<div class="actions"><button data-approve="true" data-revision="${m.revision}" data-id="${m.id}">Approve this release</button>${m.approval !== 'none' ? `<button data-approve="false" data-revision="${m.revision}" data-id="${m.id}">Clear check</button>` : ''}</div>` : ''}${modGallery(images, m.name)}</section>`;
  wireGallery(images, m.name);
  wireSecurityReview(m);
  if (updates) {
    view.querySelector('.actions').insertAdjacentHTML('beforeend', `<a href="/admin?keep=${m.id}#merge-listings" data-nav>Merge listings</a><a href="/admin?patch=${m.id}#patch-dependencies" data-nav>Add patch dependency</a>`);
    view.querySelector('.detail-meta').insertAdjacentHTML('afterend', '<div data-thread-updates></div>');
    wireThreadUpdates(m.id, updates);
    wireAuthorEdit(m);
  }
}
function wireAuthorEdit(m) {
  const state = m.author_edit, meta = view.querySelector('.detail-meta');
  const hint = state.hidden ? 'The owner’s privacy setting keeps this credit anonymous.'
    : state.unclaimed ? 'A matching username can claim this import. Verify the name before saving.'
    : 'This changes the public credit only. Ownership stays the same.';
  meta.insertAdjacentHTML('beforeend', ' · <button type="button" class="link-button" aria-expanded="false" aria-controls="author-form">Edit author</button>');
  meta.insertAdjacentHTML('afterend', `<form id="author-form" class="narrow" hidden>
    ${field('Author name', 'author', state.override || (state.hidden ? '' : m.author), {required: true, max: 100, autocomplete: 'off', hint})}
    <div class="toolbar"><button type="submit">Save author</button>
    ${state.override ? '<button type="submit" name="automatic" formnovalidate>Use automatic credit</button>' : ''}</div>
  </form>`);
  const toggle = meta.querySelector('button'), form = view.querySelector('#author-form');
  toggle.addEventListener('click', () => {
    form.hidden = !form.hidden;
    toggle.setAttribute('aria-expanded', String(!form.hidden));
    if (!form.hidden) form.elements.author.select();
  });
  wireForm('#author-form', async (form, button) => {
    const reset = button?.name === 'automatic';
    const change = reset ? {reset: true} : {author: form.elements.author.value};
    await api(`/api/admin/mods/${m.id}/author`, {method: 'PUT', body: {...change, etag: state.etag}});
    if (!form.isConnected) return;
    await render();
    notice(reset ? 'Automatic author credit restored.' : 'Author saved.', true);
  });
}
function wireThreadUpdates(id, state) {
  const panel = view.querySelector('[data-thread-updates]');
  panel.innerHTML = `<form id="thread-updates-form"><label class="checkline"><input type="checkbox" name="enabled"${state.enabled ? ' checked' : ''}>Follow thread updates</label><p class="muted" role="status">${esc(state.reason)}</p><button type="submit">Save setting</button></form>`;
  if (state.undo_version) {
    panel.insertAdjacentHTML('beforeend', `<form id="undo-thread-update"><button type="submit">Undo update · Restore ${esc(state.undo_version)}</button></form>`);
    wireForm('#undo-thread-update', async () => {
      await api(`/api/admin/mods/${id}/thread-updates/undo`, {method: 'POST', body: {etag: state.etag}});
      if (!panel.isConnected) return;
      await render();
      notice('Previous release restored.', true);
    });
  }
  wireForm('#thread-updates-form', async form => {
    const next = await api(`/api/admin/mods/${id}/thread-updates`, {method: 'PUT', body: {enabled: form.elements.enabled.checked, etag: state.etag}});
    if (!panel.isConnected) return;
    wireThreadUpdates(id, next);
    notice('Thread update setting saved.', true);
  });
}
async function accountPage(current) {
  if (!needUser()) return;
  const tokens = await api('/api/tokens'); if (current !== routeVersion) return;
  const mine = await api('/api/mods'); if (current !== routeVersion) return;
  const matches = mine.filter(m => m.can_claim);
  const claims = matches.length ? `<h3 class="section-title">Imports credited to you</h3><ul>${matches.map(m => `<li><a href="/mod/${m.id}" data-nav>${esc(m.name)}</a> ${claimModButton(m)}</li>`).join('')}</ul>` : '';
  const settings = `<h3 class="section-title">Settings</h3><section class="panel narrow"><form id="settings-form"><label class="checkline"><input type="checkbox" name="anonymous"${session.user.anonymous ? ' checked' : ''}>Anonymous display name</label><small>Show “Anonymous” on personal listings and reviews.</small><div class="actions"><button type="submit">Save settings</button></div></form></section>`;
  view.innerHTML = `<h2>${esc(session.user.username)}</h2>${settings}<h3 class="section-title">My mods</h3><div class="scroll"><table><thead><tr><th>Name</th><th>Version</th><th></th></tr></thead><tbody>${mine.filter(m => m.user_id === session.user.id).map(m => `<tr><td><a href="/mod/${m.id}" data-nav>${esc(m.name)}</a>${badge(m)}</td><td>${esc(m.version)}</td><td><a href="/mod/${m.id}/edit" data-nav>Edit</a> ${deleteModButton(m)}</td></tr>`).join('') || '<tr><td colspan="3">No mods. <a href="/submit" data-nav>Add mod</a></td></tr>'}</tbody></table></div>${claims}<h3 class="section-title">Upload tokens</h3><section class="panel editor"><form id="token-form">${field('Token name', 'name', '', {required: true, max: 80})}<button type="submit">Create token</button></form><div id="token-result"></div><div class="scroll"><table><thead><tr><th>Name</th><th>Expires</th><th></th></tr></thead><tbody>${tokens.map(t => `<tr><td>${esc(t.name)}</td><td class="date">${date(t.expires_at)}</td><td><button class="link-button danger" data-revoke="${t.id}">Revoke</button></td></tr>`).join('') || '<tr><td colspan="3">No tokens.</td></tr>'}</tbody></table></div><small>Tokens manage your mods and images.</small></section><h3 class="section-title">Change password</h3><section class="panel narrow"><form id="password-form">${field('Current password', 'current_password', '', {required: true, type: 'password', max: 128, autocomplete: 'current-password'})}${field('New password', 'password', '', {required: true, type: 'password', min: 10, max: 128, autocomplete: 'new-password'})}<button type="submit">Change password</button><small>Signs out all sessions and revokes upload tokens.</small></form></section>`;
  wireForm('#settings-form', async form => {
    session.user = await api('/api/settings', {method: 'PUT', body: {anonymous: form.elements.anonymous.checked}});
    nav();
    await accountPage(current);
    if (current === routeVersion) notice('Settings saved.', true);
  });
  wireForm('#token-form', async form => {
    const result = await api('/api/tokens', {method: 'POST', body: Object.fromEntries(new FormData(form))});
    await accountPage(current);
    document.querySelector('#token-result').innerHTML = `<div class="token-result"><p>Copy this token now. It is only shown once.</p><code>${esc(result.token)}</code></div>`;
  });
  wireForm('#password-form', async form => {await api('/api/password', {method: 'PUT', body: Object.fromEntries(new FormData(form))}); await refreshSession(); navigate('/login'); notice('Password changed. Sign in again.', true);});
}
function importOptions(allMods, selected = 0) {
  return `<option value="0" data-revision="0">New listing</option>${allMods.map(m => `<option value="${m.id}" data-revision="${m.revision}" data-updated="${m.updated_at}"${m.id === selected ? ' selected' : ''}>${esc(m.name)} · ${esc(m.version)}</option>`).join('')}`;
}
function wireImportFilters(allMods) {
  for (const panel of document.querySelectorAll('[data-import]')) {
    panel.querySelector('[data-import-filter]').addEventListener('input', event => {
      const terms = event.target.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
      const select = panel.querySelector('[data-import-target]'), selected = Number(select.value);
      const matches = allMods.filter(m => terms.every(term => `${m.name} ${m.version} #${m.id}`.toLowerCase().includes(term)));
      const visible = allMods.filter(m => m.id === selected || matches.includes(m));
      select.innerHTML = importOptions(visible, selected);
      const empty = panel.querySelector('[data-import-no-matches]');
      empty.hidden = matches.length > 0;
      empty.textContent = selected ? 'No matches. Current selection kept.' : 'No matching listings.';
    });
  }
}
function importCard(c, allMods) {
  return `<section class="panel" data-import="${c.id}">
    <h3>${esc(c.entry.name)} · ${esc(c.entry.version)}</h3>
    <p>${esc(c.reason)}</p><p>${esc(c.entry.short_description)}</p>
    ${sourcePost(c.source)}
    ${c.context?.length ? `<details class="source-context"><summary>Quoted posts (${c.context.length})</summary>${c.context.map(sourcePost).join('')}</details>` : ''}
    <details><summary>Extracted description</summary><div class="description">${esc(c.entry.description)}</div></details>
    <ul>${c.entry.downloads.map(d => `<li>${link(d.url, d.filename)}</li>`).join('')}</ul>
    <div class="import-picker"><label for="import-filter-${c.id}">Find listing</label><input type="search" id="import-filter-${c.id}" data-import-filter placeholder="Name, version or #ID…" autocomplete="off"><small data-import-no-matches role="status" hidden></small>
    <label>Listing <select data-import-target>${importOptions(allMods)}</select></label></div>
    <p class="muted" data-import-current hidden></p>
    <div class="actions"><button data-import-publish="${c.id}">Create listing</button><button data-import-history="${c.id}" hidden>Add to history</button><button class="link-button danger" data-import-reject="${c.id}">Dismiss</button></div>
    <p class="muted" data-import-help hidden>Add to history keeps the current release and cover. Update listing replaces release details.</p>
  </section>`;
}
function listingOptions(listings) {
  return '<option value="">Choose a listing</option>' + listings.map(m =>
    `<option value="${m.id}">#${m.id} · ${esc(m.name)} · ${esc(m.version)}</option>`).join('');
}
function excludeSameListing(first, second) {
  for (const o of first.options) o.disabled = Boolean(o.value && o.value === second.value);
  for (const o of second.options) o.disabled = Boolean(o.value && o.value === first.value);
}
function patchCard(m) {
  const listing = x => `<a href="/mod/${x.id}" data-nav>#${x.id} · ${esc(x.name)} · ${esc(x.version)}</a>`;
  const button = (state, label) => `<button type="button" data-patch-decision="${state}">${label}</button>`;
  const status = {confirmed:'Linked', dismissed:'Dismissed'}[m.state];
  const evidence = m.manual
    ? (m.state === 'pending' ? 'Release or download evidence changed. Review this dependency again.' : 'Manual dependency for these releases.')
    : `The patch manifest names <code>${esc(m.base.package)}</code> version ${esc(m.base.version)}. The base package declares the same ID and version.`;
  return `<section class="panel" data-patch="${m.patch.id}" data-base="${m.base.id}" data-etag="${esc(m.etag)}">
    <h3>${listing(m.patch)} requires ${listing(m.base)}</h3><p>${evidence}</p>
    <div class="actions">${status ? `<span>${status}</span>` : ''}
      ${m.state === 'confirmed' ? '' : button('confirmed', m.manual ? 'Add dependency' : 'Link listings')}
      ${m.state === 'dismissed' || m.state === 'unlinked' ? '' : button('dismissed', m.manual || m.state === 'confirmed' ? 'Remove link' : 'Dismiss')}
    </div></section>`;
}
function patchReview(matches, listings) {
  const pending = matches.filter(m => m.state === 'pending'), reviewed = matches.filter(m => m.state !== 'pending');
  const options = listingOptions(listings);
  return `<section id="patch-dependencies"><h3 class="section-title">Patch dependencies</h3>
    <div class="panel"><div class="fields listing-pair" id="patch-picker">
      <label>Patch listing<select name="patch">${options}</select></label>
      <label>Required base mod<select name="base">${options}</select></label>
    </div></div><div data-patch-preview aria-live="polite"></div>
    ${pending.map(patchCard).join('')}${reviewed.length ? `<details><summary>Reviewed links (${reviewed.length})</summary>${reviewed.map(patchCard).join('')}</details>` : ''}</section>`;
}
function wirePatchPicker() {
  const picker = view.querySelector('#patch-picker'), preview = view.querySelector('[data-patch-preview]');
  const patch = picker.querySelector('[name=patch]'), base = picker.querySelector('[name=base]');
  async function showPair() {
    excludeSameListing(patch, base);
    preview.replaceChildren();
    const patchID = patch.value, baseID = base.value;
    if (!patchID || !baseID) return;
    const current = () => picker.isConnected && patch.value === patchID && base.value === baseID;
    try {
      const match = await api(`/api/admin/patch-links/${patchID}/${baseID}`);
      if (current()) preview.innerHTML = patchCard(match);
    } catch (error) {if (current()) preview.textContent = error.message;}
  }
  const query = new URLSearchParams(location.search);
  patch.value = query.get('patch') || '';
  base.value = query.get('base') || '';
  if (base.value === patch.value) base.value = '';
  picker.addEventListener('change', showPair);
  showPair();
  if (location.hash === '#patch-dependencies') picker.scrollIntoView({block:'center'});
}
function wireModMerge(listings) {
  const options = listingOptions(listings);
  view.querySelector('h2').insertAdjacentHTML('afterend', `<section class="panel" id="merge-listings">
    <h3>Merge listings</h3>
    <form id="merge-form">
      <div class="fields listing-pair">
        <label>Listing to keep<select name="keep" required>${options}</select></label>
        <label>Duplicate to retire<select name="duplicate" required>${options}</select></label>
      </div>
      <div data-merge-preview role="status"></div>
      <button type="submit">Preview merge</button>
    </form></section>`);
  const form = view.querySelector('#merge-form');
  const {keep, duplicate} = form.elements, preview = form.querySelector('[data-merge-preview]');
  const button = form.querySelector('button');
  let reviewed;
  function reset() {
    reviewed = null;
    preview.replaceChildren();
    button.textContent = 'Preview merge';
    excludeSameListing(keep, duplicate);
  }
  const query = new URLSearchParams(location.search);
  keep.value = query.get('keep') || '';
  duplicate.value = query.get('duplicate') || '';
  if (duplicate.value === keep.value) duplicate.value = '';
  form.addEventListener('change', reset);
  reset();
  wireForm('#merge-form', async () => {
    const path = `/api/admin/mods/${keep.value}/merge/${duplicate.value}`;
    if (reviewed) {
      const etag = reviewed.etag;
      reset();
      const result = await api(path, {method: 'POST', body: {etag}});
      if (form.isConnected) {
        navigate(`/mod/${result.id}`);
        notice('Listings merged.', true);
      }
      return;
    }
    const result = await api(path);
    if (!form.isConnected || String(result.keep.id) !== keep.value || String(result.duplicate.id) !== duplicate.value) return;
    reviewed = result;
    const listing = m => `<a href="/mod/${m.id}" target="_blank" rel="noopener noreferrer">#${m.id} · ${esc(m.name)} · ${esc(m.version)}</a>`;
    const downloads = m => `<ul class="downloads">${m.downloads.map(d => `<li>${link(d.url, d.url)}</li>`).join('')}</ul>`;
    const count = result.duplicate.entries;
    preview.innerHTML = `<p>Keep ${listing(result.keep)} as the current release, with its owner, cover, approval and these downloads.</p>${downloads(result.keep)}
      <p>Retire ${listing(result.duplicate)} and redirect its URL to #${result.keep.id}.
      ${count ? `Move ${count} published history ${count === 1 ? 'entry' : 'entries'} with associated gallery images.` : 'This duplicate has no published source history.'}
      Nonconflicting votes carry over. Retire these listing downloads.</p>${downloads(result.duplicate)}`;
    button.textContent = 'Confirm merge';
  });
  if (location.hash === '#merge-listings') form.scrollIntoView({block: 'center'});
}
async function adminPage(current) {
  if (!needUser()) return;
  if (session.user.role !== 'admin') throw new Error('Admin access required.');
  const [users, allMods, imports, importErrors, patches] = await Promise.all([api('/api/admin/users'), api('/api/mods'), api('/api/admin/imports'), api('/api/admin/import-errors'), api('/api/admin/patch-links')]); if (current !== routeVersion) return;
  const usernames = new Map(users.map(u => [u.id, u.username]));
  const listingChoices = [...allMods].sort((a, b) => a.name.localeCompare(b.name) || a.id - b.id);
  view.innerHTML = `<h2>Admin</h2>${patchReview(patches, listingChoices)}${importErrors.length ? `<h3 class="section-title">Import errors</h3>${importErrors.map(p => `<section class="panel"><p>${link(p.source.url, `Post ${p.id}`)} · ${esc(p.reason)}</p><button data-import-retry="${p.id}">Retry next poll</button> <button class="link-button danger" data-import-dismiss="${p.id}">Dismiss</button></section>`).join('')}` : ''}<h3 class="section-title">Pending imports</h3><p class="muted">Accept posts for the index here. Release approval is managed separately.</p>${imports.map(c => importCard(c, listingChoices)).join('') || '<p>No pending imports.</p>'}<h3 class="section-title">Users</h3><div class="scroll"><table><thead><tr><th>Username</th><th>Role</th><th>Registered</th><th>Mods</th><th>Votes</th><th></th></tr></thead><tbody>${users.map(u => `<tr><td>${esc(u.username)}</td><td>${esc(u.role)}</td><td class="date">${date(u.created_at)}</td><td>${u.mods}</td><td>${u.votes}</td><td>${u.id !== session.user.id ? `<button class="link-button danger" data-delete-user="${u.id}" data-name="${esc(u.username)}">Remove</button>` : ''}</td></tr>`).join('')}</tbody></table></div><h3 class="section-title">Mods</h3><div class="scroll"><table><thead><tr><th>Name</th><th>Owner</th><th></th></tr></thead><tbody>${allMods.map(m => `<tr><td><a href="/mod/${m.id}" data-nav>${esc(m.name)}</a></td><td>${esc(usernames.get(m.user_id) || m.author)}</td><td>${deleteModButton(m)}</td></tr>`).join('') || '<tr><td colspan="3">No mods.</td></tr>'}</tbody></table></div>`;
  wireModMerge(listingChoices);
  wirePatchPicker();
  wireImportFilters(listingChoices);
}
async function render() {
  nav();
  if (disposeGallery) {disposeGallery(); disposeGallery = null;}
  if (postObserver) {postObserver.disconnect(); postObserver = null;}
  cancelAnimationFrame(postLayoutFrame);
  if (disposeEditor) {disposeEditor(); disposeEditor = null;}
  const current = ++routeVersion; notice(''); document.title = 'Mods — Home: Equestria';
  view.innerHTML = '<p>Loading…</p>';
  const path = location.pathname;
  try {
    const edit = path.match(/^\/mod\/(\d+)\/edit$/), detail = path.match(/^\/mod\/(\d+)$/);
    if (path === '/') await indexPage(current);
    else if (path === '/login' || path === '/register') authPage(path === '/register');
    else if (path === '/submit' || edit) await editorPage(edit?.[1], current);
    else if (detail) await detailPage(detail[1], current);
    else if (path === '/account') await accountPage(current);
    else if (path === '/admin') await adminPage(current);
    else view.innerHTML = '<p>Page not found.</p><a href="/" data-nav>Index</a>';
  } catch (error) {if (current === routeVersion) {view.innerHTML = ''; notice(error.message);}}
}
document.addEventListener('change', event => {
  if (!event.target.matches('[data-import-target]')) return;
  const panel = event.target.closest('[data-import]'), selected = event.target.selectedOptions[0];
  const existing = Number(selected.value) > 0;
  panel.querySelector('[data-import-publish]').textContent = existing ? 'Update listing' : 'Create listing';
  panel.querySelector('[data-import-history]').hidden = !existing;
  panel.querySelector('[data-import-help]').hidden = !existing;
  const current = panel.querySelector('[data-import-current]');
  current.hidden = !existing;
  current.innerHTML = existing ? `<a href="/mod/${Number(selected.value)}" target="_blank" rel="noopener noreferrer">View current listing</a> · Updated ${date(Number(selected.dataset.updated))}` : '';
});
document.addEventListener('click', async event => {
  const page = event.target.closest('a[data-index-page]');
  if (page && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey && event.button === 0) {
    event.preventDefault();
    const next = Number(page.dataset.indexPage);
    if (next === indexPageNumber) return;
    const pager = page.closest('[data-pagination]'), scrollY = window.scrollY;
    indexPageNumber = next;
    history.pushState({}, '', page.getAttribute('href'));
    indexTable();
    pager.querySelector('[aria-current="page"]').focus({preventScroll: true});
    window.scrollTo(window.scrollX, scrollY);
    return;
  }
  const a = event.target.closest('a[data-nav]');
  if (a && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey && event.button === 0) {event.preventDefault(); navigate(a.getAttribute('href')); return;}
  const button = event.target.closest('button'); if (!button) return;
  try {
    if (button.id === 'logout') {await api('/api/logout', {method: 'POST'}); await refreshSession(); navigate('/');}
    if (button.dataset.sort) {
      const key = button.dataset.sort;
      sort = {key, direction: sort.key === key ? -sort.direction : (key === 'name' ? 1 : -1)};
      indexPageNumber = 1;
      indexTable();
      view.querySelector(`[data-sort="${key}"]`).focus({preventScroll: true});
    }
    if (button.dataset.expandMod) {
      const id = Number(button.dataset.expandMod);
      if (expandedMods.has(id)) expandedMods.delete(id); else expandedMods.add(id);
      button.closest('[data-index-mod]').classList.toggle('is-expanded', expandedMods.has(id));
      fitPostPreviews();
    }
    if (button.dataset.vote) {
      button.disabled = true;
      const id = button.closest('[data-mod]').dataset.mod;
      const requested = Number(button.dataset.vote), value = button.getAttribute('aria-pressed') === 'true' ? 0 : requested;
      const submitVote = () => api(`/api/mods/${id}/vote`, {method: 'PUT', body: {value}});
      // Let the first response set the browser's cookie before another tab votes.
      const result = navigator.locks ? await navigator.locks.request('he-vote', submitVote) : await submitVote();
      if (location.pathname === '/') {
        const m = mods.find(m => m.id === result.id);
        if (m) Object.assign(m, {my_vote: result.my_vote, rating: result.rating, upvotes: result.upvotes, downvotes: result.downvotes});
        indexTable();
      } else await render();
    }
    if (button.dataset.patchDecision) {
      button.disabled = true;
      const card = button.closest('[data-patch]');
      await api('/api/admin/patch-links', {method: 'PUT', body: {patch_id: Number(card.dataset.patch), base_id: Number(card.dataset.base), state: button.dataset.patchDecision, etag: card.dataset.etag}});
      await render();
      const feedback = button.textContent === 'Dismiss' ? 'Patch suggestion dismissed.' : 'Patch dependency removed.';
      notice(button.dataset.patchDecision === 'confirmed' ? 'Patch dependency linked.' : feedback, true);
    }
    if (button.dataset.importRetry || button.dataset.importDismiss) {
      button.disabled = true;
      await api(`/api/admin/import-errors/${button.dataset.importRetry || button.dataset.importDismiss}`, {method: 'POST', body: {action: button.dataset.importRetry ? 'retry' : 'dismiss'}});
      await render();
    }
    if (button.dataset.importPublish || button.dataset.importHistory || button.dataset.importReject) {
      button.disabled = true;
      const panel = button.closest('[data-import]'), choice = panel.querySelector('[data-import-target]').selectedOptions[0];
      const action = button.dataset.importReject ? 'reject' : button.dataset.importHistory ? 'history' : 'publish';
      const result = await api(`/api/admin/imports/${panel.dataset.import}`, {method: 'POST', body: {action, target_id: Number(choice.value), revision: Number(choice.dataset.revision)}});
      await render();
      notice(result.warning || (action === 'history' ? 'Added to history.' : action === 'reject' ? 'Import dismissed.' : Number(choice.value) ? 'Listing updated.' : 'Listing created.'), !result.warning);
    }
    if (button.dataset.approve) {button.disabled = true; await api(`/api/mods/${button.dataset.id}/approval`, {method: 'PUT', body: {approved: button.dataset.approve === 'true', revision: Number(button.dataset.revision)}}); await render();}
    if (button.dataset.revoke) {await api(`/api/tokens/${button.dataset.revoke}`, {method: 'DELETE'}); await render();}
    if (button.dataset.claimMod) {
      button.disabled = true;
      await api(`/api/mods/${button.dataset.claimMod}/claim`, {method: 'POST'});
      await render();
      notice('Listing claimed.', true);
    }
    if (button.dataset.deleteMod && confirm(`Delete “${button.dataset.name}” from the index, including its votes and images?`)) {
      await api(`/api/mods/${button.dataset.deleteMod}`, {method: 'DELETE'});
      if (location.pathname === '/account' || location.pathname === '/admin') await render();
      else navigate('/');
    }
    if (button.dataset.deleteUser && confirm(`Remove ${button.dataset.name}, all their mods, and all their votes?`)) {await api(`/api/admin/users/${button.dataset.deleteUser}`, {method: 'DELETE'}); await render();}
  } catch (error) {notice(error.message);} finally {button.disabled = false;}
});
window.addEventListener('popstate', render);
window.addEventListener('resize', () => {if (location.pathname === '/') queuePostLayout();});
refreshSession().then(render).catch(error => {view.innerHTML = ''; notice(error.message);});

api('/api/site').then(site => {const a = document.querySelector('#current-thread'); if (a && /^https:\/\/boards\.4chan\.org\/mlp\/thread\/\d+$/.test(site.current_thread)) a.href = site.current_thread;}).catch(() => {});
