import { Call } from '/wails/runtime.js';
const $ = (s, root=document) => root.querySelector(s);
const $$ = (s, root=document) => [...root.querySelectorAll(s)];
const esc = v => String(v ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const icons = {
  overview:'<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  globe:'<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c-4 4-4 14 0 18 4-4 4-14 0-18Z"/>',
  infrastructure:'<path d="M7 17a4 4 0 0 1-1-7.9A6 6 0 0 1 18 8a4.5 4.5 0 0 1 0 9H7Z"/><path d="M8 21h8m-4-4v4"/>',
  projects:'<path d="M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z"/>',
  vulnerabilities:'<path d="M12 3 3 7v6c0 5 9 9 9 9s9-4 9-9V7Z"/><path d="M12 8v5m0 4h.01"/>',
  activity:'<path d="M3 12h4l3-8 4 16 3-8h4"/>',
  settings:'<path d="m9 3-1 3-3 1 1 3-2 2 2 2-1 3 3 1 1 3h6l1-3 3-1-1-3 2-2-2-2 1-3-3-1-1-3Z"/><circle cx="12" cy="12" r="3"/>',
  refresh:'<path d="M20 7v5h-5M4 17v-5h5"/><path d="M6 7a7 7 0 0 1 12-1l2 3M4 15l2 3a7 7 0 0 0 12-1"/>',
  edit:'<path d="M4 20l1-5L16 4a2.8 2.8 0 0 1 4 4L9 19l-5 1Zm10-14 4 4"/>',
  scanCode:'<path d="m5 4-3.5 3.5L5 11m4.5-7L13 7.5 9.5 11"/><circle cx="15.5" cy="15.5" r="4.5"/><path d="m19 19 3 3"/>',
  plus:'<path d="M12 5v14M5 12h14"/>',
  clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  search:'<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',
  check:'<path d="m5 12 4 4L19 6"/>',
  info:'<circle cx="12" cy="12" r="9"/><path d="M12 11v6m0-10h.01"/>',
  stack:'<path d="m12 3 10 5-10 5L2 8Zm-9 10 9 5 9-5M3 18l9 5 9-5"/>',
  leaf:'<path d="M20 3C6 1 2 8 5 15s16 6 15-12Z"/><path d="M4 22 15 9M9 17V9"/>',
  eye:'<path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6Z"/><circle cx="12" cy="12" r="2.5"/>',
  chevron:'<path d="m6 9 6 6 6-6"/>',
  eyeOff:'<path d="M3 3l18 18M9 6.5a10 10 0 0 1 3-.5c6.5 0 10 6 10 6a15 15 0 0 1-3 3.4M15 17.5a10 10 0 0 1-3 .5c-6.5 0-10-6-10-6a15 15 0 0 1 3-3.4"/>'
};
const icon = n => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${icons[n]||icons.stack}</svg>`;
let componentDraft = null;

function showDialog(dialog, titleKey) {
  const body = $('.dialog-body', dialog);
  if (body) body.setAttribute('tabindex', '0');
  if (dialog.id === 'detail-dialog') {
    const title = $('.dialog-header .eyebrow', dialog);
    if (title) title.textContent = t(titleKey || 'advisoryDetail');
  }

  dialog.showModal();
  if (body) {
    body.scrollTop = 0;
    if (body.scrollHeight > body.clientHeight && !$('[autofocus]', dialog)) body.focus({preventScroll:true});
  }
}

async function confirmAction(message) {
  const dialog = $('#confirm-dialog');
  $('#confirm-message').textContent = message;
  dialog.returnValue = '';
  return new Promise(resolve => {
    dialog.addEventListener('close', () => resolve(dialog.returnValue === 'confirm'), {once:true});
    showDialog(dialog);
  });
}

const defaultLanguage = 'en';
let localizations = {};
let state, lang=defaultLanguage, toastTimer, currentFinding, clearing=new Set();
let adviceRequestSequence = 0;
const syncSelection = {};
const syncModeSelection = {};
const syncSeveritySelection = {};
const componentSyncSeveritySelection = new Map();
let syncAllSeverity='';
let pendingPageRender = 0;
let pollPending = false;
let changingDataDirectory = false;
let cloudConnection = null, cloudAccessReport = null, cloudBusy = null;
let cloudRequest = 0, cloudScope = '';
let cloudOAuthSetup = null;
let cloudServiceAccountSetup = null;

const githubTokenSettingsHash = '#settings/github';
const newProjectHash = '#projects/new';
let newProjectReturnHash = '';
let projectTokenSetup = null;
let projectDeleteDraft = null;
let lockfileOptionsContext = null;
const findingsPerPage = 100;
const findingSeverities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
let findingsPage = 1;
let pendingFindingSearch = 0;
const findingIndexes = new WeakMap();
const emptyFindings = [];
let findingQueryCache = null;
let filter={search:'',severity:'',project:'',match:'',stack:''}, projectTab='vulnerabilities';
const t = key => localizations[lang]?.messages[key] || localizations[defaultLanguage]?.messages[key] || key;
// Messages are translated when rendered so stored workflow history follows the
// selected language. Legacy string-only history remains readable.
function messageText(message, depth = 0) {
  if (typeof message === 'string') return message;
  if (!message || depth > 12) return '';
  if (Array.isArray(message)) return message.map(item => messageText(item, depth + 1)).filter(Boolean).join(' · ');
  if (typeof message.code !== 'string') return '';
  const key = 'error_' + message.code;
  const template = message.code === 'multiple' ? '' :
    localizations[lang]?.messages[key] || localizations[defaultLanguage]?.messages[key] || message.fallback || t('error_unexpected');
  const text = template.replace(/\{([a-zA-Z0-9_]+)\}/g, (placeholder, key) =>
    message.params && Object.hasOwn(message.params, key) ? String(message.params[key]) : placeholder);
  const causes = Array.isArray(message.causes) ? message.causes.map(item => messageText(item, depth + 1)).filter(Boolean).join(' · ') : '';
  return [text, causes].filter(Boolean).join(': ');
}

function formatError(error) {
  return messageText(error?.cause) || messageText(error) || error?.message || t('error_unexpected');
}

function runWarnings(run) {
  const warnings = run.warnings || [];
  const messages = run.warning_messages || [];
  return Array.from({length:Math.max(warnings.length, messages.length)}, (_, index) =>
    messageText(messages[index]) || warnings[index] || '');
}

const supportedLanguage = code => Object.hasOwn(localizations, code) ? code : defaultLanguage;
const formatLocale = () => localizations[lang]?.locale || lang;
function languageOptions() {
  return Object.entries(localizations).map(([code, localization]) => {
    const value = esc(code);
    return `<option value="${value}" lang="${value}" ${code === lang ? 'selected' : ''}>${esc(localization.name)}</option>`;
  }).join('');
}
const fmtDate = d => !d || d.startsWith('0001') ? '—' : new Date(d).toLocaleString(formatLocale(),{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});
const validDate = d => d && !d.startsWith('0001');
const severityKey = v => ({CRITICAL:'critical',HIGH:'high',MEDIUM:'medium',LOW:'low',UNKNOWN:'unknown'})[v] || 'unknown';
const pill = (text,cls='') => `<span class="pill ${esc(cls)}">${esc(text)}</span>`;
const button = (label,action,primary=false,ico='') => `<button class="button ${primary?'primary':'secondary'}" data-action="${action}">${ico?icon(ico):''}${esc(t(label))}</button>`;
const allRuns = () => state.projects.flatMap(p=>(p.runs||[]).map(r=>({...r,project_id:p.id,project_name:p.name}))).sort((a,b)=>b.started_at.localeCompare(a.started_at));
const route = () => location.hash.slice(1).split('/');
const safeURL = u => {try {const x=new URL(u);return ['https:','http:'].includes(x.protocol)?esc(x.href):'';}catch{return '';}};
function invoke(method, ...args) {
  return Call.ByName('main.Desktop.' + method, ...args);
}
function toast(message,error=false,kind=''){clearTimeout(toastTimer);const el=$('#toast');el.textContent=message;el.className='toast'+(error?' error':'')+(kind==='connection-lost'?' connection-lost':'');el.hidden=false;toastTimer=setTimeout(()=>el.hidden=true,6000);}
function localize(root=document){$$('[data-t]',root).forEach(el=>el.textContent=t(el.dataset.t));document.documentElement.lang=lang;const languageSelect=$('#language-select');languageSelect.value=lang;languageSelect.setAttribute('aria-label',t('uiLanguage'));}
async function refresh(renderPage=true){state=await invoke('State');lang=supportedLanguage(state.settings.language);localize();if(renderPage)render();}
function renderNav(){const active=route()[0]||'overview';const findingCount=state.projects.reduce((total,p)=>total+(p.findings?.length||0),0);$('#nav').innerHTML=['overview','projects','infrastructure','vulnerabilities','activity','settings'].map(n=>`${n==='settings'?'<div class="nav-separator"></div>':''}<a class="nav-link ${active===n||(active==='project'&&n==='projects')?'active':''}" href="#${n}">${icon(n)}<span>${t(n)}</span>${n==='projects'?`<span class="nav-count">${state.projects.length}</span>`:n==='vulnerabilities'&&findingCount?`<span class="nav-count">${findingCount}</span>`:''}</a>`).join('');$('#breadcrumb-page').textContent=t(active==='project'?'projects':active);}
function heading(title,sub='',actions='',eyebrow=''){return `<div class="page-heading"><div>${eyebrow?`<div class="eyebrow">${esc(eyebrow)}</div>`:''}<h1>${esc(title)}</h1>${sub?`<p class="subtitle">${esc(sub)}</p>`:''}</div><div class="heading-actions">${actions}</div></div>`;}
function empty(title,sub,art='projects',actions=''){return `<div class="empty-state"><div class="empty-art">${icon(art)}</div><h3>${t(title)}</h3><p>${t(sub)}</p>${actions}</div>`;}
const expandedRuns=new Set();
const expandedNoticeGroups=new Set();
const dismissedRuns=new Set();
const dismissedDatabaseWarnings = new Set();
const databaseWarningAgeDays = 7;
function canDismissWorkflow(run){return !!run&&['complete','partial','failed','interrupted','stopped'].includes(run.status);}
function stepLabel(step){return ({nvd:'NIST NVD',osv:'OSV.dev',cve:'CVE Program',scanner:t('codeScanners'),save:t('saveResults')}[step.kind]||step.kind)+(step.component?' · '+step.component:'');}
function workflowStepMarker(project, run, step, index) {
  if (['failed','interrupted'].includes(step.status)) {
    const label = t('showStepFailure').replace('{step}', () => stepLabel(step));
    return `<button type="button" class="workflow-step-marker workflow-failure-trigger" data-step-failure data-project-id="${esc(project.id)}" data-run-id="${esc(run.id)}" data-step-index="${index}" aria-haspopup="dialog" aria-controls="workflow-failure-dialog" aria-label="${esc(label)}" title="${esc(label)}">!</button>`;
  }
  return `<span class="workflow-step-marker" aria-hidden="true">${{complete:'✓',running:'↻',stopped:'■',skipped:'–',pending:'·'}[step.status] || '·'}</span>`;
}

function workflowStepFailure(run, step) {
  const failure = messageText(step.failure);
  if (failure) return failure;

  // Older workflows kept the cause only in their bounded log. Match this step
  // exactly so another component's failure is never shown as its explanation.
  const entry = (run.logs || []).slice().reverse().find(entry => entry.step_id === step.id && ['failed','interrupted'].includes(entry.event));
  const detail = entry && (messageText(entry.message) || entry.detail);
  return detail || t(step.status === 'interrupted' ? 'stepInterruptionUnavailable' : 'stepFailureUnavailable');
}

function showWorkflowStepFailure(projectID, runID, stepIndex) {
  if (!Number.isSafeInteger(stepIndex) || stepIndex < 0) return false;
  const project = state?.projects.find(project => project.id === projectID);
  const run = project?.runs?.find(run => run.id === runID);
  const step = run?.steps?.[stepIndex];
  if (!step || !['failed','interrupted'].includes(step.status)) return false;

  const dialog = $('#workflow-failure-dialog');
  $('#workflow-failure-status').innerHTML = pill(t(step.status), step.status);
  $('#workflow-failure-step').textContent = stepLabel(step);
  $('#workflow-failure-context').textContent = [project.name, validDate(step.finished_at) ? fmtDate(step.finished_at) : ''].filter(Boolean).join(' · ');
  $('#workflow-failure-progress').textContent = stepProgress(step);
  $('#workflow-failure-reason').textContent = workflowStepFailure(run, step);
  $('.close-dialog', dialog).setAttribute('aria-label', t('close'));
  localize(dialog);
  showDialog(dialog);
  return true;
}

function interruptionMessage(run, fullProject = false) {
  if (run.logs?.some(entry => entry.event === 'queue_interrupted')) return t('event_queue_interrupted');

  const step = run.steps?.find(step => step.status === 'interrupted');
  const key = fullProject ? 'fullSyncInterrupted' : 'syncInterrupted';
  return step ? t(key + 'During').replace('{step}', () => stepLabel(step)) : t(key);
}
function scanTargetLabel(target, repository) {
  return repository || (target ? t('scanTarget_' + target) : '');
}

function findingVersionLabel(finding) {
  return [finding.version, finding.scan_path, scanTargetLabel(finding.scan_target, finding.scan_repository), finding.generated_lockfile ? t('scannerGeneratedLockfile') : ''].filter(Boolean).join(' · ');
}

function projectRepositories(project) {
  return project?.repository_urls ?? (project?.repository ? [project.repository] : []);
}

function projectRepositoryLinks(project) {
  const links = projectRepositories(project).map(safeURL).filter(Boolean);
  return links.map((href, i) => {
    const label = t('repositoryLink') + (links.length > 1 ? ' ' + (i + 1) : '');
    return `<a class="pill" href="${href}" title="${href}" target="_blank" rel="noreferrer">${esc(label)} ↗</a>`;
  }).join('');
}

function workflowLogs(run, steps) {
  const entries = (run.logs || []).slice().reverse();
  if (!entries.some(entry => entry.step_id === 'scanner')) {
    if (run.asset_id) entries.unshift({step_id:'scanner', event:'scanner_skipped_component'});
    else if (run.mode === 'local') entries.unshift({step_id:'scanner', event:'scanner_skipped_cache'});
    else if (canDismissWorkflow(run) && !steps.some(step => step.kind === 'scanner')) entries.unshift({step_id:'scanner', event:'scanner_unrecorded'});
  }
  return entries.map(entry => {
    const step = steps.find(step => step.id === entry.step_id);
    const scanner = entry.step_id === 'scanner';
    const source = scanner ? t('codeScanners') : step && stepLabel(step);
    let event = entry.event;
    let detail = entry.message ? messageText(entry.message) : event === 'run_finished' ? t(entry.detail) : entry.detail;
    if (event === 'cache_summary') detail = t('cache_' + entry.detail);
    if (event.startsWith('database_wait_')) detail = databaseLabel(detail);
    if (scanner && event === 'scanner_configured') {
      if (detail) detail = detail.split(',').map(name => scannerLabel(name)).join(', ');
      else event = 'scanner_none_configured';
    } else if (scanner && event === 'skipped' && run.mode === 'local') {
      event = 'scanner_skipped_cache';
    } else if (scanner && entry.message) {
      detail = [scannerLabel(entry.tool), detail].filter(Boolean).join(' · ');
    } else if (scanner && detail) {
      const [name, ...rest] = detail.split(' · ');
      detail = [scannerLabel(name), ...rest].join(' · ');
    }
    const parts = [source, scanTargetLabel(entry.scan_target, entry.scan_repository), entry.scan_path, t('event_' + event), detail, entry.scan_reason ? t('scannerReason_' + entry.scan_reason) : ''];
    if (Number.isInteger(entry.findings)) {
      const key = entry.findings === 1 ? 'scannerFindingReported' : 'scannerFindingsReported';
      parts.push(t(key).replace('{count}', entry.findings.toLocaleString(formatLocale())));
    }
    const cleanup = event === 'scanner_cleanup_completed' || event === 'scanner_cleanup_failed';
    const error = ['failed', 'interrupted', 'scanner_failed', 'scanner_interrupted', 'scanner_target_failed', 'scanner_cleanup_failed', 'scanner_lockfile_failed', 'database_wait_failed', 'database_wait_interrupted'].includes(event);
    const time = entry.at ? `<time>${esc(new Date(entry.at).toLocaleTimeString(formatLocale(),{hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}))}</time>` : '<time>—</time>';
    const text = esc(parts.filter(Boolean).join(' · '));
    return `<li class="${error ? 'workflow-log-error' : ''}">${time}<span>${cleanup ? `<strong>${text}</strong>` : text}</span></li>`;
  }).join('');
}
function workflowElapsed(run){const end=validDate(run.finished_at)?new Date(run.finished_at).getTime():validDate(run.paused_at)?new Date(run.paused_at).getTime():Date.now();const seconds=Math.max(0,Math.floor((end-new Date(run.started_at).getTime())/1000-(run.paused_seconds||0))||0);return Math.floor(seconds/60)+'m '+seconds%60+'s';}
function stepProgress(step) {
  const progress = step.progress || {};
  const scanner = step.kind === 'scanner';
  const running = step.status === 'running';
  if (scanner && step.status === 'skipped' && progress.phase?.startsWith('scanner_skipped_')) {
    return t('event_' + progress.phase);
  }

  const parts = [];
  if (running) parts.push(t('phase_' + (progress.phase || 'request')));
  if (progress.item && (!scanner || running || ['interrupted', 'stopped'].includes(step.status))) {
    if (scanner && progress.scan_target) parts.push(scanTargetLabel(progress.scan_target, progress.scan_repository));
    parts.push(progress.message ? messageText(progress.message) : scanner ? scannerLabel(progress.item) : progress.item);
  }
  if (progress.wait_seconds && running && progress.phase === 'waiting') parts.push(progress.wait_seconds + 's');
  if (progress.total > 0) parts.push(progress.processed + ' / ' + progress.total + ' ' + t('processed'));
  else if (progress.processed > 0) parts.push(progress.processed + ' ' + t('processed'));
  if (step.status === 'complete' || progress.found > 0) {
    const count = progress.found || 0;
    if (scanner) {
      parts.push(t(count === 1 ? 'scannerFindingBeforeMerge' : 'scannerFindingsBeforeMerge').replace('{count}', formatResultNumber(count)));
    } else if (step.kind === 'save' && step.status === 'complete') {
      parts.push(t(count === 1 ? 'uniqueFindingSaved' : 'uniqueFindingsSaved').replace('{count}', formatResultNumber(count)));
    } else {
      parts.push(count + ' ' + t(step.kind === 'cve' ? 'records' : 'findings'));
    }
  }
  if (progress.cache_status) parts.push(t('cache_' + progress.cache_status));
  if (validDate(progress.checked_at)) parts.push(t('sourceDataChecked') + ' ' + fmtDate(progress.checked_at));
  return parts.join(' · ');
}
function queuedWorkflow(run) {
  return ['queued', 'waiting_databases'].includes(run.status);
}

function databaseLabel(source) {
  if (source === 'epss') return t('epssDBTitle');
  if (source === 'osv' || source.startsWith('osv:')) return t('osvDBTitle') + (source.startsWith('osv:') ? ' · ' + source.slice(4) : '');

  return source === 'nvd' ? t('queueNVDLabel') : source === 'cve' ? t('queueCVELabel') : source;
}

function databaseProgressNumber(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

function databaseProgressBar(label, current = 0, total = 0) {
  const attributes = total > 0 ? `max="${total}" value="${Math.min(current, total)}"` : '';
  return `<progress class="database-update-progress" ${attributes} aria-label="${esc(label)}"></progress>`;
}

function databaseUpdateProgressHTML(source, stats = {}) {
  const phase = stats.phase;
  const title = databaseLabel(source);
  const phaseKey = source === 'epss' ? 'epssDBPhase_' : source === 'nvd' ? 'nvdDBPhase_' : source.startsWith('osv') ? 'osvDBPhase_' : 'cveDBPhase_';
  const label = t(phaseKey + (phase || 'checking'));
  const parts = [];
  let progress = '';

  if (phase === 'downloading') {
    const downloaded = databaseProgressNumber(stats.downloaded);
    const total = databaseProgressNumber(stats.download_total);
    const doneMiB = (downloaded / 1048576).toLocaleString(formatLocale(), {minimumFractionDigits:1, maximumFractionDigits:1});
    const totalMiB = (total / 1048576).toLocaleString(formatLocale(), {minimumFractionDigits:1, maximumFractionDigits:1});
    const text = total > 0 ? t('queueDownloadBytes').replace('{done}', doneMiB).replace('{total}', totalMiB) : t('queueDownloadedBytes').replace('{done}', doneMiB);
    const percent = total > 0 ? ` · ${Math.min(100, Math.floor(downloaded / total * 100))}%` : '';

    progress = databaseProgressBar(title + ' · ' + label, downloaded, total);
    parts.push(text + percent);
  } else if (phase === 'importing') {
    const imported = databaseProgressNumber(stats.imported);
    const total = databaseProgressNumber(stats.import_total);
    const countKey = source === 'cve' ? 'queueArchiveEntries' : 'queueImportedRecords';
    const text = total > 0 ? t(countKey + 'Total').replace('{done}', cacheNumber(imported)).replace('{total}', cacheNumber(total)) : t(countKey).replace('{done}', cacheNumber(imported));

    progress = databaseProgressBar(title + ' · ' + label, imported, total);
    parts.push(text);
  } else if (stats?.running) {
    progress = databaseProgressBar(title + ' · ' + label);
  }

  if (source === 'nvd' && stats.feed) {
    parts.unshift(stats.feed === 'dictionary' ? t('queueCPEFeed') : t('queueNVDFeed').replace('{feed}', stats.feed));
  }

  if (source.startsWith('osv') && stats.feed) parts.unshift(t('osvDBCurrentEcosystem').replace('{ecosystem}', stats.feed));

  const feedsDone = databaseProgressNumber(stats?.feeds_done);
  const feedsTotal = databaseProgressNumber(stats?.feeds_total);
  const feeds = (source === 'nvd' || source.startsWith('osv')) && stats.resumable && feedsTotal > 0 ? `<div class="database-feed-progress"><span>${esc(t(source.startsWith('osv') ? 'osvDBFeedProgress' : 'nvdDBFeedProgress').replace('{done}', cacheNumber(feedsDone)).replace('{total}', cacheNumber(feedsTotal)))}</span>${databaseProgressBar(title + ' · ' + t('queueFeedsProgress'), feedsDone, feedsTotal)}</div>` : '';

  if (!parts.length && !progress && !feeds) return '';

  return `<div class="database-update-details">${parts.length ? `<p>${esc(parts.join(' · '))}</p>` : ''}${progress}${feeds}</div>`;
}

function databaseWaitProgress(wait) {
  const baseStats = wait.source.startsWith('osv:') ? state?.osv_database : state?.[wait.source + '_database'];
  const ecosystem = wait.source.startsWith('osv:') ? wait.source.slice(4) : '';
  const item = ecosystem && baseStats?.ecosystems?.find(item => item.ecosystem === ecosystem);
  const stats = item ? {...(baseStats.feed === ecosystem ? baseStats : {}), ...item, feed:ecosystem} : baseStats;
  const phase = stats?.phase;
  const title = databaseLabel(wait.source);
  const phaseKey = wait.source === 'epss' ? 'epssDBPhase_' : wait.source === 'nvd' ? 'nvdDBPhase_' : wait.source.startsWith('osv') ? 'osvDBPhase_' : 'cveDBPhase_';
  const label = phase ? t(phaseKey + phase) : t('databaseWait_' + wait.status);
  const detail = phase ? messageText(stats.error_message || stats.error) : messageText(wait.message || wait.detail);
  const failed = phase ? ['failed', 'interrupted'].includes(phase) : ['failed', 'interrupted'].includes(wait.status);

  return `<li class="database-wait-card"><div class="database-wait-heading"><strong>${esc(title)}</strong>${pill(label, failed ? 'partial' : stats?.running ? 'running' : '')}</div>${databaseUpdateProgressHTML(wait.source, stats)}${detail ? `<p class="form-error">${esc(detail)}</p>` : ''}</li>`;
}

function databaseWaitNotice(run) {
  if (!queuedWorkflow(run)) return '';

  const waits = (run.database_waits || []).map(databaseWaitProgress).join('');

  return `<div class="workflow-database-wait"><ul>${waits}</ul><p>${esc(t('queueAvailableHint'))}</p></div>`;
}

function workflowControls(project, run) {
  const control = (action, label, danger = false) => `<button type="button" class="button ${danger ? 'danger' : 'secondary'} small" data-action="control-sync" data-control="${action}" data-id="${esc(project.id)}" data-run="${esc(run.id)}" ${run.status === 'stopping' ? 'disabled' : ''}>${t(label)}</button>`;

  if (queuedWorkflow(run)) {
    const recovery = run.status === 'waiting_databases' ? control('retry-databases', 'retryDatabases') + control('use-available', 'useAvailableData') : '';
    return recovery + control('cancel-queued', 'cancelQueuedSync', true);
  }

  if (!['running', 'pausing', 'paused', 'stopping'].includes(run.status)) return '';

  return (run.status === 'stopping' ? '' : control(run.status === 'running' ? 'pause' : 'resume', run.status === 'running' ? 'pauseSync' : 'resumeSync')) + control('stop', 'stopSync', true);
}

async function controlWorkflow(projectID, runID, action) {
  if (action === 'stop' && !(await confirmAction(t('confirmStopSync')))) return false;
  if (action === 'use-available' && !(await confirmAction(t('confirmUseAvailableData')))) return false;

  await invoke('ControlRun', projectID, runID, action);
  await refresh();
  toast(t('control_' + action));
  return true;
}
function codeScanSeverityBreakdown(project, run) {
  if (run.mode !== 'code' || run.status !== 'complete' || run.scanner_jobs?.length && !run.scanners_completed) return '';
  let counts = run.severity_counts;
  let heading = 'severityBreakdown';
  if (!counts && run.count === 0) counts = {};
  if (!counts && project.runs?.[0]?.id === run.id && Array.isArray(project.findings)) {
    const saved = {};
    let total = 0;
    for (const finding of project.findings) {
      if (finding.match !== 'scanner') continue;
      const severity = findingSeverities.includes(finding.severity) ? finding.severity : 'UNKNOWN';
      saved[severity] = (saved[severity] || 0) + 1;
      total++;
    }
    if (total === run.count) {
      counts = saved;
      heading = 'savedCodeSeverityBreakdown';
    }
  }
  if (!counts) return `<p class="workflow-severity">${esc(t('severityBreakdownUnavailable'))}</p>`;
  return `<div class="workflow-severity"><span>${esc(t(heading))}</span>${severityCountList(counts)}</div>`;
}

function severityCountList(counts) {
  const items = findingSeverities.map(severity => {
    const key = severityKey(severity);
    return `<li class="pill ${key}">${esc(t(key))} <strong>${formatResultNumber(counts[severity] ?? 0)}</strong></li>`;
  }).join('');
  return `<ul class="severity-counts">${items}</ul>`;
}

function runSelectionLabel(run) {
  if (run.selection) {
    return [
      ...(run.selection.assets || []).map(item => item.label),
      ...(run.selection.repositories || []).map(item => item.id === 'local' ? t('scanTarget_local') : item.label),
    ].join(', ');
  }
  if (run.mode === 'code') return run.scan_repository || (run.scan_target === 'local' ? t('scanTarget_local') : '');
  return run.asset_name || t('syncEverything');
}

function workflowBody(project,run,dismissible=false,includeScannerNotices=true){
  const steps=run.steps||[],done=steps.filter(s=>!['pending','running'].includes(s.status)).length;
  const current=steps.find(s=>s.status==='running')||(run.status==='running'?steps.find(s=>s.status==='pending'):null);
  const expanded=expandedRuns.has(run.id),detailsID='workflow-details-'+run.id;
  const statusMessage = {pausing:'pauseHint', paused:'pausedHint', stopping:'stoppingHint', partial:'assessmentPartial', queued:'queuedSyncHint', waiting_databases:'blockedSyncHint'}[run.status];
  const summary = run.status === 'interrupted' ? interruptionMessage(run) : statusMessage && t(statusMessage);
  const codeScan = run.mode === 'code';
  const scope = [runSelectionLabel(run), syncSeverityLabel(run.severity), codeScan ? '' : t('mode_' + (run.mode || 'auto'))].filter(Boolean).join(' · ');
  const progress=t('stepsFinished').replace('{done}',done).replace('{total}',steps.length);
  return `<div class="workflow-heading"><div><h3>${t(codeScan ? 'codeScanWorkflow' : 'workflow')} · ${esc(project.name)}</h3><p>${esc(scope)} · ${t('elapsed')} ${workflowElapsed(run)}</p>${validDate(run.data_checked_at)?`<p title="${t('sourceDataHint')}">${t('sourceDataChecked')}: ${fmtDate(run.data_checked_at)}</p>`:''}</div><div class="workflow-actions">${pill(t(run.status),run.status)}${workflowControls(project,run)}<button type="button" class="button secondary small" data-toggle-workflow="${esc(run.id)}" aria-expanded="${expanded}" aria-controls="${esc(detailsID)}">${t(expanded?'showLess':'showMore')}</button>${dismissible&&canDismissWorkflow(run)?`<button type="button" class="icon-button workflow-close" data-dismiss-workflow="${esc(run.id)}" data-project-id="${esc(project.id)}" aria-label="${t('closeWorkflow')}" title="${t('closeWorkflow')}">×</button>`:''}</div></div><div class="workflow-progress"><progress max="${Math.max(1,steps.length)}" value="${done}" aria-label="${esc(progress)}"></progress><span>${esc(progress)}</span></div><div class="workflow-current" role="status">${summary?esc(summary):current?`${esc(stepLabel(current))}<span>${esc(stepProgress(current)||t('phase_queued'))}</span>`:esc(t(run.status==='running'?'finishing':run.status))}</div>${databaseWaitNotice(run)}${includeScannerNotices ? scannerRunSummary(run) : ''}${codeScanSeverityBreakdown(project, run)}<div class="workflow-details" id="${esc(detailsID)}" ${expanded?'':'hidden'}>${expanded?`<ol class="workflow-stepper">${steps.map((step,index)=>`<li class="workflow-step ${esc(step.status)}">${workflowStepMarker(project,run,step,index)}<div><strong>${esc(stepLabel(step))}</strong><p>${esc(stepProgress(step))}</p></div>${pill(t(step.status),step.status)}</li>`).join('')}</ol>${run.scanner_jobs?.length ? `<div class="workflow-log-heading"><h3>${t('scannerRunPlan')}</h3><small>${t('scannerJobsOrderHint')}</small></div>${scannerJobHTML(run.scanner_jobs, run.logs)}` : ''}<div class="workflow-log-heading"><h3>${t('workflowLogs')}</h3><small>${t('workflowLogsHint')}</small></div><ol class="workflow-logs" tabindex="0" aria-label="${esc(t('workflowLogs'))}">${workflowLogs(run, steps)}</ol>`:''}</div>`;
}
function workflowRun(project,run,dismissible=false,includeScannerNotices=true){if(dismissible&&canDismissWorkflow(run)&&dismissedRuns.has(run.id))return '';return run?.steps?.length?`<section class="sync-workflow ${esc(run.status)}" data-sync-project-id="${esc(project.id)}" data-sync-run="${esc(run.id)}" data-sync-scope="${scopedAssessment(run) ? 'scoped' : 'full'}" data-workflow-dismissible="${dismissible}" data-workflow-notices="${includeScannerNotices}">${workflowBody(project,run,dismissible,includeScannerNotices)}</section>`:'';}
function mountActiveSyncs(){if(['project','settings','activity'].includes(route()[0]))return;const html=state.projects.filter(p=>p.syncing).map(p=>workflowRun(p,p.runs?.[0])).join('');$('.page-heading')?.insertAdjacentHTML('afterend','<div id="active-syncs">'+html+'</div>');}
function updateSyncPanels(runID, changedRuns){
  for (const el of $$('[data-sync-run]')) {
    if (runID && el.dataset.syncRun !== runID) continue;
    const project = state.projects.find(p => p.id === el.dataset.syncProjectId);
    const run = project?.runs?.find(r => r.id === el.dataset.syncRun);
    if (!run) continue;
    const dismissible = el.dataset.workflowDismissible === 'true';
    if (dismissible && canDismissWorkflow(run) && dismissedRuns.has(run.id)) {
      el.remove();
      continue;
    }
    // Replacing paused or finished panels during polling restarts their animations.
    if (runID || changedRuns?.has(run.id) || (run.status !== 'paused' && !canDismissWorkflow(run))) {
      const logs = $('.workflow-logs', el);
      const scrollTop = logs?.scrollTop;
      const focused = logs && document.activeElement === logs;
      el.className = 'sync-workflow ' + run.status;
      el.dataset.syncScope = scopedAssessment(run) ? 'scoped' : 'full';
      el.innerHTML = workflowBody(project, run, dismissible, el.dataset.workflowNotices !== 'false');
      if (logs) {
        const updated = $('.workflow-logs', el);
        if (updated) {
          updated.scrollTop = scrollTop;
          if (focused) updated.focus({preventScroll:true});
        }
      }
    }
  }
}
function dismissWorkflow(projectID,runID){const project=state.projects.find(p=>p.id===projectID),run=project?.runs?.find(r=>r.id===runID);if(!canDismissWorkflow(run))return false;dismissedRuns.add(runID);$$('[data-sync-run]').forEach(el=>{if(el.dataset.workflowDismissible==='true'&&el.dataset.syncProjectId===projectID&&el.dataset.syncRun===runID)el.remove();});return true;}
function toggleWorkflow(id) {
  if (expandedRuns.has(id)) expandedRuns.delete(id);
  else expandedRuns.add(id);
  updateSyncPanels(id);
}
const snapshotKeys = Object.keys, snapshotOwns = Object.hasOwn, snapshotArray = Array.isArray;
const sameSnapshotValue = function sameSnapshotValue(left, right) {
  if (left === right) return true;
  if (!left || !right || typeof left !== 'object' || typeof right !== 'object') return false;
  if (snapshotArray(left)) {
    if (!snapshotArray(right) || left.length !== right.length) return false;
    for (let i = 0; i < left.length; i++) {
      if (left[i] !== right[i] && !sameSnapshotValue(left[i], right[i])) return false;
    }
    return true;
  }
  if (snapshotArray(right)) return false;
  const keys = snapshotKeys(left);
  if (keys.length !== snapshotKeys(right).length) return false;
  for (const key of keys) {
    if (!snapshotOwns(right, key) || (left[key] !== right[key] && !sameSnapshotValue(left[key], right[key]))) return false;
  }
  return true;
};

function reuseFindingSnapshots(next, previous) {
  const projects = new Map(previous.projects.map(project => [project.id, project]));
  let unchanged = next.projects.length === previous.projects.length;
  for (const project of next.projects) {
    const old = projects.get(project.id);
    if (old && sameSnapshotValue(old.findings, project.findings)) project.findings = old.findings;
    else unchanged = false;
  }
  return unchanged;
}

// Compare small page metadata only after all finding content has been checked.
// Equal finding arrays retain their identity for the search index and query cache.
function progressSnapshot(st) {
  const {cache_stats,cve_database,nvd_database,osv_database,epss_database,version,...rest} = st;
  return JSON.stringify({...rest, projects:st.projects.map(({findings,...project}) => ({
    ...project, runs:(project.runs || []).map(({steps,logs,data_checked_at,...run}) => run),
  }))});
}
function updatePollingMetrics(next) {
  const [page] = route();
  if (next.epss_database) {state.epss_database=next.epss_database;if(page==='settings')updateEPSSDatabaseStatus(next.epss_database);}
  if (next.osv_database) {
    state.osv_database = next.osv_database;
    if (page === 'settings') updateOSVDatabaseStatus(next.osv_database);
  }

  if (next.nvd_database) {
    state.nvd_database = next.nvd_database;
    if (page === 'settings') updateNVDDatabaseStatus(next.nvd_database);
  }
  if (next.cve_database) {
    state.cve_database = next.cve_database;
    if (page === 'settings') updateCVEDatabaseStatus(next.cve_database);
  }
  if (next.cache_stats !== undefined) {
    state.cache_stats = next.cache_stats;
    if (page === 'settings') updateCacheMetrics(next.cache_stats);
  }
}

function runDisplaySnapshot(run) {
  const {steps,logs,data_checked_at,...display} = run;
  return JSON.stringify(display);
}

function mergeWorkflowDelta(previous, patch, compareDisplay = true) {
  if (!patch || typeof patch !== 'object' || (!Array.isArray(patch.order) && patch.order !== null) ||
      (patch.updated != null && !Array.isArray(patch.updated))) return null;
  const order = patch.order || [], updates = new Map();
  for (const item of patch.updated || []) {
    if (!item || !Number.isInteger(item.index) || item.index < 0 || item.index >= order.length ||
        updates.has(item.index) || !item.run || item.run.id !== order[item.index]) return null;
    updates.set(item.index, item.run);
  }
  const old = previous || [];
  const orderChanged = old.length !== order.length || old.some((run, index) => run.id !== order[index]);
  let displayChanged = orderChanged || (previous === null) !== (patch.order === null);
  const runs = [];
  for (let index = 0; index < order.length; index++) {
    const run = updates.get(index) || old[index];
    if (!run || typeof order[index] !== 'string' || run.id !== order[index]) return null;
    if (!old[index] || old[index].id !== run.id ||
        (compareDisplay && updates.has(index) && runDisplaySnapshot(old[index]) !== runDisplaySnapshot(run))) displayChanged = true;
    runs.push(run);
  }
  return {runs:patch.order === null ? null : runs, displayChanged, orderChanged};
}

function applyWorkspaceDelta(next) {
  if (!state || next.base_version !== state.version || typeof next.version !== 'string' || !next.version ||
      !next.delta || typeof next.delta !== 'object' || Array.isArray(next.delta)) return false;
  const delta = next.delta, [page, id, view] = route();
  if ((delta.projects != null && !Array.isArray(delta.projects)) ||
      (delta.project_order !== undefined && delta.project_order !== null && !Array.isArray(delta.project_order)) ||
      (delta.settings !== undefined && (!delta.settings || typeof delta.settings !== 'object' || Array.isArray(delta.settings)))) return false;
  const projects = new Map(state.projects.map(project => [project.id, project]));
  const seen = new Set(), changedRuns = new Set();
  let renderPage = delta.settings !== undefined || delta.project_order !== undefined;
  for (const patch of delta.projects || []) {
    if (!patch || typeof patch.id !== 'string' || seen.has(patch.id)) return false;
    seen.add(patch.id);
    const old = projects.get(patch.id);
    if (!old && (!patch.metadata || !Object.hasOwn(patch,'findings') || !patch.workflows)) return false;
    let project = {...old};
    if (patch.metadata !== undefined) {
      if (!patch.metadata || patch.metadata.id !== patch.id) return false;
      const {findings,runs,...metadata} = patch.metadata;
      project = {...project,...metadata};
      renderPage = true;
    }
    if (Object.hasOwn(patch,'findings')) {
      if (patch.findings !== null && !Array.isArray(patch.findings)) return false;
      project.findings = patch.findings;
      renderPage = true;
    }
    if (Object.hasOwn(patch,'workflows')) {
      const displayVisible = page !== 'vulnerabilities';
      const merged = mergeWorkflowDelta(old?.runs, patch.workflows, displayVisible);
      if (!merged) return false;
      project.runs = merged.runs;
      for (const item of patch.workflows.updated || []) changedRuns.add(item.run.id);
      renderPage ||= merged.orderChanged || (displayVisible && merged.displayChanged);
    }
    projects.set(patch.id, project);
  }
  const order = delta.project_order === undefined ? state.projects.map(project => project.id) : delta.project_order || [];
  if (new Set(order).size !== order.length || order.some(id => typeof id !== 'string' || !projects.has(id)) ||
      [...seen].some(id => !order.includes(id))) return false;
  const updated = {...state, projects:order.map(id => projects.get(id)), version:next.version};
  if (delta.settings !== undefined && page !== 'settings') updated.settings = delta.settings;
  if (next.metadata_changed) {
    updated.scan_repositories = next.scan_repositories || {};
    updated.token_status = next.token_status || {};
    updated.saved_token_status = next.saved_token_status || {};
    updated.osv_ecosystem_options = next.osv_ecosystem_options || [];
    updated.osv_suggested_ecosystems = next.osv_suggested_ecosystems || [];
    updated.scanner_definitions = next.scanner_definitions || [];
    for (const key of ['storage_paths','data_directory','default_data_directory','storage_warning']) updated[key] = next[key];
  }
  state = updated;
  updatePollingMetrics(next);
  if (page === 'settings' || (page === 'project' && view === 'edit') || location.hash === newProjectHash) return true;
  if (page === 'project' && view === 'delete') {renderProjectDeletion(id); return true;}
  lang = supportedLanguage(state.settings.language);
  if (renderPage) {localize(); render();}
  else {updateSyncPanels(undefined, changedRuns); updateDatabaseFreshnessWarning();}
  return true;
}

function applyPollingState(next) {
  if (next.delta !== undefined) return applyWorkspaceDelta(next);
  const [page, id, view] = route();
  updatePollingMetrics(next);
  if (next.projects === undefined) {
    if (page !== 'settings') updateSyncPanels();
    updateDatabaseFreshnessWarning();
    return;
  }
  if (page === 'settings') {
    state = {...next, settings:state.settings};
    updateCacheMetrics(next.cache_stats);
    return;
  }
  if ((page === 'infrastructure' && (id === 'new' || view === 'edit')) || (page === 'project' && view === 'edit') || location.hash === newProjectHash) {
    state = next;
    return;
  }
  if (page === 'project' && view === 'delete') {
    state = next;
    renderProjectDeletion(id);
    return;
  }
  const findingsUnchanged = reuseFindingSnapshots(next, state);
  const progressOnly = findingsUnchanged && progressSnapshot(next) === progressSnapshot(state);
  state = next;
  lang = supportedLanguage(state.settings.language);
  if (progressOnly) {
    updateSyncPanels();
    updateDatabaseFreshnessWarning();
  }
  else {
    localize();
    render();
  }
}
function scopedAssessment(run){return Boolean(run.selection || run.asset_id || run.severity || run.mode === 'code');}
function latestFullRun(p){return p.runs?.find(r=>!scopedAssessment(r));}
function projectNeedsAssessment(project) {
  return (project.assets || []).some(asset => asset.needs_assessment);
}

function projectStatus(p){const full=latestFullRun(p);if(p.syncing){const status=p.runs?.[0]?.status;return ['pausing','paused','stopping','queued','waiting_databases'].includes(status)?pill(t(status),status):pill(t(p.runs?.[0]?.mode==='code'?'scanningCode':'syncing'),'running pulse');}if(projectNeedsAssessment(p))return pill(t(p.runs?.length||p.findings?.length?'stale':'fullAssessmentNeeded'),'review');if(full&&full.status!=='complete')return pill(t(full.status),full.status);if(p.revision!==p.assessed_revision&&p.assessed_revision)return pill(t('stale'),'review');if(!validDate(p.last_sync))return pill(t('fullAssessmentNeeded'));return pill(t('complete'));}
function syncSeverityLabel(severity){return severity?t(severityKey(severity)):t('anySeverity');}
function severityOptions(selected=''){return `<option value="">${t('anySeverity')}</option>`+findingSeverities.map(value=>`<option value="${value}" ${selected===value?'selected':''}>${syncSeverityLabel(value)}</option>`).join('');}
function syncAllControls(primary=false){return `<div class="sync-all-controls"><label class="sync-scope sync-severity"><span>${t('syncSeverity')}</span><select id="sync-all-severity" data-sync-all-severity aria-label="${t('syncSeverity')}" title="${t('severitySyncHint')}">${severityOptions(syncAllSeverity)}</select></label>${button('syncAll','sync-all',primary,'search')}</div>`;}

function assessmentOptions(project) {
  return [
    ...project.assets.map(asset => ({key:asset.id, label:t(asset.kind) + ' · ' + asset.name + ' ' + asset.version})),
    ...scanLocations(project).map(location => ({...location, label:t('scanner') + ' · ' + location.label})),
  ];
}

function assessmentSelection(project) {
  const saved = syncSelection[project.id];
  if (!Array.isArray(saved) && !saved) return null;
  const values = new Set(Array.isArray(saved) ? saved : [saved]);
  return assessmentOptions(project).filter(option => values.has(option.key));
}

function assessmentActionKey(project) {
  if (project.syncing && queuedWorkflow(project.runs?.[0] || {})) return project.runs[0].status;
  if (project.syncing) return project.runs?.[0]?.mode === 'code' ? 'scanningCode' : 'syncing';
  const selected = assessmentSelection(project);
  if (selected?.some(option => option.target)) return selected.some(option => !option.target) ? 'sync' : 'runCodeScan';
  return selected !== null || syncModeSelection[project.id] === 'local' ? 'matchVDBs' : 'sync';
}

function assessmentSummary(project, selected = assessmentSelection(project)) {
  if (selected === null) return t('syncEverything');
  if (selected.length === 0) return t('assessmentChooseItems');
  if (selected.length === 1) return selected[0].label;
  return t('assessmentSelectedCount').replace('{count}', formatResultNumber(selected.length));
}

function assessmentHint(project, selected = assessmentSelection(project)) {
  if (selected?.some(option => option.target)) return t('selectedAssessmentHint');
  if (selected?.length === 0) return t('assessmentChooseItems');
  if (selected?.length > 1) return t('selectedComponentsHint');
  return t(selected === null ? 'assessmentActionHint' : 'componentMatchHint');
}

function updateAssessmentAction(projectID) {
  const project = state?.projects?.find(project => project.id === projectID);
  const action = $('#project-assessment-action');
  if (!project || !action) return;

  const selected = assessmentSelection(project);
  const repositories = selected?.some(option => option.target);
  action.innerHTML = icon('search') + esc(t(assessmentActionKey(project)));
  action.title = assessmentHint(project, selected);
  action.disabled = Boolean(project.syncing || selected?.length === 0);
  const mode = $('#sync-mode');
  if (mode) {
    mode.disabled = Boolean(project.syncing || repositories);
    mode.value = repositories ? 'auto' : syncModeSelection[projectID] || 'auto';
  }
  const summary = $('#assessment-scope-summary');
  if (summary) summary.textContent = assessmentSummary(project, selected);
  const keys = selected && new Set(selected.map(option => option.key));
  $$('[data-assessment-item]').forEach(input => {input.checked = Boolean(keys?.has(input.value));});
  const everything = $('[data-assessment-everything]');
  if (everything) everything.checked = selected === null;
}

function changeAssessmentSelection(input) {
  const project = state?.projects?.find(project => project.id === input.dataset.syncProject);
  if (!project || project.syncing) return;

  if (input.matches('[data-assessment-everything]')) {
    syncSelection[project.id] = input.checked ? null : [];
  } else {
    const keys = new Set((assessmentSelection(project) || []).map(option => option.key));
    if (input.checked) keys.add(input.value);
    else keys.delete(input.value);
    syncSelection[project.id] = [...keys];
  }
  updateAssessmentAction(project.id);
}

function assessmentPicker(project, label) {
  const selected = assessmentSelection(project);
  const keys = new Set((selected || []).map(option => option.key));
  const options = assessmentOptions(project);
  const item = option => `<label class="scope-choice"><input type="checkbox" data-assessment-item data-sync-project="${esc(project.id)}" value="${esc(option.key)}" ${keys.has(option.key) ? 'checked' : ''} ${project.syncing ? 'disabled' : ''}><span>${esc(option.label)}</span></label>`;
  const components = options.filter(option => !option.target);
  const repositories = options.filter(option => option.target);
  const group = (key, items) => items.length ? `<div class="scope-group" role="group" aria-label="${esc(t(key))}"><strong>${esc(t(key))}</strong>${items.map(item).join('')}</div>` : '';

  return `<div class="sync-scope scope-field"><span id="assessment-scope-label">${esc(label)}</span><details class="scope-picker" id="assessment-scope-picker"><summary aria-labelledby="assessment-scope-label assessment-scope-summary" aria-disabled="${Boolean(project.syncing)}" ${project.syncing ? 'tabindex="-1"' : ''}><span id="assessment-scope-summary">${esc(assessmentSummary(project, selected))}</span></summary><div class="scope-picker-menu" tabindex="0" role="region" aria-label="${esc(t('scopeChoices'))}">${scopeSearchHTML(project.syncing)}<label class="scope-choice scope-everything"><input type="checkbox" data-assessment-everything data-sync-project="${esc(project.id)}" ${selected === null ? 'checked' : ''} ${project.syncing ? 'disabled' : ''}><span>${t('syncEverything')}</span></label><p>${esc(t('assessmentSelectionHint'))}</p>${group('techStack', components)}${group('assessmentRepositories', repositories)}</div></details></div>`;
}

function syncControls(p) {
  const selected = assessmentSelection(p);
  const repositories = selected?.some(option => option.target);
  const label = t(scanLocations(p).length ? 'syncScopeRepository' : 'syncScope');
  const mode = repositories ? 'auto' : syncModeSelection[p.id] || 'auto';

  return `<div class="sync-controls">${assessmentPicker(p, label)}<label class="sync-scope sync-severity"><span>${t('syncSeverity')}</span><select id="sync-severity" data-sync-severity-project="${p.id}" aria-label="${t('syncSeverity')}" title="${t('severitySyncHint')}" ${p.syncing ? 'disabled' : ''}>${severityOptions(syncSeveritySelection[p.id] || '')}</select></label><label class="sync-scope sync-mode"><span>${t('syncMode')}</span><select id="sync-mode" data-sync-mode-project="${p.id}" aria-label="${t('syncMode')}" ${p.syncing || repositories ? 'disabled' : ''}>${['auto','local','refresh'].map(value => `<option value="${value}" ${mode === value ? 'selected' : ''}>${t('mode_' + value)}</option>`).join('')}</select></label><button class="button primary" id="project-assessment-action" data-action="sync" data-id="${p.id}" title="${esc(assessmentHint(p, selected))}" ${p.syncing || selected?.length === 0 ? 'disabled' : ''}>${icon('search')}${esc(t(assessmentActionKey(p)))}</button></div>`;
}

function projectList(projects = state.projects, showEdit = false) {
  if (!projects.length) return empty('noProjects','noProjectsSub','projects',button('firstProject','new-project',true,'plus')+`<button class="sample-button" data-action="sample">${t('sample')}</button>`);
  return projects.map(project => {
    const id = esc(project.id);
    const components = `${formatResultNumber(project.assets?.length ?? 0)} ${t('components')}`;
    const description = esc(project.description);
    const details = projectListSummary(project, components) + (description ? `<p>${description}</p>` : '');
    const card = `<a class="project-card" href="#project/${id}"><div class="project-avatar">${esc(project.name.slice(0, 2).toUpperCase())}</div><div class="project-info"><strong>${esc(project.name)}</strong>${details}</div><div class="project-card-stats">${projectStatus(project)}</div><span class="chevron">›</span></a>`;
    if (!showEdit) return card;
    return `<div class="project-list-row">${card}<button type="button" class="button secondary small project-list-edit" data-action="edit-project" data-id="${id}" aria-label="${esc(t('editProject') + ' · ' + project.name)}" ${project.syncing ? 'disabled' : ''}>${t('editProject')}</button></div>`;
  }).join('');
}

function projectListSummary(project, components) {
  const repositoryCount = projectRepositories(project).length;
  const repositories = repositoryCount
    ? `<span>${esc(t(repositoryCount === 1 ? 'projectRepositoryCountOne' : 'projectRepositoryCount').replace('{count}', formatResultNumber(repositoryCount)))}</span>`
    : '';
  let critical = 0;
  for (const finding of project.findings || []) {
    if (finding.severity === 'CRITICAL') critical++;
  }
  return `<p class="project-list-summary"><span>${components}</span>${repositories}${pill(t('critical') + ' ' + formatResultNumber(critical), critical ? 'critical' : '')}${projectNeedsAssessment(project) || projectNeedsCodeScan(project) ? pill(t('severityCountsOutdated'), 'review') : ''}</p>`;
}
function sourcesPanel(){return `<div class="panel sources-panel"><div class="panel-head"><div><h2>${t('dataSources')}</h2><p>${t('sourcesSub')}</p></div>${icon('stack')}</div>${[['nvd','NVD','discovery'],['cve','CVE','enrichment'],['osv','OSV','packageMatching']].map(([id,name,note])=>`<div class="source-item"><span class="source-symbol">${name}</span><div><strong>${name==='NVD'?'NIST NVD':name==='CVE'?'CVE Program':'OSV.dev'}</strong><small>${t(note)} · ${t(state.settings.sources[id]?'enabled':'disabled')}</small></div><span class="status-dot ${state.settings.sources[id]?'':'off'}"></span></div>`).join('')}<p class="source-note">${t('sourceNote')}</p></div>`;}
function breakdown(counts) {
  const max = Math.max(1, ...findingSeverities.map(severity => counts[severity] || 0));
  const colors = ['#c87a68','#d4a166','#cfbd70','#9bb47d','#b6c2aa'];
  const rows = findingSeverities.map((severity, index) => {
    const count = counts[severity] || 0;
    return `<a class="severity-row" href="#vulnerabilities/${severity}"><span class="severity-label">${t(severityKey(severity))}</span><svg viewBox="0 0 100 5" preserveAspectRatio="none" aria-hidden="true"><rect width="${count / max * 100}" height="5" rx="2" fill="${colors[index]}"/></svg><strong>${count}</strong></a>`;
  }).join('');
  return `<div class="panel"><div class="panel-head"><h2>${t('severityBreakdown')}</h2></div><div class="severity-chart">${rows}</div></div>`;
}
function canDeleteActivity(run){return !!run&&['interrupted','partial','failed','stopped'].includes(run.status);}
async function deleteActivity(projectID,runID){const p=state.projects.find(p=>p.id===projectID),run=p?.runs?.find(r=>r.id===runID);if(!canDeleteActivity(run))return false;if(!(await confirmAction(t('confirmDeleteActivity')+'\n\n'+p.name+' · '+fmtDate(run.started_at))))return false;await invoke('DeleteRun',projectID,runID);expandedRuns.delete(runID);dismissedRuns.delete(runID);await refresh();toast(t('activityDeleted'));return true;}
function activityList(runs=allRuns(),compact=false){if(!runs.length)return empty('noActivity','noActivitySub','activity');return runs.map(r=>`<div class="activity-item"><span class="activity-symbol">${r.status==='complete'?'✓':r.status==='running'?'↻':['pausing','paused'].includes(r.status)?'Ⅱ':['stopping','stopped'].includes(r.status)?'■':'!'}</span><div class="activity-content"><strong><a href="#project/${r.project_id}">${esc(r.project_name)}</a> · ${t(r.mode==='code'?'codeScan':'assessment')}</strong><p>${t(r.trigger==='schedule'?'scheduled':'manual')} · ${runSelectionLabel(r)?esc(runSelectionLabel(r))+' · ':''} ${syncSeverityLabel(r.severity)} · ${t(r.status)} · ${r.count} ${t('findings')}</p>${workflowRun({id:r.project_id,name:r.project_name},r)}${r.warnings?.length?`<details><summary>${t('warnings')} (${r.warnings.length})</summary><ul>${runWarnings(r).map(w=>`<li>${esc(w)}</li>`).join('')}</ul></details>`:''}</div><div class="activity-actions"><span class="activity-time">${fmtDate(r.started_at)}</span>${canDeleteActivity(r)?`<button type="button" class="button danger small" data-action="delete-activity" data-id="${esc(r.project_id)}" data-run="${esc(r.id)}">${t('deleteActivity')}</button>`:''}</div></div>`).join('');}
function staleLocalDatabases(now = Date.now()) {
  const cutoff = now - databaseWarningAgeDays * 24 * 60 * 60 * 1000;
  const timestamp = value => typeof value === 'string' && !value.startsWith('0001') ? Date.parse(value) : NaN;
  const stale = [];
  const add = (id, label, values) => {
    const dates = values.map(timestamp).filter(Number.isFinite);
    if (!dates.length) return;

    const at = Math.min(...dates);
    if (at < cutoff) stale.push({id, label, at});
  };

  const cve = state.cve_database;
  if (cve?.initialized && state.settings.sources?.cve !== false) {
    add('cve', t('cveDBTitle'), [cve.source_at]);
  }

  const nvd = state.nvd_database;
  if (nvd?.initialized && state.settings.sources?.nvd !== false) {
    add('nvd', t('nvdDBTitle'), [nvd.source_at, nvd.cpe_at]);
  }

  if (state.settings.sources?.osv !== false) {
    const selected = new Set(state.settings.osv_ecosystems ?? suggestedOSVEcosystems());
    for (const ecosystem of state.osv_database?.ecosystems || []) {
      if (!ecosystem.initialized || !selected.has(ecosystem.ecosystem)) continue;

      // OSV's successful check advances even when its change index is unchanged.
      const checked = Number.isFinite(timestamp(ecosystem.checked_at)) ? ecosystem.checked_at : ecosystem.source_at;
      add('osv:' + ecosystem.ecosystem, t('osvDBTitle') + ' · ' + ecosystem.ecosystem, [checked]);
    }
  }

  return stale.sort((a, b) => a.id.localeCompare(b.id));
}

function databaseWarningKey(databases) {
  return JSON.stringify([state.data_directory || state.storage_paths?.database || '', databases.map(({id, at}) => [id, at])]);
}

function databaseFreshnessWarningHTML(now = Date.now()) {
  const databases = staleLocalDatabases(now);
  if (!databases.length || dismissedDatabaseWarnings.has(databaseWarningKey(databases))) return '';

  const details = databases.map(({label, at}) => `<li><strong>${esc(label)}</strong> · ${esc(t('databaseWarningLastUpdated'))} <time datetime="${new Date(at).toISOString()}">${esc(fmtDate(new Date(at).toISOString()))}</time></li>`).join('');
  return `<section class="notice database-freshness-warning" aria-labelledby="database-freshness-title">${icon('info')}<div class="database-freshness-content"><h2 id="database-freshness-title">${esc(t('databaseWarningTitle'))}</h2><p>${esc(t('databaseWarningHint').replace('{days}', cacheNumber(databaseWarningAgeDays)))}</p><ul>${details}</ul><a class="text-link" href="#settings">${esc(t('databaseWarningConfigure'))} →</a></div><button type="button" class="icon-button" data-action="dismiss-database-warning" aria-label="${esc(t('databaseWarningDismiss'))}" title="${esc(t('databaseWarningDismiss'))}">×</button></section>`;
}

function updateDatabaseFreshnessWarning() {
  const [page] = route();
  if (page && page !== 'overview') return;

  const notice = $('#database-freshness-notice');
  if (!notice) return;

  const html = databaseFreshnessWarningHTML();
  if (notice.innerHTML !== html) notice.innerHTML = html;
}

function dismissDatabaseFreshnessWarning() {
  const databases = staleLocalDatabases();
  if (databases.length) dismissedDatabaseWarnings.add(databaseWarningKey(databases));

  updateDatabaseFreshnessWarning();
}

function overviewProjectMetricHTML() {
  synchronizeInfrastructureWorkspace();
  const stack = state.projects.length, infrastructure = infrastructureState.projects.length;
  const note = infrastructureLoaded
    ? t('overviewProjectBreakdown').replace('{stack}',stack).replace('{infrastructure}',infrastructure)
    : t('overviewProjectLoading');

  return `<div class="metric-top"><span>${esc(t('projectCount'))}</span>${icon('projects')}</div><div class="metric-value">${infrastructureLoaded ? stack + infrastructure : '—'}</div><div class="metric-note">${esc(note)}</div>`;
}

function updateOverviewProjectMetric() {
  if (!['','overview'].includes(route()[0])) return;
  const metric = $('#overview-project-count');
  if (!metric) return;
  const html = overviewProjectMetricHTML();
  if (metric.innerHTML !== html) metric.innerHTML = html;
}

function renderOverview(){
  const counts = Object.create(null);
  let total = 0;
  for (const project of state.projects) {
    for (const {severity} of project.findings || []) {
      total++;
      counts[severity] = (counts[severity] || 0) + 1;
    }
  }
  $('#main').innerHTML=`<div id="database-freshness-notice" role="status" aria-live="polite">${databaseFreshnessWarningHTML()}</div>`+heading(t('securityOverview'),t('overviewSub'),(state.projects.length?syncAllControls(false):'')+button('addProject','new-project',true,'plus'),'VULNERABILITY MANAGEMENT')+`<div class="metrics">${[['totalFindings',total,'allSeverities','vulnerabilities',''],['critical',counts.CRITICAL||0,'criticalNote','vulnerabilities','critical-text'],['high',counts.HIGH||0,'highNote','activity','high-text'],['projectCount',state.projects.length,'components','projects','']].map(([key,value,note,ico,cls])=>key==='projectCount'?`<div class="metric" id="overview-project-count" aria-live="polite">${overviewProjectMetricHTML()}</div>`:`<div class="metric"><div class="metric-top"><span>${t(key)}</span>${icon(ico)}</div><div class="metric-value ${cls}">${value}</div><div class="metric-note ${cls}">${cls?'<span class="dot"></span>':''}${t(note)}</div></div>`).join('')}</div><div class="dashboard-grid"><div><div class="panel"><div class="panel-head"><div><h2>${t('yourProjects')}</h2><p>${t('projectPanelSub')}</p></div><a class="text-link" href="#projects">${t('viewAll')} ↗</a></div>${projectList(state.projects.slice(0,5))}<div class="panel-bottom">${icon('check')}${t('localInventory')}</div></div><div class="section-caption"><h2>${t('recentActivity')}</h2><a class="text-link" href="#activity">${t('viewAll')} ↗</a></div><div class="panel">${activityList(allRuns().slice(0,3),true)}</div></div><aside class="dashboard-aside"><div id="infra-overview">${infrastructureWidgetHTML()}</div>${sourcesPanel()}${total?breakdown(counts):`<div class="insight">${icon('leaf')}<div class="eyebrow">${t('schedule').toUpperCase()}</div><h3>${t('quietTitle')}</h3><p>${t('quietText')}</p></div>`}</aside></div>`;}
function stackKey(projectID,assetID){return JSON.stringify([projectID,assetID]);}
function scanLocationKey(projectID, target) {
  return JSON.stringify([projectID, 'scanner', target]);
}
function scanLocations(project) {
  const repositories = state?.scan_repositories?.[project.id] || [];
  const labelCounts = new Map();
  for (const {label} of repositories) labelCounts.set(label, (labelCounts.get(label) || 0) + 1);
  const labelIndex = new Map();
  const locations = repositories.map(repository => {
    let label = repository.label;
    const uniqueLabel = labelCounts.get(label) === 1;
    if (!uniqueLabel) {
      const index = (labelIndex.get(label) || 0) + 1;
      labelIndex.set(label, index);
      label += ` (${formatResultNumber(index)})`;
    }
    return {key:scanLocationKey(project.id, repository.key), target:repository.key, label, legacyLabel:uniqueLabel ? repository.label : ''};
  });
  if (project.local_path) locations.push({key:scanLocationKey(project.id, 'local'), target:'local', label:t('scanTarget_local')});
  return locations;
}
function findingMatchesStackScope(finding, scope) {
  if (finding.match !== 'scanner') return scope.assets.has(finding.asset_id);
  const assetID = finding.asset_id || '';
  if (scope.locations.has('local') && (finding.scan_target === 'local' || assetID.startsWith('code:local:'))) return true;
  const recordedTarget = assetID.match(/^code:(remote:[0-9a-f]{64}):/)?.[1];
  if (recordedTarget) return scope.locations.has(recordedTarget);
  return scope.legacyLabels.has(finding.scan_repository);
}
function techStackOptions(projectID) {
  const scope = projectID || filter.project;
  return state.projects.filter(project => !scope || project.id === scope).flatMap(project => {
    const entries = new Map();
    for (const asset of project.assets || []) {
      entries.set(asset.id, {key:stackKey(project.id, asset.id), label:t(asset.kind) + ' · ' + asset.name + ' ' + asset.version});
    }
    for (const finding of project.findings || []) {
      if (finding.match === 'scanner' || entries.has(finding.asset_id)) continue;
      entries.set(finding.asset_id, {
        key:stackKey(project.id, finding.asset_id),
        label:t('previousInventory') + ' · ' + finding.component + ' ' + findingVersionLabel(finding),
      });
    }
    const scanners = scanLocations(project).map(({key, label}) => ({key, repository:true, label:t('scanner') + ' · ' + label}));
    const prefix = projectID ? '' : project.name + ' · ';
    return [...entries.values(), ...scanners].map(option => ({...option, label:prefix + option.label}));
  });
}

function techStackFilterSelection() {
  if (Array.isArray(filter.stack)) return [...new Set(filter.stack)];
  return filter.stack ? [filter.stack] : null;
}

function pruneTechStackFilter(options) {
  const selected = techStackFilterSelection();
  if (selected === null) return;
  const available = new Set(options.map(option => option.key));
  const retained = selected.filter(key => available.has(key));
  filter.stack = selected.length && !retained.length ? '' : retained;
}

function techStackFilterSummary(projectID, options = techStackOptions(projectID)) {
  const selected = techStackFilterSelection();
  if (selected === null) return techStackFilterLabel(projectID);
  if (!selected.length) return t('filterNoItems');
  if (selected.length === 1) return options.find(option => option.key === selected[0])?.label || t('filterNoItems');
  return t('filterSelectedCount').replace('{count}', formatResultNumber(selected.length));
}

function techStackFilterOptions(projectID, options = techStackOptions(projectID)) {
  pruneTechStackFilter(options);
  const selected = techStackFilterSelection();
  const keys = new Set(selected || []);
  const item = option => `<label class="scope-choice"><input type="checkbox" data-stack-filter-item value="${esc(option.key)}" ${keys.has(option.key) ? 'checked' : ''}><span>${esc(option.label)}</span></label>`;
  const group = (key, items) => items.length ? `<div class="scope-group" role="group" aria-label="${esc(t(key))}"><strong>${esc(t(key))}</strong>${items.map(item).join('')}</div>` : '';

  return `<label class="scope-choice scope-everything"><input type="checkbox" data-stack-filter-all ${selected === null ? 'checked' : ''}><span>${esc(techStackFilterLabel(projectID))}</span></label><p>${esc(t('filterMultipleHint'))}</p>${group('techStack', options.filter(option => !option.repository))}${group('assessmentRepositories', options.filter(option => option.repository))}`;
}

function updateTechStackFilter(projectID, replaceOptions = false) {
  const options = techStackOptions(projectID);
  if (replaceOptions) {
    $('#tech-stack-filter-options').innerHTML = techStackFilterOptions(projectID, options);
    const search = $('#tech-stack-filter [data-scope-search]');
    if (search?.value) filterScopeChoices(search);
  }
  $('#tech-stack-filter').setAttribute('aria-label', techStackFilterLabel(projectID));
  $('#tech-stack-filter > summary')?.setAttribute('aria-label', techStackFilterLabel(projectID));
  $('#tech-stack-filter-summary').textContent = techStackFilterSummary(projectID, options);
  const selected = techStackFilterSelection();
  const keys = new Set(selected || []);
  $$('[data-stack-filter-item]').forEach(input => {input.checked = keys.has(input.value);});
  const all = $('[data-stack-filter-all]');
  if (all) all.checked = selected === null;
}

function changeTechStackFilterSelection(input, projectID) {
  cancelFindingSearch();
  if (input.matches('[data-stack-filter-all]')) filter.stack = input.checked ? '' : [];
  else {
    const keys = new Set(techStackFilterSelection() || []);
    if (input.checked) keys.add(input.value);
    else keys.delete(input.value);
    filter.stack = [...keys];
  }
  updateTechStackFilter(projectID);
  findingsPage = 1;
  $('#finding-results').innerHTML = findingsTable(projectID);
}
function techStackFilterLabel(projectID) {
  const scope = projectID || filter.project;
  const repositories = state.projects.some(project => (!scope || project.id === scope) && scanLocations(project).length);
  return t(repositories ? 'anyTechStackRepository' : 'anyTechStack');
}
function techStackFilterHTML(projectID) {
  const options = techStackOptions(projectID);
  const choices = techStackFilterOptions(projectID, options);
  return `<details class="scope-picker stack-filter-picker" id="tech-stack-filter" aria-label="${esc(techStackFilterLabel(projectID))}"><summary aria-label="${esc(techStackFilterLabel(projectID))}" aria-describedby="tech-stack-filter-summary"><span id="tech-stack-filter-summary">${esc(techStackFilterSummary(projectID, options))}</span></summary><div class="scope-picker-menu" tabindex="0" role="region" aria-label="${esc(t('scopeChoices'))}">${scopeSearchHTML()}<div id="tech-stack-filter-options">${choices}</div></div></details>`;
}

function techStackFilterScopes() {
  const selected = techStackFilterSelection();
  if (selected === null) return null;
  const scopes = new Map();
  const projects = new Map(state.projects.map(project => [project.id, project]));
  const locationsByProject = new Map();
  for (const key of selected) {
    let parts;
    try { parts = JSON.parse(key); } catch { continue; }
    if (!Array.isArray(parts) || ![2, 3].includes(parts.length)) continue;
    const [projectID, assetID, target] = parts;
    const project = projects.get(projectID);
    if (!project) continue;
    if (!scopes.has(projectID)) scopes.set(projectID, {assets:new Set(), locations:new Map(), legacyLabels:new Set()});
    const scope = scopes.get(projectID);
    if (parts.length === 2) scope.assets.add(assetID);
    else if (assetID === 'scanner') {
      if (!locationsByProject.has(projectID)) locationsByProject.set(projectID, new Map(scanLocations(project).map(location => [location.target, location])));
      const location = locationsByProject.get(projectID).get(target);
      if (location) {
        scope.locations.set(target, location);
        if (location.legacyLabel) scope.legacyLabels.add(location.legacyLabel);
      }
    }
  }
  return scopes;
}
function filtersHTML(showProject,projectID){return `<div class="filters"><div class="search-wrap">${icon('search')}<input id="finding-search" aria-label="${t('search')}" placeholder="${t('search')}" value="${esc(filter.search)}"></div><select id="severity-filter" aria-label="${t('severity')}">${severityOptions(filter.severity)}</select>${showProject?`<select id="project-filter" aria-label="${t('project')}"><option value="">${t('anyProject')}</option>${state.projects.map(p=>`<option value="${p.id}" ${filter.project===p.id?'selected':''}>${esc(p.name)}</option>`).join('')}</select>`:''}${techStackFilterHTML(projectID)}<select id="match-filter" aria-label="${t('match')}"><option value="">${t('anyMatch')}</option>${['review','package','cpe','scanner'].map(m=>`<option value="${m}" ${filter.match===m?'selected':''}>${t(m)}</option>`).join('')}</select></div>`;}
function resultsSummary(matches, total, start, filtered) {
  let text;
  if (matches > findingsPerPage) {
    text = t(filtered ? 'resultsFilteredRange' : 'resultsRange')
      .replace('{start}', formatResultNumber(start + 1))
      .replace('{end}', formatResultNumber(Math.min(start + findingsPerPage, matches)))
      .replace('{matches}', formatResultNumber(matches));
  } else if (filtered) {
    text = t(matches === 1 ? 'resultsFilteredCountOne' : 'resultsFilteredCount')
      .replace('{matches}', formatResultNumber(matches));
  } else {
    text = t(total === 1 ? 'resultsCountOne' : 'resultsCount')
      .replace('{shown}', formatResultNumber(matches));
  }
  return `<div class="results-summary" role="status" aria-live="polite" aria-atomic="true"><span>${t('results')}</span><strong>${esc(text.replace('{total}', formatResultNumber(total)))}</strong></div>`;
}
function formatResultNumber(value) {
  return value.toLocaleString(formatLocale());
}
function findingPagination(pages) {
  if (pages <= 1) return '';
  const pageLabel = t('findingPage').replace('{page}', formatResultNumber(findingsPage)).replace('{pages}', formatResultNumber(pages));
  return `<nav class="findings-pagination" aria-label="${t('findingPages')}"><button type="button" class="button secondary small" data-finding-page="previous" ${findingsPage === 1 ? 'disabled' : ''}>${t('previousPage')}</button><span>${esc(pageLabel)}</span><button type="button" class="button secondary small" data-finding-page="next" ${findingsPage === pages ? 'disabled' : ''}>${t('nextPage')}</button></nav>`;
}
// Finding arrays are immutable desktop snapshots. New results replace the array;
// progress-only polls reuse it. Weak keys let obsolete indexes be collected.
function findingIndex(findings) {
  const cached = findingIndexes.get(findings);
  if (cached?.length === findings.length) return cached.buckets;
  const buckets = findingSeverities.map(() => []);
  for (const finding of findings) {
    const rank = findingSeverities.indexOf(finding.severity);
    buckets[rank < 0 ? buckets.length - 1 : rank].push({
      finding, search:null,
    });
  }
  findingIndexes.set(findings, {length:findings.length, buckets});
  return buckets;
}

function queryFindings(projectID) {
  const snapshots = state.projects.map(project => project.findings || emptyFindings);
  const key = JSON.stringify([
    state.data_directory, state.storage_paths?.database,
    state.version?.includes(':') ? state.version.split(':', 1)[0] : '',
    projectID, filter.search.toLowerCase(), filter.severity, filter.project, filter.match, filter.stack,
    state.projects.map(project => [project.id, project.name, project.local_path]), state.scan_repositories,
  ]);
  if (findingQueryCache?.key === key && snapshots.length === findingQueryCache.snapshots.length &&
      snapshots.every((snapshot, index) => snapshot === findingQueryCache.snapshots[index] && snapshot.length === findingQueryCache.lengths[index])) {
    return findingQueryCache.result;
  }

  const search = filter.search.toLowerCase();
  const scopes = techStackFilterScopes();
  const items = [];
  let total = 0;
  const selectedSeverityCounts = scopes === null ? null : {};
  const projects = [];
  for (let index = 0; index < state.projects.length; index++) {
    const project = state.projects[index];
    if (projectID && projectID !== project.id) continue;
    const findings = snapshots[index];
    total += findings.length;
    if (!projectID && filter.project && filter.project !== project.id) continue;
    const scope = scopes?.get(project.id);
    if (scopes && !scope) continue;
    projects.push({project:{id:project.id, name:project.name}, buckets:findingIndex(findings), scope});
  }
  // Severity buckets preserve the original project/finding order within each
  // severity without sorting the complete result set on every query or page.
  for (let rank = 0; rank < findingSeverities.length; rank++) {
    const severity = findingSeverities[rank];
    if (!selectedSeverityCounts && filter.severity && filter.severity !== severity) continue;
    for (const {project, buckets, scope} of projects) {
      for (const entry of buckets[rank]) {
        const finding = entry.finding;
        if (scope && !findingMatchesStackScope(finding, scope)) continue;
        if (filter.match && filter.match !== finding.match) continue;
        if (search) {
          entry.search ??= [finding.id, finding.title, finding.component].join(' ').toLowerCase();
          if (!entry.search.includes(search)) continue;
        }
        if (selectedSeverityCounts) selectedSeverityCounts[severity] = (selectedSeverityCounts[severity] || 0) + 1;
        if (!filter.severity || filter.severity === severity) items.push({finding, project});
      }
    }
  }
  const result = {items, total, selectedSeverityCounts, scoped:scopes !== null};
  findingQueryCache = {key, snapshots, lengths:snapshots.map(snapshot => snapshot.length), result};
  return result;
}

function findingsTable(projectID) {
  const {items, total, selectedSeverityCounts, scoped} = queryFindings(projectID);
  const pages = Math.max(1, Math.ceil(items.length / findingsPerPage));
  findingsPage = Math.max(1, Math.min(findingsPage, pages));
  const start = (findingsPage - 1) * findingsPerPage;
  const filtered = filter.search || filter.severity || scoped || filter.match || (!projectID && filter.project);
  const severitySummary = selectedSeverityCounts
    ? `<div class="scan-location-severity"><span>${t('severityBreakdown')}</span>${severityCountList(selectedSeverityCounts)}</div>` : '';
  const toolbar = `<div class="findings-toolbar">${resultsSummary(items.length, total, start, filtered)}${findingPagination(pages)}</div>` + severitySummary;
  if (!items.length) {
    return toolbar + (filtered ? empty('noMatchingFindings','noMatchingFindingsSub','vulnerabilities') : empty('noFindings','noFindingsSub','vulnerabilities'));
  }

  const rows = items.slice(start, start + findingsPerPage).map(({finding:f, project}) => `<tr data-finding="${esc(f.id)}" data-asset="${esc(f.asset_id)}" data-project="${esc(project.id)}" tabindex="0" role="button" aria-label="${esc(f.id+' '+f.title)}"><td><span class="finding-title">${esc(f.title||f.id)}</span><span class="finding-id">${esc(f.id)} · ${esc(f.sources.join(' + '))}</span></td><td>${esc(f.component)}<span class="component-version">${esc(findingVersionLabel(f))}</span></td><td>${pill(t(severityKey(f.severity)),severityKey(f.severity))}</td><td>${pill(t(f.match),f.match==='review'?'review':'')}</td>${!projectID?`<td>${esc(project.name)}</td>`:''}</tr>`).join('');
  return toolbar + `<div class="table-wrap"><table class="table"><thead><tr><th>${t('advisory')}</th><th>${t('component')}</th><th>${t('severity')}</th><th>${t('match')}</th>${!projectID?`<th>${t('project')}</th>`:''}</tr></thead><tbody>${rows}</tbody></table></div>`;
}
function cancelFindingSearch() {
  clearTimeout(pendingFindingSearch);
  pendingFindingSearch = 0;
}

function bindFilters(projectID) {
  cancelFindingSearch();
  const updateResults = () => {
    cancelFindingSearch();
    findingsPage = 1;
    $('#finding-results').innerHTML = findingsTable(projectID);
  };
  const input = $('#finding-search');
  let composing = false;
  const schedule = () => {
    cancelFindingSearch();
    if (!filter.search) {updateResults(); return;}
    const hash = location.hash, results = $('#finding-results');
    pendingFindingSearch = setTimeout(() => {
      pendingFindingSearch = 0;
      if (location.hash === hash && input === $('#finding-search') && results === $('#finding-results') && input.isConnected !== false) updateResults();
    }, 120);
  };
  input?.addEventListener('input', e => {
    filter.search = e.target.value;
    if (composing || e.isComposing) cancelFindingSearch();
    else schedule();
  });
  input?.addEventListener('compositionstart', () => {
    composing = true;
    cancelFindingSearch();
  });
  input?.addEventListener('compositionend', e => {
    composing = false;
    filter.search = e.target.value;
    schedule();
  });
  input?.addEventListener('keydown', e => {
    if (e.key === 'Enter' && !composing && !e.isComposing) {
      e.preventDefault();
      updateResults();
    }
  });
  $('#tech-stack-filter')?.addEventListener('change', e => {
    if (e.target.matches('[data-stack-filter-item], [data-stack-filter-all]')) changeTechStackFilterSelection(e.target, projectID);
  });
  for (const [id,key] of [['severity-filter','severity'],['project-filter','project'],['match-filter','match']]) {
    $('#'+id)?.addEventListener('change', e => {
      filter[key] = e.target.value;
      if (key === 'project') {
        updateTechStackFilter(projectID, true);
      }
      updateResults();
    });
  }
}
function turnFindingPage(direction) {
  cancelFindingSearch();
  const [page, projectID] = route();
  const results = $('#finding-results');
  findingsPage += direction === 'next' ? 1 : -1;
  results.innerHTML = findingsTable(page === 'project' ? projectID : undefined);
  const button = results.querySelector(`[data-finding-page="${direction}"]:not(:disabled)`) ||
    results.querySelector('[data-finding-page]:not(:disabled)');
  button?.focus({preventScroll:true});
}
function componentSyncControls(project,asset){const selected=componentSyncSeveritySelection.get(stackKey(project.id,asset.id))||'';return `<div class="stack-sync-controls"><label class="sync-scope stack-sync-severity"><span>${t('syncSeverity')}</span><select data-sync-component-severity data-project-id="${esc(project.id)}" data-asset-id="${esc(asset.id)}" title="${t('severitySyncHint')}" ${project.syncing?'disabled':''}>${severityOptions(selected)}</select></label><button class="button secondary small stack-sync" title="${esc(t('componentMatchHint'))}" data-action="sync-asset" data-id="${esc(project.id)}" data-asset="${esc(asset.id)}" ${project.syncing?'disabled':''}>${icon('search')}${t('matchVDBs')}</button></div>`;}
function componentCriticalCount(project, asset) {
  if (asset.needs_assessment) {
    return `<div class="stack-critical-count"><span>${t('critical')}</span><span class="pill review" title="${esc(t('componentResyncHint'))}">${t('componentSyncNeeded')}</span></div><p class="component-resync-note">${esc(t('componentResyncHint'))}</p>`;
  }

  const count = (project.findings || []).filter(finding => finding.asset_id === asset.id && finding.severity === 'CRITICAL').length;
  return `<div class="stack-critical-count"><span>${t('critical')}</span>${pill(count.toLocaleString(formatLocale()), count ? 'critical' : '')}</div>`;
}

function renderProject(id){const p=state.projects.find(p=>p.id===id);if(!p){location.hash='projects';return;}
  const latestRun = p.runs?.[0];
  const fullRun = latestFullRun(p);
  const workflow = workflowRun(p, latestRun, true, false);
  let statusBadge = workflow && latestRun?.status === 'paused' ? '' : projectStatus(p);
  if (!p.syncing && fullRun?.status === 'interrupted') {
    statusBadge = pill(interruptionMessage(fullRun, true), 'interrupted full-sync-interruption');
  }
  $('#main').innerHTML=heading(p.name,p.description||t('projectPanelSub'),`<button class="button secondary" data-action="edit-project" data-id="${p.id}" ${p.syncing?'disabled':''}>${icon('edit')}${t('editProject')}</button><button type="button" class="button secondary" data-action="scan-code" data-id="${esc(p.id)}" ${p.syncing?'disabled':''}>${icon('scanCode')}${t('runCodeScan')}</button>${syncControls(p)}`)+`<div class="project-meta">${statusBadge}${pill(t(p.schedule))}${validDate(p.last_sync)?pill(t('lastSync')+' · '+fmtDate(p.last_sync)):''}${validDate(p.data_checked_at)?pill(t('sourceDataChecked')+' · '+fmtDate(p.data_checked_at)):''}${validDate(p.next_run)?pill(t('nextRun')+' · '+fmtDate(p.next_run)):''}${projectRepositoryLinks(p)}</div>${projectAssessmentNotices(p)}${workflow}<div class="tabs">${['vulnerabilities','techStack','activity'].map(tab=>`<button class="tab ${projectTab===tab?'active':''}" data-tab="${tab}">${t(tab)}${tab==='vulnerabilities'?' ('+(p.findings?.length||0)+')':''}</button>`).join('')}</div><div id="project-tab-content"></div>`;const content=$('#project-tab-content');if(projectTab==='vulnerabilities'){content.innerHTML=filtersHTML(false,id)+`<div class="panel" id="finding-results">${findingsTable(id)}</div>`;bindFilters(id);}else if(projectTab==='techStack'){content.innerHTML=`<div class="stack-toolbar"><button type="button" class="button primary" data-action="add-component" data-id="${esc(p.id)}" ${p.syncing?'disabled':''}>${t('addComponent')}</button></div>`+(p.assets.length?`<div class="stack-grid">${p.assets.map(a=>`<div class="stack-card"><div class="eyebrow">${t(a.kind)}</div><strong>${esc(a.name)}</strong><p>${esc(a.version)}${a.ecosystem?' · '+esc(a.ecosystem):''}</p>${a.cpe?`<code>${esc(a.cpe)}</code>`:''}${componentCriticalCount(p,a)}${componentSyncControls(p,a)}</div>`).join('')}</div>`:empty('noStack','noStackSub','stack'));}else content.innerHTML=`<div class="panel">${activityList(allRuns().filter(r=>r.project_id===id))}</div>`;}
function field(name,label,value='',type='text',extra=''){return `<label><span>${t(label)}</span><input type="${type}" name="${name}" value="${esc(value)}" ${extra}></label>`;}
function sourceSettingsHTML(settings) {
  const sources = [
    ['nvd', 'NIST NVD', 'discovery', 'nvdEndpoint'],
    ['cve', 'CVE Program', 'enrichment', 'cveEndpoint'],
    ['osv', 'OSV.dev', 'packageMatching', 'osvEndpoint'],
  ];

  return `<section class="settings-section"><h3>${t('sourceSettings')}</h3><p>${t('sourceSettingsHint')}</p>
    <div class="source-settings-list">${sources.map(([name, label, description, endpoint]) => `<div class="source-settings-row">
      <label class="check-row source-option"><input type="checkbox" name="source_${name}" ${settings.sources[name] ? 'checked' : ''}><span><strong>${label}</strong><small>${t(description)}</small></span></label>
      ${field(name + '_url', endpoint, settings[name + '_url'], 'url', 'required')}
    </div>`).join('')}</div>
  </section>`;
}
function providerOptions(selected){return ['public','openai','claude'].map(v=>`<option value="${v}" ${selected===v?'selected':''}>${t(v)}</option>`).join('');}
function cacheNumber(n){return Number(n||0).toLocaleString(formatLocale());}
function cacheUsageHTML(stats={}){return `<span>${t('cacheEntries')}: <strong>${cacheNumber(stats.entries)}</strong></span><span>${t('cacheSize')}: <strong>${((stats.bytes||0)/1048576).toFixed(2)} MiB</strong></span>`;}
function cacheMetricsHTML(stats={}){const hits=stats.hits||0,misses=stats.misses||0,rate=hits+misses?((hits/(hits+misses))*100).toFixed(1)+'%':'—';return `<div><span>${t('cacheHits')}</span><strong>${cacheNumber(hits)}</strong></div><div><span>${t('cacheMisses')}</span><strong>${cacheNumber(misses)}</strong></div><div><span>${t('cacheHitRate')}</span><strong>${rate}</strong></div><div><span>${t('cacheEvictions')}</span><strong>${cacheNumber(stats.evictions)}</strong></div>`;}
function updateCacheMetrics(stats){const usage=$('#cache-usage'),metrics=$('#cache-metrics');if(usage)usage.innerHTML=cacheUsageHTML(stats);if(metrics)metrics.innerHTML=cacheMetricsHTML(stats);}
const localDatabaseSettings = {
  cve:{title:'cveDBTitle',hint:'cveDBHint',safety:'cveDBSafety',file:'cveDBFile',update:'cveDBUpdate',schedules:['off','hourly','daily']},
  nvd:{title:'nvdDBTitle',hint:'nvdDBHint',safety:'nvdDBSafety',file:'nvdDBFile',update:'nvdDBUpdate',schedules:['off','two_hourly','daily']},
  osv:{title:'osvDBTitle',hint:'osvDBHint',safety:'osvDBSafety',file:'osvDBFile',update:'osvDBUpdate',schedules:['off','hourly','daily']},
  epss:{title:'epssDBTitle',hint:'epssDBHint',safety:'epssDBSafety',file:'epssDBFile',update:'epssDBUpdate',schedules:['off','daily']},
};

function localDatabaseStatusHTML(source, stats, detailed = false) {
  return {cve:cveDatabaseStatusHTML,nvd:nvdDatabaseStatusHTML,osv:osvDatabaseStatusHTML,epss:epssDatabaseStatusHTML}[source](stats, detailed);
}

function localDatabaseSettingsHTML(source, extra = '') {
  const settings = localDatabaseSettings[source], stats = state[source + '_database'] || {};
  const schedule = state.settings[source + '_update_schedule'] || 'daily';

  return `<section class="settings-section database-settings" data-local-database="${source}">
    <div class="database-settings-heading"><h3>${t(settings.title)}</h3><div class="local-database-actions">
      <label class="database-schedule"><span>${t('databaseSchedule')}</span><select name="${source}_update_schedule" title="${esc(t('cveDBSchedule'))}">${settings.schedules.map(value => `<option value="${value}" ${schedule === value ? 'selected' : ''}>${t(value)}</option>`).join('')}</select></label>
      <button type="button" class="button secondary small" data-action="update-${source}-database" aria-label="${esc(t(settings.update))}" ${stats.running ? 'disabled' : ''}>${t(settings.update)}</button>
      <button type="button" class="button secondary small" data-action="rebuild-${source}-database" aria-label="${esc(t('cveDBRebuild') + ': ' + t(settings.title))}" ${stats.running ? 'disabled' : ''}>${t('cveDBRebuild')}</button>
      <button type="button" class="button danger small" data-action="stop-${source}-database" ${stats.running ? '' : 'hidden'}>${t('stop')}</button>
      <button type="button" class="button small database-more-info" data-action="database-info" data-database="${source}" aria-haspopup="dialog" aria-controls="database-info-dialog" aria-label="${esc(t(settings.title) + ': ' + t('databaseMoreInfo'))}">${icon('info')}${t('databaseMoreInfo')}</button>
    </div></div>
    <div class="database-settings-overview" id="${source}-database-status" role="status" aria-live="polite">${localDatabaseStatusHTML(source, stats)}</div>${extra}
  </section>`;
}

function openDatabaseInfo(source) {
  if (!Object.hasOwn(localDatabaseSettings, source)) return;
  const settings = localDatabaseSettings[source], stats = state[source + '_database'] || {};
  const dialog = $('#database-info-dialog');
  dialog.dataset.database = source;
  $('#database-info-title').textContent = t(settings.title);
  $('[data-database-info-close]', dialog).setAttribute('aria-label', t('close'));
  $('#database-info-body').innerHTML = `<p>${t(settings.hint)}</p>
    <div id="database-info-status" role="status" aria-live="polite">${localDatabaseStatusHTML(source, stats, true)}</div>
    <p class="database-safety">${t(settings.safety)}</p><p class="form-note">${t('cveDBSchedule')}</p>`;
  localize(dialog);
  showDialog(dialog);
}

function updateLocalDatabaseDetails(source, stats) {
  const path = $(`[data-catalog-path="${source}"]`);
  const value = stats.path || '—';
  if (path && path.textContent !== value) path.textContent = value;

  const dialog = $('#database-info-dialog');
  if (!dialog.open || dialog.dataset.database !== source) return;
  $('#database-info-status').innerHTML = localDatabaseStatusHTML(source, stats, true);
}

function epssStale(date) {
  const stamp=Date.parse((date||'')+'T00:00:00Z');
  return Number.isFinite(stamp) && Date.now()-stamp>=2*86400000;
}

function epssDatabaseStatusHTML(stats={}, detailed=false) {
  const phase=stats.phase||(stats.initialized?'complete':'idle');
  const summary=[`${t('epssDBRecords')} ${cacheNumber(stats.records)}`,`${t('databaseSize')} ${((stats.bytes||0)/1048576).toFixed(2)} MiB`];
  if(stats.score_date)summary.push(`${t('epssScoreDate')}: ${stats.score_date}`);
  if(detailed && stats.model)summary.push(`${t('epssModel')}: ${stats.model}`);
  if(detailed && validDate(stats.checked_at))summary.push(`${t('cveDBLastCheck')}: ${fmtDate(stats.checked_at)}`);
  const download=stats.running&&stats.phase==='importing'?databaseUpdateProgressHTML('epss',{...stats,phase:'downloading'}):'';
  return `<div class="cve-database-summary">${pill(t('epssDBPhase_'+phase),stats.running?'running':['failed','interrupted'].includes(phase)?'partial':'')}${epssStale(stats.score_date)?pill(t('epssStale'),'review'):''}<p>${esc(summary.join(' · '))}</p>${download}${databaseUpdateProgressHTML('epss',stats)}${stats.error_message?`<p class="form-error">${esc(messageText(stats.error_message))}</p>`:''}</div>`;
}

function updateEPSSDatabaseStatus(stats) {
  const status=$('#epss-database-status');if(!status)return;
  status.innerHTML=epssDatabaseStatusHTML(stats);
  for(const action of ['update','rebuild']){const button=$(`[data-action="${action}-epss-database"]`);if(button)button.disabled=Boolean(stats.running);}
  const stop=$('[data-action="stop-epss-database"]');if(stop)stop.hidden=!stats.running;
  updateLocalDatabaseDetails('epss',stats);
}

function cveDatabaseStatusHTML(stats = {}, detailed = false) {
  const phase = stats.phase || (stats.initialized ? 'complete' : stats.resumable ? 'interrupted' : 'idle');
  const count = stats.initialized ? stats.records : stats.on_demand;
  const details = [
    `${t('cveDBRecords')} ${cacheNumber(count)}`,
    `${t('databaseSize')} ${((stats.bytes || 0) / 1048576).toFixed(2)} MiB`,
  ];
  if (detailed) {
    if (validDate(stats.source_at)) details.push(`${t('sourceDataChecked')} ${fmtDate(stats.source_at)}`);
    if (validDate(stats.checked_at)) details.push(`${t('cveDBLastCheck')} ${fmtDate(stats.checked_at)}`);
    if (phase !== 'importing' && stats.resumable && stats.imported) details.push(t('cveDBImported').replace('{count}', cacheNumber(stats.imported)));
  }

  return `<div class="cve-database-summary">${pill(t('cveDBPhase_' + phase), stats.running ? 'running' : phase === 'failed' || phase === 'interrupted' ? 'partial' : '')}<p>${esc(details.join(' · '))}</p>${databaseUpdateProgressHTML('cve', stats)}${stats.error_message || stats.error ? `<p class="form-error">${esc(messageText(stats.error_message || stats.error))}</p>` : ''}</div>`;
}
function updateCVEDatabaseStatus(stats) {
  const status = $('#cve-database-status');
  if (!status) return;
  status.innerHTML = cveDatabaseStatusHTML(stats);
  const start = $('[data-action="update-cve-database"]');
  const stop = $('[data-action="stop-cve-database"]');
  if (start) start.disabled = Boolean(stats.running);
  const rebuild = $('[data-action="rebuild-cve-database"]');
  if (rebuild) rebuild.disabled = Boolean(stats.running);
  if (stop) stop.hidden = !stats.running;
  updateLocalDatabaseDetails('cve', stats);
}
function cveDatabaseSettingsHTML() {
  return localDatabaseSettingsHTML('cve');
}
function nvdDatabaseStatusHTML(stats = {}, detailed = false) {
  const phase = stats.phase || (stats.initialized ? 'complete' : stats.resumable ? 'interrupted' : 'idle');
  const details = [
    `${t('nvdDBRecords')} ${cacheNumber(stats.records)}`,
    `${t('nvdDBCPEs')} ${cacheNumber(stats.cpes)}`,
    `${t('databaseSize')} ${((stats.bytes || 0) / 1048576).toFixed(2)} MiB`,
  ];
  if (detailed) {
    if (validDate(stats.source_at)) details.push(`${t('sourceDataChecked')} ${fmtDate(stats.source_at)}`);
    if (validDate(stats.cpe_at)) details.push(`${t('nvdDBCPEChecked')} ${fmtDate(stats.cpe_at)}`);
    if (validDate(stats.checked_at)) details.push(`${t('cveDBLastCheck')} ${fmtDate(stats.checked_at)}`);
    if (phase !== 'importing' && stats.imported) details.push(t('queueImportedRecords').replace('{done}', cacheNumber(stats.imported)));
  }

  return `<div class="cve-database-summary">${pill(t('nvdDBPhase_' + phase), stats.running ? 'running' : phase === 'failed' || phase === 'interrupted' ? 'partial' : '')}<p>${esc(details.join(' · '))}</p>${databaseUpdateProgressHTML('nvd', stats)}${stats.error_message || stats.error ? `<p class="form-error">${esc(messageText(stats.error_message || stats.error))}</p>` : ''}</div>`;
}
function updateNVDDatabaseStatus(stats) {
  const status = $('#nvd-database-status');
  if (!status) return;
  status.innerHTML = nvdDatabaseStatusHTML(stats);
  for (const action of ['update', 'rebuild']) {
    const button = $(`[data-action="${action}-nvd-database"]`);
    if (button) button.disabled = Boolean(stats.running);
  }
  const stop = $('[data-action="stop-nvd-database"]');
  if (stop) stop.hidden = !stats.running;
  updateLocalDatabaseDetails('nvd', stats);
}
function nvdDatabaseSettingsHTML() {
  return localDatabaseSettingsHTML('nvd');
}
function suggestedOSVEcosystems() {
  if (state.osv_suggested_ecosystems) return state.osv_suggested_ecosystems;

  return [...new Set((state.projects || []).flatMap(project => (project.assets || []).map(asset => asset.ecosystem?.split(':')[0]).filter(Boolean)))].sort();
}

function osvDatabaseStatusHTML(stats = {}, detailed = false) {
  const phase = stats.phase || (stats.resumable ? 'interrupted' : stats.initialized ? 'complete' : 'idle');
  const details = `${t('osvDBRecords')} ${cacheNumber(stats.records)} · ${t('databaseSize')} ${((stats.bytes || 0) / 1048576).toFixed(2)} MiB`;
  const ecosystems = detailed ? (stats.ecosystems || []).map(item => `<li><strong>${esc(item.ecosystem)}</strong> · ${cacheNumber(item.records)} · ${esc(t('osvDBPhase_' + (item.phase || 'idle')))}${validDate(item.checked_at) ? ` · ${esc(t('sourceDataChecked'))} ${esc(fmtDate(item.checked_at))}` : ''}</li>`).join('') : '';

  return `<div class="cve-database-summary">${pill(t('osvDBPhase_' + phase), stats.running ? 'running' : ['failed','interrupted'].includes(phase) ? 'partial' : '')}<p>${esc(details)}</p>${databaseUpdateProgressHTML('osv', stats)}${ecosystems ? `<ul class="osv-ecosystem-status">${ecosystems}</ul>` : ''}${stats.error_message || stats.error ? `<p class="form-error">${esc(messageText(stats.error_message || stats.error))}</p>` : ''}</div>`;
}

function updateOSVDatabaseStatus(stats) {
  const status = $('#osv-database-status');
  if (!status) return;

  status.innerHTML = osvDatabaseStatusHTML(stats);
  for (const action of ['update','rebuild']) {
    const button = $(`[data-action="${action}-osv-database"]`);
    if (button) button.disabled = Boolean(stats.running);
  }

  const stop = $('[data-action="stop-osv-database"]');
  if (stop) stop.hidden = !stats.running;
  updateLocalDatabaseDetails('osv', stats);
}

function osvDatabaseSettingsHTML() {
  const suggested = suggestedOSVEcosystems();
  const selected = state.settings.osv_ecosystems ?? suggested;
  const options = [...new Set([...(state.osv_ecosystem_options || []), ...suggested, ...selected])].sort();

  return localDatabaseSettingsHTML('osv', `<div class="database-ecosystem-settings">
    <div class="osv-ecosystem-controls">
      <div class="scope-field osv-ecosystem-field"><span id="osv-ecosystems-label">${esc(t('osvDBEcosystems'))}</span>
        <details class="scope-picker" id="osv-ecosystem-picker">
          <summary aria-labelledby="osv-ecosystems-label osv-selection-summary"><span id="osv-selection-summary" data-osv-selection-summary>${esc(t('databaseEcosystemsSelected').replace('{count}', cacheNumber(new Set(selected).size)))}</span></summary>
          <div class="scope-picker-menu" tabindex="0" role="region" aria-label="${esc(t('osvDBEcosystems'))}">
            ${scopeSearchHTML(false, 'osvDBEcosystemSearch', 'osvDBEcosystemSearchEmpty')}
            <div class="scope-group">${options.map(value => `<label class="scope-choice"><input type="checkbox" data-osv-ecosystem value="${esc(value)}" ${selected.includes(value) ? 'checked' : ''}><span>${esc(value)}</span></label>`).join('')}</div>
          </div>
        </details>
      </div>
      <button type="button" class="button secondary small" data-action="suggest-osv-ecosystems">${t('osvDBSuggest')}</button>
    </div>
    <p class="form-note">${t('osvDBSaveFirst')}</p>
  </div>`);
}

function updateOSVEcosystemSelectionSummary() {
  const summary = $('[data-osv-selection-summary]');
  if (summary) summary.textContent = t('databaseEcosystemsSelected').replace('{count}', cacheNumber($$('[data-osv-ecosystem]:checked').length));
}

function cacheSettingsHTML(){
  const stats=state.cache_stats||{},settings=state.settings,locale=formatLocale(),number=n=>Number(n||0).toLocaleString(locale);
  const entries=settings.cache_max_entries||10000,mib=settings.cache_max_mib||512;
  const capacity=t('cacheCapacity').replace('{entries}',number(entries)).replace('{mib}',number(mib));
  return `<section class="api-cache-settings"><h3>${t('cacheSettings')}</h3><p>${t('cacheHint')}</p><p>${t('cacheScopeHint')}</p><div class="form-grid"><label><span>${t('cacheHours')}</span><input name="cache_hours" type="number" min="1" max="168" step="1" required value="${esc(settings.cache_hours||6)}"></label><label><span>${t('cacheMaxEntries')}</span><input name="cache_max_entries" type="number" min="100" max="1000000" step="1" required value="${esc(entries)}"></label><label><span>${t('cacheMaxMiB')}</span><input name="cache_max_mib" type="number" min="16" max="4096" step="1" required value="${esc(mib)}"></label><div class="cache-stats" id="cache-usage">${cacheUsageHTML(stats)}</div></div><div class="cache-metrics" id="cache-metrics">${cacheMetricsHTML(stats)}</div><p class="form-note">${t('cacheStatsHint')}</p><p class="form-note">${esc(capacity)}</p><p class="form-note">${t('cacheLimitsHint')}</p><div class="api-cache-actions"><button type="button" class="button danger small" data-action="clear-api-response-cache">${t('clearAPIResponseCache')}</button></div><p class="form-note">${t('apiCacheClearHint')}</p></section>`;
}
async function clearAPIResponseCache(button) {
  if (button.disabled) return false;
  button.disabled = true;
  try {
    if (!(await confirmAction(t('clearAPIResponseCacheConfirm')))) return false;
    const directory = state.data_directory;
    const workspace = state.version?.split(':', 1)[0];
    const stats = await invoke('ClearAPIResponseCache');
    if (state.data_directory === directory && state.version?.split(':', 1)[0] === workspace) {
      state.cache_stats = stats;
      updateCacheMetrics(stats);
      toast(t('apiResponseCacheCleared'));
    }
    return true;
  } finally {
    button.disabled = false;
  }
}

function advancedSettingsHTML() {
  return `<details class="settings-section advanced-settings" id="advanced-settings"><summary>${t('advancedSettings')}</summary><div class="advanced-settings-content">${cacheSettingsHTML()}</div></details>`;
}

function revealInvalidAdvancedSetting(event) {
  const section = event.target.closest('.advanced-settings');
  if (section) section.open = true;
}

function storagePathsHTML() {
  const paths = state.storage_paths || {};
  const databases = [
    ['databaseFile', paths.database],
    ['infraDatabase', paths.infrastructure],
    ...Object.entries(localDatabaseSettings).map(([source, settings]) => [settings.file, state[source + '_database']?.path, source]),
  ];
  const row = ([label, path, source]) => `<div><dt>${esc(t(label))}</dt><dd><code${source ? ` data-catalog-path="${source}"` : ''}>${esc(path || '—')}</code></dd></div>`;

  return `<dl class="storage-paths database-paths">${databases.map(row).join('')}</dl><dl class="storage-paths storage-key-path">${row(['keyFile', paths.key])}</dl>`;
}
async function browseFolder(input, title, directory = input.value) {
  const chosen = await invoke('ChooseFolder', t(title), directory);
  if (chosen && input.isConnected) {
    input.value = chosen;
    if (input.name === 'local_path') updateRepositoryProfileVisibility(input);
  }
}
function storageDirectoryHTML() {
  const warning = state.storage_warning;
  return `<div class="storage-directory">
    <label for="data-directory"><span>${t('dataDirectory')}</span></label>
    <div class="folder-picker storage-directory-controls">
      <input id="data-directory" value="${esc(state.data_directory||'')}" aria-describedby="data-directory-hint">
      <button type="button" class="button secondary" data-action="browse-data-directory">${t('browseFolder')}</button>
      <button type="button" class="button secondary" data-action="use-data-directory">${t('useDataDirectory')}</button>
      ${state.data_directory !== state.default_data_directory ? `<button type="button" class="button secondary" data-action="reset-data-directory">${t('resetDataDirectory')}</button>` : ''}
    </div>
    <p class="form-note" id="data-directory-hint">${t('dataDirectoryHint')}</p>
    <p class="notice" id="data-directory-status" role="status" ${warning?'':'hidden'}>${warning?esc(t(warning)):''}</p>
  </div>`;
}
async function changeDataDirectory(directory) {
  if (changingDataDirectory) return;
  const form = $('#settings-form');
  if ($('button[type="submit"]', form)?.disabled) return;
  const previousDirectory = state.data_directory;
  changingDataDirectory = true;
  const buttons = $$('button:not(:disabled)', form);
  for (const button of buttons) button.disabled = true;
  const status = $('#data-directory-status');
  status.textContent = t('changingDataDirectory');
  status.hidden = false;
  try {
    await invoke('ChangeDataDirectory', directory);
    await refresh(false);
    if (state.data_directory !== previousDirectory) {
      projectTokenSetup = null;
      projectDeleteDraft = null;
    }
    const storage = $('.storage-directory');
    if (storage && state.data_directory === previousDirectory) storage.outerHTML = storageDirectoryHTML();
    else render();
    toast(t(state.storage_warning || 'dataDirectoryChanged'), Boolean(state.storage_warning));
  } catch (err) {
    status.textContent = formatError(err);
  } finally {
    changingDataDirectory = false;
    for (const button of buttons) button.disabled = false;
  }
}
const scannerLabels = {'composer-lock':'PHP lockfile (local OSV)', govulncheck:'govulncheck', npm:'npm audit', composer:'composer audit', 'pip-audit':'pip-audit', trivy:'Trivy', snyk:'Snyk'};
const trivyInstall = 'https://trivy.dev/docs/latest/getting-started/installation/';
const nodeInstall = 'https://nodejs.org/en/download';
const composerInstall = 'https://getcomposer.org/doc/00-intro.md';
const snykInstall = 'https://docs.snyk.io/developer-tools/snyk-cli/install-the-snyk-cli';
const snykAuth = 'https://docs.snyk.io/developer-tools/snyk-cli/authenticate-to-use-the-cli';
const scannerInstallations = {
  govulncheck: {
    darwin:['scannerGoInstallMac', 'go install golang.org/x/vuln/cmd/govulncheck@latest', 'https://go.dev/doc/tutorial/govulncheck#install-and-run-govulncheck'],
    common:['scannerGoInstall', 'go install golang.org/x/vuln/cmd/govulncheck@latest', 'https://go.dev/doc/tutorial/govulncheck#install-and-run-govulncheck'],
  },
  npm: {
    darwin:['scannerInstallCommand', 'brew install node', 'https://formulae.brew.sh/formula/node'],
    windows:['scannerNodeWindows', '', nodeInstall],
    debian:['scannerInstallCommand', 'sudo apt install nodejs npm', nodeInstall],
    fedora:['scannerInstallCommand', 'sudo dnf install nodejs npm', nodeInstall],
    arch:['scannerInstallCommand', 'sudo pacman -S nodejs npm', nodeInstall],
    alpine:['scannerInstallCommand', 'apk add nodejs npm', nodeInstall],
    common:['scannerInstallGeneric', '', nodeInstall],
  },
  composer: {
    darwin:['scannerInstallCommand', 'brew install composer', 'https://formulae.brew.sh/formula/composer'],
    windows:['scannerComposerWindows', '', composerInstall+'#installation-windows'],
    debian:['scannerInstallCommand', 'sudo apt install composer', composerInstall+'#globally'],
    arch:['scannerInstallCommand', 'sudo pacman -S composer', composerInstall+'#globally'],
    common:['scannerInstallGeneric', '', composerInstall+'#globally'],
  },
  'pip-audit': {
    darwin:['scannerInstallCommand', 'brew install pip-audit', 'https://formulae.brew.sh/formula/pip-audit'],
    common:['scannerPipAuditInstall', 'pipx install pip-audit', 'https://github.com/pypa/pip-audit#installation'],
  },
  trivy: {
    darwin:['scannerInstallCommand', 'brew install trivy', trivyInstall+'#homebrew-official'],
    windows:['scannerTrivyWindows', '', trivyInstall+'#windows-official'],
    debian:['scannerTrivyRepository', 'sudo apt-get install trivy', trivyInstall+'#debianubuntu-official'],
    fedora:['scannerTrivyRepository', 'sudo dnf install trivy', trivyInstall+'#rhelcentos-official'],
    arch:['scannerInstallCommand', 'sudo pacman -S trivy', trivyInstall+'#arch-linux-community'],
    common:['scannerInstallGeneric', '', trivyInstall+'#github-release-official'],
  },
  snyk: {
    darwin:['scannerInstallCommand', 'brew install snyk/tap/snyk', snykInstall+'#package-managers'],
    windows:['scannerSnykWindows', '', snykInstall+'#direct-binary-download'],
    common:['scannerSnykLinux', '', snykInstall+'#direct-binary-download'],
  },
};
const scannerStatusKeys = {ready:'scannerReady',missing:'scannerMissing',permission:'scannerPermission',path:'scannerPath',failed:'scannerFailed',timeout:'scannerTimeout'};
const scannerCheckResults = new Map();

function snykSetupHTML() {
  return `<div class="snyk-setup">
    <p>${t('scannerSnykInstall')} <a href="${snykInstall}" target="_blank" rel="noreferrer">${t('scannerInstallGuide')} ↗</a></p>
    <p>${t('scannerSnykSetup')} <a href="${snykAuth}" target="_blank" rel="noreferrer">${t('scannerSnykTokenGuide')} ↗</a></p>
    <p>${t('scannerSnykProject')}</p>
    <button type="button" class="button secondary small" data-action="focus-snyk-token">${t('scannerSnykGoToToken')}</button>
  </div>`;
}

function scannerDefinitions() {
  const definitions = state?.scanner_definitions || Object.entries(scannerLabels).map(([id,label]) => ({id,label,scope:['trivy','snyk'].includes(id)?'repository':'manifest'}));
  return definitions.map(tool => tool.id === 'composer-lock' ? {...tool,label:t('scannerComposerLock'),native:true} : tool);
}
function scannerLabel(id) {
  return scannerDefinitions().find(tool => tool.id === id)?.label || id;
}
function defaultScannerProfile(project, target) {
  const saved = project.scanner_profiles?.[target];
  return {
    mode:saved?.mode || 'auto', tools:[...(saved?.tools || [])],
    additional_tools:[...(saved ? saved.additional_tools || [] : scannerDefinitions().filter(tool => tool.scope === 'repository' && state?.settings?.scanners?.[tool.id]).map(tool => tool.id))],
    needs_scan:Boolean(saved?.needs_scan),
    ...(saved?.generate_lockfiles ? {generate_lockfiles:true} : {}),
    ...(saved?.ignore_composer_platform ? {ignore_composer_platform:true} : {}),
  };
}
function globalScannerEnabled(id) {
  return Boolean(state?.settings?.scanners?.[id]);
}
function scannerJobKey(tool, target, repository, path) {
  return JSON.stringify([tool, target === 'local' ? 'local' : 'remote', repository || '', path || '']);
}
function newestScannerJobs(jobs, logs = []) {
  const events = new Set(['scanning','scanner_completed','scanner_failed','scanner_interrupted','scanner_blocked','scanner_missing_token','scanner_skipped','scanner_lockfile_started','scanner_lockfile_completed','scanner_lockfile_failed']);
  const recorded = new Map();
  for (const [index, entry] of (logs || []).entries()) {
    if (entry.step_id === 'scanner' && entry.tool && events.has(entry.event)) {
      recorded.set(scannerJobKey(entry.tool, entry.scan_target, entry.scan_repository, entry.scan_path), index + 1);
    }
  }

  return jobs.map((job, index) => ({
    job, index, sequence:Number.isSafeInteger(job.update_sequence) && job.update_sequence > 0 ? job.update_sequence : 0,
    recorded:recorded.get(scannerJobKey(job.tool, job.target, job.repository, job.path)) || 0,
  })).sort((a, b) => b.sequence - a.sequence || b.recorded - a.recorded || b.index - a.index).map(item => item.job);
}
function scannerJobCounts(logs, jobs = []) {
  const seen = new Set(), ambiguous = new Set();
  for (const job of jobs) {
    const key = scannerJobKey(job.tool, job.target, job.repository, job.path);
    if (seen.has(key)) ambiguous.add(key);
    seen.add(key);
  }
  const counts = new Map();
  for (const entry of logs || []) {
    if (entry.step_id === 'scanner' && entry.event === 'scanner_completed' && entry.tool && Number.isSafeInteger(entry.findings) && entry.findings >= 0) {
      const key = scannerJobKey(entry.tool, entry.scan_target, entry.scan_repository, entry.scan_path);
      if (!ambiguous.has(key)) counts.set(key, entry.findings);
    }
  }
  return counts;
}
function scannerJobFindings(job, recorded) {
  if (job.status !== 'complete') return null;
  if (Number.isSafeInteger(job.findings) && job.findings >= 0) return job.findings;
  return recorded.get(scannerJobKey(job.tool, job.target, job.repository, job.path)) ?? null;
}
function scannerJobHTML(jobs, logs = []) {
  const ordered = newestScannerJobs(jobs, logs), counts = scannerJobCounts(logs, jobs);
  return `<div class="scanner-job-list" tabindex="0"><table><thead><tr><th>${t('scannerRepository')}</th><th>${t('scannerTool')}</th><th>${t('scannerProjectFolder')}</th><th>${t('scannerJobStatus')}</th><th class="scanner-job-findings" title="${esc(t('scannerJobFindingsHint'))}">${t('scannerJobFindings')}</th><th>${t('scannerReason')}</th></tr></thead><tbody>${ordered.map(job => {
    const count = scannerJobFindings(job, counts);
    const reason = [job.reason ? t('scannerReason_' + job.reason) : '', job.generated_lockfile && job.reason !== 'generated_lockfile' ? t('scannerGeneratedLockfile') : '', job.ignored_composer_platform ? t('noticeIgnoredComposerPlatform') : ''].filter(Boolean).join(' · ');
    return `<tr><td>${esc(job.repository || (job.target === 'local' ? t('scanTarget_local') : ''))}</td><td>${esc(scannerLabel(job.tool))}</td><td><code>${esc(job.path || '.')}</code></td><td>${esc(t('scannerJob_' + job.status))}</td><td class="scanner-job-findings" ${count === null ? `title="${esc(t('scannerJobFindingsUnavailable'))}"` : ''}>${count === null ? '—' : formatResultNumber(count)}</td><td>${esc(reason)}</td></tr>`;
  }).join('')}</tbody></table></div><p class="form-note">${t('scannerJobFindingsHint')}</p>`;
}

function githubScannerProfile(profile, registered = true) {
  if (!profile || !profile.mode || profile.mode === 'auto') {
    return {mode:registered?'disabled':'custom', tools:[], additional_tools:[], selection_required:registered};
  }
  return {...profile, additional_tools:[]};
}
function repositoryProfileFor(project, repository) {
  const draft = project?.repository_scanners?.find(input => !input.local && input.repository?.trim() === repository.trim());
  if (draft) return githubScannerProfile(draft.profile);
  const target = state?.scan_repositories?.[project?.id]?.find(target => target.url === repository.trim());
  return target ? githubScannerProfile(project?.scanner_profiles?.[target.key]) : githubScannerProfile(null, false);
}
function localRepositoryProfileFor(project) {
  const draft = project?.repository_scanners?.find(input => input.local);
  return draft ? {...draft.profile} : defaultScannerProfile(project || {}, 'local');
}
function scannerModeHint(mode, local) {
  return t(!local && mode === 'custom' ? 'scannerGitHubCustomHint' : !local && mode === 'disabled' ? 'scannerGitHubDisabledHint' : 'scannerModeHint_' + mode);
}
function projectScannerProfileHTML(profile, local = false) {
  if (!local) profile = githubScannerProfile(profile);
  const modes = local ? ['auto','custom','disabled'] : ['custom','disabled'];
  // Draft modes can come from DOM values, so only known modes may select hint keys.
  const requestedMode = profile.mode ?? 'auto';
  const mode = modes.includes(requestedMode) ? requestedMode : 'disabled';

  const definitions = scannerDefinitions();
  const enabledTools = definitions.filter(tool => globalScannerEnabled(tool.id));
  const languageTools = enabledTools.filter(tool => tool.scope !== 'repository');
  const repositoryTools = enabledTools.filter(tool => tool.scope === 'repository');
  const preservedTools = (profile.tools || []).filter(id => !globalScannerEnabled(id));
  const preservedAdditionalTools = (profile.additional_tools || []).filter(id => !globalScannerEnabled(id));
  const lockfileAvailable = enabledTools.some(tool => ['npm','composer'].includes(tool.id) && (mode === 'auto' && local || mode === 'custom' && profile.tools?.includes(tool.id)));
  const choice = (tool, additional) => {
    const enabled = globalScannerEnabled(tool.id);
    const checked = (additional ? profile.additional_tools || [] : profile.tools || []).includes(tool.id);
    const hint = !enabled ? t('scannerGloballyDisabled') : tool.detect?.join(', ') || t(tool.scope === 'repository' ? 'scannerRepositoryWide' : 'scannerAutomaticDetection');
    return `<label class="check-row scanner-profile-tool ${enabled?'':'scanner-tool-disabled'}" title="${esc(hint)}"><input type="checkbox" data-project-scanner-tool="${esc(tool.id)}" data-profile-additional="${additional}" ${checked?'checked':''} ${enabled?'':'disabled'}><span>${esc(tool.label)}</span></label>`;
  };
  return `<div class="repository-scanner-profile" data-repository-profile data-scanner-location="${local?'local':'github'}">
    <div class="scanner-profile-header"><strong>${t('repositoryScannerProfile')}</strong><div class="scanner-profile-options"><button type="button" class="button secondary small" data-action="lockfile-options" data-profile-lockfile-options aria-haspopup="dialog" aria-controls="lockfile-options-dialog" title="${esc(t('scannerGenerateLockfiles') + ': ' + t(profile.generate_lockfiles ? 'enabled' : 'disabled'))}" ${lockfileAvailable ? '' : 'hidden'}>${icon('settings')}${esc(t('scannerLockfileOptions'))}</button><label class="scanner-profile-mode"><span>${t('scannerMode')}</span><select data-project-scanner-mode>${modes.map(value => `<option value="${value}" ${mode === value?'selected':''}>${t('scannerMode_' + value)}</option>`).join('')}</select></label></div></div>
    <p class="scanner-profile-hint" data-profile-mode-hint>${esc(scannerModeHint(mode, local))}</p>
    <div class="scanner-profile-tools" data-profile-custom ${mode === 'custom'?'':'hidden'}>${enabledTools.length ? enabledTools.map(tool => choice(tool, false)).join('') : `<p class="form-note">${t('scannerCustomNoTools')}</p>`}</div>
    ${preservedTools.map(id => `<input type="hidden" data-profile-preserved-tool="${esc(id)}" data-profile-additional="false">`).join('')}
    ${preservedAdditionalTools.map(id => `<input type="hidden" data-profile-preserved-tool="${esc(id)}" data-profile-additional="true">`).join('')}
    ${local && languageTools.length ? `<details class="scanner-detection-rules" data-profile-auto ${mode === 'auto'?'':'hidden'}><summary>${t('scannerAutomaticRules')}</summary><ul class="scanner-auto-tools">${languageTools.map(tool => {
      const hint = tool.detect?.join(', ') || t('scannerAutomaticDetection');
      return `<li class="scanner-auto-tool" tabindex="0" title="${esc(hint)}" aria-label="${esc(tool.label + ' · ' + hint)}">${esc(tool.label)}</li>`;
    }).join('')}</ul></details>` : ''}
    ${local && repositoryTools.length ? `<div data-profile-extras ${mode === 'auto'?'':'hidden'}><h4>${t('scannerAdditionalTools')}</h4><div class="scanner-profile-tools">${repositoryTools.map(tool => choice(tool, true)).join('')}</div></div>` : ''}
    ${local && !enabledTools.length ? `<p class="form-note" data-profile-auto ${mode === 'auto'?'':'hidden'}>${t('scannerCustomNoTools')}</p>` : ''}
    <input type="checkbox" data-project-generate-lockfiles ${profile.generate_lockfiles ? 'checked' : ''} hidden>
    <input type="checkbox" data-project-ignore-composer-platform ${profile.ignore_composer_platform ? 'checked' : ''} hidden>
    ${profile.selection_required ? `<p class="scanner-profile-migration" role="status">${t('scannerGitHubAutomaticRemoved')}</p>` : ''}
    ${profile.needs_scan && mode !== 'disabled' ? `<p class="scanner-policy-notice">${t('scannerProfileNeedsScan')}</p>` : ''}
  </div>`;
}

function projectUsesLockfileTools(card) {
  return projectUsesScannerTools(card, ['npm','composer']);
}

function projectUsesScannerTools(card, tools) {
  const mode = $('[data-project-scanner-mode]', card).value;
  if (mode === 'disabled') return false;

  if (mode === 'auto' && card.dataset.scannerLocation === 'local') {
    return tools.some(globalScannerEnabled);
  }
  return mode === 'custom' && $$('[data-project-scanner-tool]:checked', card)
    .some(input => tools.includes(input.dataset.projectScannerTool) && globalScannerEnabled(input.dataset.projectScannerTool));
}

function updateProjectLockfileOptions(card) {
  const button = $('[data-profile-lockfile-options]', card);
  if (!button) return;

  button.hidden = !projectUsesLockfileTools(card);
  const enabled = $('[data-project-generate-lockfiles]', card)?.checked;
  button.title = t('scannerGenerateLockfiles') + ': ' + t(enabled ? 'enabled' : 'disabled');
}

function openLockfileOptions(card) {
  const dialog = $('#lockfile-options-dialog');
  if (!card || card.isConnected === false || dialog.open || !projectUsesLockfileTools(card)) return false;

  lockfileOptionsContext = {card, hash:location.hash};
  $('#lockfile-options-enabled').checked = Boolean($('[data-project-generate-lockfiles]', card)?.checked);
  $('#lockfile-ignore-composer-platform').checked = Boolean($('[data-project-ignore-composer-platform]', card)?.checked);
  updateComposerPlatformOption();
  localize(dialog);
  $('[data-lockfile-options-close]', dialog).setAttribute('aria-label', t('close'));
  showDialog(dialog);
  return true;
}

function applyLockfileOptions(event) {
  event.preventDefault();
  const dialog = $('#lockfile-options-dialog');
  const context = lockfileOptionsContext;
  if (context && context.hash === location.hash && context.card.isConnected !== false && projectUsesLockfileTools(context.card)) {
    $('[data-project-generate-lockfiles]', context.card).checked = $('#lockfile-options-enabled').checked;
    const ignorePlatform = $('[data-project-ignore-composer-platform]', context.card);
    if (ignorePlatform) ignorePlatform.checked = $('#lockfile-options-enabled').checked && $('#lockfile-ignore-composer-platform').checked;
    updateProjectLockfileOptions(context.card);
  }
  lockfileOptionsContext = null;
  dialog.close();
}

function updateComposerPlatformOption() {
  const available = lockfileOptionsContext && projectUsesScannerTools(lockfileOptionsContext.card, ['composer']);
  $('#lockfile-composer-platform-options').hidden = !available;
  $('#lockfile-ignore-composer-platform').disabled = !available || !$('#lockfile-options-enabled').checked;
}

function changeProjectScannerTool(input) {
  const card = input.closest('[data-repository-profile]');
  updateProjectLockfileOptions(card);
  if (input.checked && ['npm','composer'].includes(input.dataset.projectScannerTool)) openLockfileOptions(card);
}

function readProjectScannerProfile(card) {
  const selected = additional => {
    const checked = $$('[data-project-scanner-tool]:checked', card)
      .filter(input => input.dataset.profileAdditional === String(additional)).map(input => input.dataset.projectScannerTool);
    const preserved = $$('[data-profile-preserved-tool]', card)
      .filter(input => input.dataset.profilePreservedTool && input.dataset.profileAdditional === String(additional)).map(input => input.dataset.profilePreservedTool);
    return [...new Set([...checked, ...preserved])];
  };
  const generate = Boolean($('[data-project-generate-lockfiles]', card)?.checked);
  return {mode:$('[data-project-scanner-mode]', card).value, tools:selected(false), additional_tools:selected(true), ...(generate ? {generate_lockfiles:true} : {}), ...(generate && $('[data-project-ignore-composer-platform]', card)?.checked ? {ignore_composer_platform:true} : {})};
}
function changeProjectScannerMode(select) {
  const card = select.closest('[data-repository-profile]');
  const local = card.dataset.scannerLocation === 'local';
  $('[data-profile-custom]', card).hidden = select.value !== 'custom';
  const automatic = $('[data-profile-auto]', card), extras = $('[data-profile-extras]', card);
  if (automatic) automatic.hidden = select.value !== 'auto';
  if (extras) extras.hidden = select.value !== 'auto';
  updateProjectLockfileOptions(card);
  $('[data-profile-mode-hint]', card).textContent = scannerModeHint(select.value, local);
}
function updateRepositoryProfileVisibility(input) {
  if (input.matches('[data-repository-url]')) {
    $('[data-repository-profile]', input.closest('.project-repository')).hidden = !input.value.trim();
  } else if (input.name === 'local_path') {
    const panel = $('[data-local-scanner-profile]', input.closest('form'));
    if (panel) panel.hidden = !input.value.trim();
  }
}

function projectNeedsCodeScan(project) {
  return Object.values(project.scanner_profiles || {}).some(profile => profile.mode !== 'disabled' && profile.needs_scan);
}
function assessmentNoticesHTML(key, title, notices) {
  if (!notices.length) return '';
  const count = t(notices.length === 1 ? 'noticeCountOne' : 'noticeCount').replace('{count}', formatResultNumber(notices.length));

  return `<details class="assessment-notices" data-notice-group="${esc(key)}" ${expandedNoticeGroups.has(key) ? 'open' : ''}>
    <summary>${icon('info')}<span class="assessment-notices-title">${esc(t(title))}</span><span class="assessment-notice-count">${esc(count)}</span><span class="assessment-notices-chevron" aria-hidden="true"></span></summary>
    <ul class="assessment-notice-list">${notices.map(notice => `<li class="assessment-notice-item"><strong>${esc(t(notice.title))}</strong><p>${esc(notice.message)}</p></li>`).join('')}</ul>
  </details>`;
}

function scannerRunNotices(run) {
  const notices = [];
  if (!run?.scanner_jobs?.length) return notices;
  if (run.scanner_jobs.some(job => job.generated_lockfile)) notices.push({title:'noticeGeneratedLockfile', message:t('scannerGeneratedLockfileWarning')});
  if (run.scanner_jobs.some(job => job.ignored_composer_platform)) notices.push({title:'noticeIgnoredComposerPlatform', message:t('scannerIgnoredComposerPlatformWarning')});
  if (canDismissWorkflow(run) && !run.scanners_completed) notices.push({title:'noticeNoScannerCompleted', message:t('scannerNoWork')});
  if (run.retained_scanner_findings) notices.push({title:'noticeRetainedFindings', message:t('scannerRetained').replace('{count}', formatResultNumber(run.retained_scanner_findings))});

  return notices;
}

function projectAssessmentNotices(project) {
  const latestRun = project.runs?.[0], fullRun = latestFullRun(project);
  const notices = [], incomplete = run => run && ['partial','failed','interrupted','stopped'].includes(run.status);
  if (projectNeedsCodeScan(project)) notices.push({title:'noticeScannerSettings', message:t('scannerProfileNeedsScan')});
  if (incomplete(fullRun)) notices.push({title:'noticeIncompleteAssessment', message:t('incomplete')});
  if (scopedAssessment(latestRun || {}) && incomplete(latestRun)) {
    const codeScan = latestRun.mode === 'code';
    notices.push({title:codeScan ? 'noticeIncompleteCodeScan' : 'noticeIncompleteScopedAssessment', message:t(codeScan ? 'codeScanIncomplete' : 'scopedSyncIncomplete')});
  }
  if (projectNeedsAssessment(project)) notices.push({title:'noticeInventoryChanged', message:t('techStackResyncHint')});
  else if (project.assessed_revision && project.assessed_revision !== project.revision) notices.push({title:'noticeInventoryChanged', message:t('inventoryChanged')});
  notices.push(...scannerRunNotices(latestRun));

  return assessmentNoticesHTML(`project:${project.id}:${project.revision}:${latestRun?.id || ''}`, 'assessmentNotices', notices);
}

function scannerRunSummary(run) {
  return assessmentNoticesHTML(`run:${run.id}`, 'scannerNotices', scannerRunNotices(run));
}

function scannerSettingsHTML(names) {
  return scannerDefinitions().map(({id:name,label}) => {
    const key = esc(name), id = 'scanner-status-' + key;
    return `<div class="scanner-option">
      <div class="scanner-option-heading">
        <label class="check-row"><input type="checkbox" name="scanner_${key}" ${names[name]?'checked':''} data-scanner-check="${key}" aria-describedby="${id}"><span><strong>${esc(label)}</strong></span></label>
        <div class="scanner-option-actions">
          <button type="button" class="button secondary small scanner-recheck" id="scanner-recheck-${key}" data-action="check-scanner" data-scanner="${key}" ${names[name]?'':'hidden'}>${t('scannerCheckAgain')}</button>
          <button type="button" class="button small scanner-more-info" data-action="scanner-info" data-scanner="${key}" aria-haspopup="dialog" aria-controls="scanner-info-dialog" aria-label="${esc(label + ': ' + t('scannerMoreInfo'))}">${icon('info')}${t('scannerMoreInfo')}</button>
        </div>
      </div>
      <div class="scanner-check" id="${id}" aria-live="polite" hidden></div>
    </div>`;
  }).join('');
}
function scannerGuidanceHTML(name, result) {
  const {platform,status} = result;
  let guidance = '';
  if (status === 'permission') {
    guidance = `<p>${t(platform === 'windows' ? 'scannerPermissionsWindows' : 'scannerPermissionsUnix')}</p>`;
    if (platform === 'darwin') guidance += `<p>${t('scannerPermissionsDarwin')}</p><a href="https://support.apple.com/en-us/102445" target="_blank" rel="noreferrer">${t('scannerPermissionGuide')} ↗</a>`;
    if (platform === 'windows') guidance += `<a href="https://learn.microsoft.com/windows/security/identity-protection/access-control/access-control" target="_blank" rel="noreferrer">${t('scannerPermissionGuide')} ↗</a>`;
  } else if (platform && status !== 'ready') {
    const installs = scannerInstallations[name];
    const [hint,command,url] = installs ? installs[platform] || installs.common : ['scannerFutureInstall', '', safeURL(scannerDefinitions().find(tool => tool.id === name)?.docs_url)];
    const pathHint = {darwin:'scannerPathDarwin',windows:'scannerPathWindows'}[platform] || 'scannerPathLinux';
    guidance = `<p>${t(hint)}</p>${command?`<code class="scanner-command">${esc(command)}</code>`:''}<p>${t(pathHint)}</p><a href="${url}" target="_blank" rel="noreferrer">${t('scannerInstallGuide')} ↗</a>`;
  }
  return guidance;
}
function scannerResultHTML(name, result) {
  const status = result.status;
  const statusKey = name === 'composer-lock' && status === 'ready' ? 'scannerComposerLockReady' : name === 'composer-lock' && status === 'database' ? 'scannerComposerLockNeedsData' : status === 'checking' ? 'scannerChecking' : scannerStatusKeys[status] || 'scannerFailed';
  return `<p class="scanner-status ${status === 'ready' ? 'ready' : status === 'checking' ? '' : 'warning'}">${t(statusKey)}</p>`;
}
function scannerInfoHTML(name, result) {
  if (name === 'composer-lock') {
    return `${result ? scannerResultHTML(name, result) : ''}<p>${esc(t('scannerComposerLockHint'))}</p><p>${esc(t('scannerComposerLockSetup'))}</p><button type="button" class="button secondary small" data-action="configure-packagist">${esc(t('scannerComposerLockConfigure'))}</button>`;
  }
  let details = `<p>${t('scannerCheckFirst')}</p>`;
  if (result) {
    details = scannerResultHTML(name, result);
    if (name === 'snyk' && result.status === 'ready') details += `<p>${t('scannerSnykReady')}</p>`;
    if (result.path) details += `<code class="scanner-path">${esc(result.path)}</code>`;
    if (result.message || result.detail) details += `<p>${esc(messageText(result.message || result.detail))}</p>`;
    if (result.status !== 'checking') details += scannerGuidanceHTML(name, result);
  }
  return details + (name === 'snyk' ? snykSetupHTML() : '');
}
function updateScannerInfo(name) {
  const dialog = $('#scanner-info-dialog');
  if (dialog.open && dialog.dataset.scanner === name) $('#scanner-info-body').innerHTML = scannerInfoHTML(name, scannerCheckResults.get(name));
}
function openScannerInfo(name) {
  if (!scannerDefinitions().some(tool => tool.id === name)) return;
  const dialog = $('#scanner-info-dialog');
  dialog.dataset.scanner = name;
  $('#scanner-info-title').textContent = t('scannerInfoTitle').replace('{tool}', scannerLabel(name));
  $('[data-scanner-info-close]', dialog).setAttribute('aria-label', t('close'));
  $('#scanner-info-body').innerHTML = scannerInfoHTML(name, scannerCheckResults.get(name));
  localize(dialog);
  showDialog(dialog);
}

function openPackagistConfiguration() {
  $('#scanner-info-dialog').close();
  const picker = $('#osv-ecosystem-picker');
  if (!picker) return;
  picker.scrollIntoView({block:'center'});
  picker.open = true;
  const search = $('[data-scope-search]', picker);
  search.value = 'Packagist';
  filterScopeChoices(search);
  search.focus({preventScroll:true});
}
async function checkScanner(input) {
  const name = input.dataset.scannerCheck;
  const panel = $('#scanner-status-' + name);
  if (!panel) return;
  const request = String(Number(panel.dataset.request || 0) + 1);
  panel.dataset.request = request;
  panel.hidden = !input.checked;
  const recheck = $('#scanner-recheck-' + name);
  recheck.hidden = !input.checked;
  recheck.disabled = input.checked;
  if (!input.checked) {
    scannerCheckResults.delete(name);
    panel.textContent = '';
    updateScannerInfo(name);
    return;
  }
  scannerCheckResults.set(name, {status:'checking'});
  panel.textContent = t('scannerChecking');
  updateScannerInfo(name);
  let result;
  try {
    result = await invoke('CheckScanner', name);
  } catch {
    result = {status:'failed'};
  }
  if (panel.isConnected && panel.dataset.request === request) {
    scannerCheckResults.set(name, result);
    panel.innerHTML = scannerResultHTML(name, result);
    recheck.disabled = false;
    updateScannerInfo(name);
  }
}
const credentialLabels = {nvd:'NVD API key', openai:'OpenAI API key', claude:'Claude API key', snyk:'snykTokenLabel', github:'githubTokenLabel'};
const credentialDots = '••••••';
const credentialPreviewRequests = new WeakMap();

function credentialToggleLabel(name, visible) {
  return t(visible ? 'hideCredential' : 'showCredential') + ' · ' + t(credentialLabels[name]);
}

function setCredentialVisibility(field, visible) {
  field.classList.remove('credential-preview-selected');
  const button = $('[data-credential-toggle]', field);
  const label = credentialToggleLabel(button.dataset.credentialToggle, visible);
  button.setAttribute('aria-label', label);
  button.setAttribute('aria-pressed', String(visible));
  button.title = label;
  button.innerHTML = icon(visible ? 'eyeOff' : 'eye');
  if (!visible) {
    credentialPreviewRequests.delete(button);
    $('[data-credential-input]', field).type = 'password';
    const preview = $('.credential-preview', field);
    preview.classList.remove('credential-preview-inline');
    preview.textContent = '';
  }
}

async function toggleCredential(button) {
  const form = button.closest('form');
  if ($('button[type="submit"]', form).disabled) return;
  const field = button.closest('.credential-field');
  const input = $('[data-credential-input]', field);
  const name = button.dataset.credentialToggle;
  const visible = button.getAttribute('aria-pressed') !== 'true';
  const hasSavedKey = input.dataset.credentialSaved === 'true' && !clearing.has(name);
  input.placeholder = !visible && hasSavedKey ? credentialDots : '';
  setCredentialVisibility(field, visible);
  if (!visible) return;

  if (input.value) {
    input.type = 'text';
    return;
  }
  if (clearing.has(name)) {
    $('.credential-preview', field).textContent = t('noSavedCredential');
    return;
  }

  const request = invoke('SavedCredentialPreview', name);
  credentialPreviewRequests.set(button, request);
  const isCurrent = () => button.isConnected && credentialPreviewRequests.get(button) === request && !input.value;
  try {
    const masked = await request;
    if (isCurrent()) {
      input.dataset.credentialSaved = String(Boolean(masked));
      const preview = $('.credential-preview', field);
      preview.classList.toggle('credential-preview-inline', Boolean(masked));
      preview.textContent = masked || t('noSavedCredential');
    }
  } catch {
    if (isCurrent()) {
      setCredentialVisibility(field, false);
      input.placeholder = hasSavedKey ? credentialDots : '';
      toast(t('credentialPreviewError'), true);
    }
  } finally {
    if (credentialPreviewRequests.get(button) === request) credentialPreviewRequests.delete(button);
  }
}

function clearCredential(button) {
  const field = button.closest('.credential-field');
  clearing.add(button.dataset.clearToken);
  const input = $('[data-credential-input]', field);
  input.value = '';
  input.placeholder = '';
  setCredentialVisibility(field, false);
  button.textContent = t('removeKey');
}

function handleCredentialKeydown(event) {
  const control = event.target.closest('[data-credential-input], [data-credential-toggle]');
  if (!control || event.isComposing || changingDataDirectory) return false;
  const field = control.closest('.credential-field');
  const input = $('[data-credential-input]', field);
  if (input.value || $('button[type="submit"]', input.form).disabled) return false;

  const selectAll = (event.metaKey || event.ctrlKey) && !event.altKey && !event.shiftKey && event.key.toLowerCase() === 'a';
  if (selectAll && (input.placeholder || $('.credential-preview-inline', field))) {
    event.preventDefault();
    input.focus();
    field.classList.add('credential-preview-selected');
    return true;
  }
  if (!field.classList.contains('credential-preview-selected') || ['Alt', 'Control', 'Meta', 'Shift'].includes(event.key)) return false;

  field.classList.remove('credential-preview-selected');
  if (event.key !== 'Backspace' && event.key !== 'Delete') return false;
  event.preventDefault();
  clearCredential($('[data-clear-token]', field));
  return true;
}

function credentialSettingsHTML() {
  const back = projectTokenSetup && location.hash === githubTokenSettingsHash
    ? `<button type="button" class="button secondary small github-token-return" data-action="return-to-project-form">${t('returnToProjectForm')}</button>`
    : '';
  const fields = Object.entries(credentialLabels).map(([name, label]) => {
    const id = 'credential-' + name;
    const toggleLabel = esc(credentialToggleLabel(name, false));
    const saved = Boolean(state.saved_token_status?.[name]);
    const hint = name === 'snyk' ? `<p class="credential-hint" id="${id}-hint">${t('snykTokenHint')}</p>` : '';
    return `<div class="credential-field">
      <label for="${id}" class="token-label">${t(label)}<span class="token-configured">${t(state.token_status[name]?'configured':'notConfigured')}</span></label>
      <div class="credential-input">
        <input type="password" name="token_${name}" id="${id}" data-credential-input data-credential-saved="${saved}" placeholder="${saved ? credentialDots : ''}" autocomplete="new-password" spellcheck="false" autocapitalize="off"${hint ? ` aria-describedby="${id}-hint"` : ''}>
        <output class="credential-preview" id="${id}-preview"></output>
        <button type="button" class="icon-button credential-eye" data-action="toggle-credential" data-credential-toggle="${name}" aria-label="${toggleLabel}" title="${toggleLabel}" aria-controls="${id} ${id}-preview" aria-pressed="false">${icon('eye')}</button>
      </div>
      <button class="clear-token" type="button" data-clear-token="${name}">${t('clear')}</button>
      ${hint}
    </div>`;
  }).join('');
  return `<section class="settings-section"><h3>${t('tokens')}</h3><p>${t('tokensHint')}</p><div class="form-grid">${fields}</div>${back}</section>`;
}

function renderSettings(){const s=state.settings;clearing=new Set();scannerCheckResults.clear();$('#main').innerHTML=heading(t('settings'),t('settingsSub'))+`<form id="settings-form" class="settings-layout panel"><section class="settings-section"><h3>${t('general')}</h3><div class="form-grid"><label><span>${t('uiLanguage')}</span><select name="language">${languageOptions()}</select></label></div></section>${sourceSettingsHTML(s)}${cveDatabaseSettingsHTML()}${nvdDatabaseSettingsHTML()}${osvDatabaseSettingsHTML()}${localDatabaseSettingsHTML('epss')}${credentialSettingsHTML()}<section class="settings-section"><h3>${t('aiSettings')}</h3><p>${t('aiSettingsHint')}</p><div class="form-grid"><label><span>${t('defaultProvider')}</span><select name="ai_provider">${providerOptions(s.ai_provider)}</select></label><div></div>${field('openai_model','openaiModel',s.openai_model,'text','placeholder="e.g. a model ID enabled for your API account"')}${field('claude_model','claudeModel',s.claude_model,'text','placeholder="e.g. a model ID enabled for your API account"')}</div></section><section class="settings-section"><h3>${t('scannerSettings')}</h3><p>${t('scannerSettingsHint')}</p><div class="form-grid scanner-settings-grid">${scannerSettingsHTML(s.scanners)}</div></section><section class="settings-section"><h3>${esc(t('fileDatabases'))}</h3><p class="storage-note">${t('storageNote')}</p>${storageDirectoryHTML()}${storagePathsHTML()}</section>${advancedSettingsHTML()}<div class="settings-actions"><button class="button primary" type="submit">${t('saveSettings')}</button><span class="form-error" id="settings-error"></span></div></form>`;$('#settings-form').addEventListener('submit',saveSettings);$('#settings-form').addEventListener('invalid',revealInvalidAdvancedSetting,true);$$('[data-scanner-check]:checked').forEach(checkScanner);}
function render(){if(pendingPageRender)return;const currentRoute=route();if(!(currentRoute[0]==='infrastructure'&&(currentRoute[1]==='new'||currentRoute[2]==='edit')))releaseCloudEditor();cancelFindingSearch();renderNav();const [page,id,view]=route();if(location.hash===newProjectHash)renderProjectEditor();else if(page==='infrastructure')renderInfrastructure();else if(page==='projects')$('#main').innerHTML=heading(t('projects'),t('projectsSub'),button('addProject','new-project',true,'plus'))+`<div class="panel"><div class="panel-head"><h2>${t('yourProjects')} <span class="muted">(${state.projects.length})</span></h2></div>${projectList(state.projects, true)}</div>`;else if(page==='vulnerabilities'){$('#main').innerHTML=heading(t('vulnerabilities'),t('vulnsSub'),state.projects.length?syncAllControls(true):'')+filtersHTML(true)+`<div class="panel" id="finding-results">${findingsTable()}</div>`;bindFilters();}else if(page==='activity')$('#main').innerHTML=heading(t('activity'),t('activitySub'))+`<div class="panel">${activityList()}</div>`;else if(page==='settings')renderSettings();else if(page==='project'){if(view==='edit')renderProjectEditor(id);else if(view==='delete')renderProjectDeletion(id);else renderProject(id);}else renderOverview();mountActiveSyncs();}
function componentFields(a={},removable=true){const el=document.createElement('div');el.className='asset-field';el.dataset.id=a.id||'';el.innerHTML=`<div class="asset-top"><label><span>${t('category')}</span><select data-field="kind">${['language','database','container','docker','webserver','ai','library','other'].map(k=>`<option value="${k}" ${(a.kind||'library')===k?'selected':''}>${t(k)}</option>`).join('')}</select></label><label><span>${t('name')}</span><input data-field="name" value="${esc(a.name)}" required placeholder="org.apache.logging.log4j:log4j-core" maxlength="300"></label><label><span>${t('version')}</span><input data-field="version" value="${esc(a.version)}" required placeholder="2.14.1" maxlength="100"></label>${removable?`<button type="button" class="icon-button asset-remove" aria-label="${t('removeComponent')}">×</button>`:''}</div><div class="asset-bottom"><label><span>${t('ecosystem')}</span><select data-field="ecosystem"><option value="">—</option>${['Go','npm','PyPI','Maven','Packagist','crates.io','RubyGems','NuGet','Hex','Pub','Debian','Alpine','GIT'].map(e=>`<option ${a.ecosystem===e?'selected':''}>${e}</option>`).join('')}</select></label><label><span>${t('cpeLabel')}</span><input data-field="cpe" value="${esc(a.cpe)}" placeholder="cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"></label></div>`;return el;}
function openComponent(id){const p=state.projects.find(p=>p.id===id);if(!p||p.syncing)return false;componentDraft={...p,assets:p.assets.map(a=>({...a}))};$('#component-form').reset();$('#component-error').textContent='';$('#component-project').textContent=t('componentProject').replace('{project}',p.name);const fields=$('#component-fields');fields.innerHTML='';const el=componentFields({},false);fields.append(el);localize($('#component-dialog'));showDialog($('#component-dialog'));el.querySelector('[data-field="name"]').focus();return true;}
async function saveComponent(e){e.preventDefault();if(!componentDraft)return;const submit=$('#save-component');submit.disabled=true;const p=componentDraft,asset={};$$('[data-field]',$('#component-fields')).forEach(input=>asset[input.dataset.field]=input.value.trim());const body={};for(const key of ['name','description','repository','repository_urls','local_path','schedule','scan_code','revision'])body[key]=p[key];body.assets=[...p.assets,asset];try{await invoke('UpdateProject',p.id,body);$('#component-dialog').close();componentDraft=null;await refresh(false);projectTab='techStack';render();toast(t('saved'));}catch(err){$('#component-error').textContent=formatError(err);}finally{submit.disabled=false;}}
const projectTextFields = ['name', 'description', 'local_path', 'schedule'];

function repositoryField(url = '', profile = githubScannerProfile(null, false)) {
  const row = document.createElement('div');
  row.className = 'project-repository';
  row.innerHTML = `<input type="url" data-repository-url value="${esc(url)}" aria-label="${esc(t('repository'))}" placeholder="https://github.com/your-org/project"><button type="button" class="icon-button" data-action="remove-repository" aria-label="${esc(t('removeRepositoryURL'))}">×</button>${projectScannerProfileHTML(profile)}`;
  const card = $('[data-repository-profile]', row);
  if (card) card.hidden = !url.trim();
  return row;
}

function projectFormValues(form, trim = false) {
  const value = input => trim ? input.value.trim() : input.value;
  const body = {scan_code: form.elements.scan_code.checked};
  for (const key of projectTextFields) body[key] = value(form.elements[key]);
  for (const key of ['criticality','environment']) {
    if (form.elements[key]) body[key] = value(form.elements[key]);
  }
  const repositoryInputs = $$('[data-repository-url]', form);
  const repositories = repositoryInputs.map(value);
  body.repository_urls = trim ? repositories.filter(Boolean) : repositories;
  if (form.dataset.scannerProfiles === 'true') {
    body.repository_scanners = repositoryInputs.filter(input => input.value.trim()).map(input => ({
      repository:value(input), profile:readProjectScannerProfile($('[data-repository-profile]', input.closest('.project-repository'))),
    }));
    if (body.local_path.trim()) {
      body.repository_scanners.push({local:true, profile:readProjectScannerProfile($('[data-repository-profile]', $('[data-local-scanner-profile]', form)))});
    }
  }
  body.assets = $$('.asset-field', form).map(row => {
    const asset = {id: row.dataset.id};
    for (const field of $$('[data-field]', row)) asset[field.dataset.field] = value(field);
    return asset;
  });
  return body;
}

function mountProjectForm(container, project) {
  const form = $('#project-form-template').content.firstElementChild.cloneNode(true);
  form.dataset.language = lang;
  form.dataset.scannerProfiles = 'true';
  if (project?.id) {
    form.dataset.projectId = project.id;
    form.dataset.revision = project.revision;
    for (const warning of $$('[data-project-removal-warning]', form)) warning.hidden = false;
  }
  form.elements.schedule.innerHTML = ['off', 'hourly', 'daily', 'weekly'].map(key => `<option value="${key}">${t(key)}</option>`).join('');
  for (const key of projectTextFields) form.elements[key].value = project?.[key] ?? (key === 'schedule' ? 'off' : '');
  for (const key of ['criticality','environment']) {
    if (form.elements[key]) form.elements[key].innerHTML = projectContextOptions(key,project?.[key] ?? (key === 'criticality' && !project?.id ? 'normal' : ''));
  }
  form.elements.scan_code.checked = !!project?.scan_code;
  const repositories = projectRepositories(project);
  const list = $('[data-project-repositories]', form);
  for (const url of repositories.length ? repositories : ['']) list.append(repositoryField(url, repositoryProfileFor(project, url)));
  const localProfile = $('[data-local-scanner-profile]', form);
  localProfile.innerHTML = projectScannerProfileHTML(localRepositoryProfileFor(project), true);
  localProfile.hidden = !form.elements.local_path.value.trim();
  const assets = $('[data-project-assets]', form);
  for (const asset of project?.assets ?? [{}]) assets.append(componentFields(asset));
  form.addEventListener('submit', saveProject);
  container.replaceChildren(form);
  localize(form);
}

function openNewProject() {
  newProjectReturnHash = location.hash || '#overview';
  location.hash = newProjectHash;
}

function renderProjectEditor(id) {
  const project = id ? state.projects.find(project => project.id === id) : undefined;
  if (id && !project) {
    location.hash = 'projects';
    return;
  }
  const previous = $('#project-editor form');
  const sameForm = previous?.dataset && previous.dataset.projectId === id;
  if (sameForm && (previous.dataset.language === lang || $('button[type="submit"]', previous).disabled)) return;

  const returningDraft = projectDeleteDraft && projectDeleteDraft.id === id ? projectDeleteDraft :
    projectTokenSetup?.returnHash === location.hash ? projectTokenSetup.draft : null;
  const draft = sameForm
    ? {...project, ...projectFormValues(previous), revision: previous.dataset.revision}
    : returningDraft ?? project;
  const remove = project
    ? `<button type="button" class="button danger delete-project-button" data-action="delete-project" data-id="${esc(id)}">${t('deleteProject')}</button>`
    : '';
  $('#main').innerHTML = heading(t(project ? 'editProject' : 'newProject'), '', remove) + '<div id="project-editor" class="panel project-editor"></div>';
  mountProjectForm($('#project-editor'), draft);
  projectDeleteDraft = null;
}

function openProjectDeletion(id) {
  if (!state.projects.some(project => project.id === id)) return;
  const editor = $('#project-editor form');
  if (editor?.dataset?.projectId === id) {
    if ($('button[type="submit"]', editor).disabled) return;
    projectDeleteDraft = {...projectFormValues(editor), id, revision:editor.dataset.revision};
  }
  location.hash = 'project/' + id + '/delete';
}

function updateProjectDeletionForm(form, project) {
  $('[data-delete-project-busy]', form).hidden = !project.syncing;
  $('[data-delete-project-submit]', form).disabled = project.syncing || form.dataset.pending === 'true' ||
    !form.elements.confirmation.value || form.elements.confirmation.value !== project.name;
}

function renderProjectDeletion(id) {
  const project = state.projects.find(project => project.id === id);
  if (!project) {
    location.hash = 'projects';
    return;
  }
  const previous = $('#delete-project-form');
  if (previous?.dataset?.projectId === id && previous.dataset.projectName === project.name &&
      previous.dataset.language === lang) {
    updateProjectDeletionForm(previous, project);
    return;
  }

  $('#main').innerHTML = heading(t('deleteProject')) + `<form id="delete-project-form" class="panel project-delete-form" data-project-id="${esc(id)}" data-project-name="${esc(project.name)}" data-language="${esc(lang)}">
    <p class="notice project-delete-notice">${t('deleteProjectNotice')}</p>
    <p id="delete-project-name" class="project-delete-name"><strong>${esc(project.name)}</strong></p>
    <label for="delete-project-confirmation"><span>${t('deleteProjectTypeName')}</span></label>
    <input id="delete-project-confirmation" name="confirmation" required aria-describedby="delete-project-name" autocomplete="off" autocapitalize="off" spellcheck="false">
    <p class="form-error" role="status" data-delete-project-busy hidden>${t('deleteProjectBusy')}</p>
    <p class="form-error" role="alert" data-delete-project-error></p>
    <div class="project-form-actions">
      <button type="button" class="button secondary" data-action="cancel-project-deletion">${t('cancel')}</button>
      <button type="submit" class="button danger delete-project-button" data-delete-project-submit disabled>${t('deleteProject')}</button>
    </div>
  </form>`;
  const form = $('#delete-project-form');
  const input = form.elements.confirmation;
  input.addEventListener('input', () => {
    $('[data-delete-project-error]', form).textContent = '';
    updateProjectDeletionForm(form, state.projects.find(p => p.id === id) ?? project);
  });
  form.addEventListener('submit', deleteProject);
  updateProjectDeletionForm(form, project);
  input.focus({preventScroll:true});
}

async function deleteProject(event) {
  event.preventDefault();
  const form = event.target, id = form.dataset.projectId, hash = location.hash;
  const directory = state.data_directory;
  const project = state.projects.find(project => project.id === id);
  const input = form.elements.confirmation;
  const confirmation = input.value;
  if (!project || project.syncing || form.dataset.pending === 'true' || !confirmation || confirmation !== project.name) return;

  const cancel = $('[data-action="cancel-project-deletion"]', form);
  const error = $('[data-delete-project-error]', form);
  form.dataset.pending = 'true';
  input.disabled = cancel.disabled = true;
  error.textContent = '';
  updateProjectDeletionForm(form, project);
  try {
    await invoke('DeleteProject', id, confirmation);
  } catch (err) {
    error.textContent = formatError(err);
    form.dataset.pending = 'false';
    input.disabled = cancel.disabled = false;
    updateProjectDeletionForm(form, state.projects.find(p => p.id === id) ?? project);
    return;
  }

  if (state.data_directory === directory) {
    if (projectDeleteDraft?.id === id) projectDeleteDraft = null;
    state = {...state, projects:state.projects.filter(project => project.id !== id)};
    if (location.hash === hash) location.hash = 'projects';
    else renderNav();
  }
  toast(t('deleted'));
}

function configureGitHubToken(form) {
  if ($('button[type="submit"]', form).disabled) return;
  const {projectId, revision} = form.dataset;
  projectTokenSetup = {
    returnHash: location.hash,
    draft: {...projectFormValues(form), id: projectId, revision},
  };
  location.hash = githubTokenSettingsHash;
}

function cancelProject(form) {
  const {projectId} = form.dataset;
  location.hash = projectId ? 'project/' + projectId : newProjectReturnHash || 'projects';
}

async function saveProject(e) {
  e.preventDefault();
  const form = e.target;
  const submit = $('button[type="submit"]', form);
  if (submit.disabled) return;
  const error = $('[data-project-error]', form);
  const {projectId, revision} = form.dataset;
  const body = projectFormValues(form, true);
  const hash = location.hash;
  if (projectId) body.revision = Number(revision);
  error.textContent = '';
  submit.disabled = true;
  try {
    const project = projectId ? await invoke('UpdateProject', projectId, body) : await invoke('CreateProject', body);
    await refresh(false);
    if (location.hash === hash && form.isConnected) {
      projectTab = 'techStack';
      location.hash = 'project/' + project.id;
    } else {
      render();
    }
    toast(t(projectNeedsAssessment(project) ? 'projectSavedResyncNeeded' : projectNeedsCodeScan(project) ? 'projectSavedScanNeeded' : 'saved'));
  } catch (err) {
    error.textContent = formatError(err);
  } finally {
    submit.disabled = false;
  }
}
async function saveSettings(e) {
  e.preventDefault();
  if (changingDataDirectory) return;
  const form = e.target, submit = $('button[type="submit"]', form);
  const tokenSetup = location.hash === githubTokenSettingsHash ? projectTokenSetup : null;
  submit.disabled = true;
  const body = {...state.settings, sources:{}, scanners:{}, tokens:{}, clear_tokens:[...clearing]};
  for (const key of ['language','nvd_url','cve_url','osv_url','ai_provider','openai_model','claude_model']) body[key] = form.elements[key].value.trim();
  if (form.elements.osv_update_schedule) {
    body.osv_update_schedule = form.elements.osv_update_schedule.value;
    body.osv_ecosystems = $$('[data-osv-ecosystem]:checked', form).map(input => input.value);
  }

  if (form.elements.epss_update_schedule) body.epss_update_schedule=form.elements.epss_update_schedule.value;
  if (form.elements.nvd_update_schedule) body.nvd_update_schedule = form.elements.nvd_update_schedule.value;
  if (form.elements.cve_update_schedule) body.cve_update_schedule = form.elements.cve_update_schedule.value;
  for (const key of ['cache_hours','cache_max_entries','cache_max_mib']) body[key] = Number(form.elements[key].value);
  for (const key of ['nvd','cve','osv']) body.sources[key] = form.elements['source_'+key].checked;
  for (const {id} of scannerDefinitions()) body.scanners[id] = form.elements['scanner_'+id].checked;
  for (const key of Object.keys(credentialLabels)) body.tokens[key] = form.elements['token_'+key].value.trim();
  for (const field of $$('.credential-field', form)) setCredentialVisibility(field, false);
  try {
    await invoke('SaveSettings', body);
    for (const key of Object.keys(credentialLabels)) form.elements['token_'+key].value = '';
    await refresh();
    if (body.tokens.github && tokenSetup && projectTokenSetup === tokenSetup && location.hash === githubTokenSettingsHash) {
      location.hash = tokenSetup.returnHash;
    }
    toast(t('saved'));
  } catch (err) {
    const error = $('#settings-error');
    if (error) error.textContent = formatError(err);
    else toast(formatError(err), true);
  } finally {
    submit.disabled = false;
  }
}
async function scanProjectCode(id) {
  const project = state.projects.find(project => project.id === id);
  if (!project?.scan_code || (!project.local_path && !projectRepositories(project).length)) {
    throw new Error(t('codeScanProjectSetup'));
  }
  if (!Object.values(state.settings.scanners || {}).some(Boolean)) {
    throw new Error(t('codeScanConfigurationSetup'));
  }
  await invoke('ScanCode', id);
  await refresh();
  toast(t('codeScanStarted'));
}
async function syncProject(id, selection = '', mode = 'auto', severity = '') {
  const project = state?.projects?.find(project => project.id === id);
  const options = {};
  let repositories = false;
  let components = false;
  if (Array.isArray(selection)) {
    if (!selection.length) throw new Error(t('assessmentChooseItems'));
    const available = assessmentOptions(project);
    const selected = [...new Set(selection)].map(key => available.find(option => option.key === key));
    if (selected.some(option => !option)) throw new Error(t('assessmentSelectionChanged'));
    options.asset_ids = selected.filter(option => !option.target).map(option => option.key);
    options.scan_targets = selected.filter(option => option.target).map(option => option.target);
    repositories = options.scan_targets.length > 0;
    components = options.asset_ids.length > 0;
  } else if (selection) {
    const repository = project && scanLocations(project).find(location => location.key === selection);
    if (repository) options.scan_target = repository.target;
    else options.asset_id = selection;
    repositories = Boolean(repository);
    components = !repository;
  }
  if (!repositories && mode !== 'auto') options.mode = mode;
  if (severity) options.severity = severity;

  await invoke('Sync', id, options);
  await refresh();

  const run = state?.projects?.find(project => project.id === id)?.runs?.[0];
  toast(t(run && queuedWorkflow(run) ? 'syncQueued' : repositories && !components ? 'codeScanStarted' : 'syncStarted'));
}

async function sample(){const p=await invoke('CreateProject',{name:'Sample · Java service',description:t('sampleDescription'),repository:'',local_path:'',scan_code:false,schedule:'off',assets:[{id:'',kind:'library',name:'org.apache.logging.log4j:log4j-core',version:'2.14.1',ecosystem:'Maven',cpe:'cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*'}]});await refresh(false);location.hash='project/'+p.id;projectTab='techStack';render();toast(t('sampleAdded'));}
let epssDetailRequest=0;
let priorityPreviewRequest=0;

function priorityPreviewPlaceholderHTML(kind, project, finding) {
  if (!epssFindingIDs(finding).length) return '';
  return `<section class="priority-preview" data-priority-preview><details><summary>${esc(t('priorityPreviewTitle'))}</summary><p class="form-note">${esc(t('priorityPreviewIntro'))}</p><button type="button" class="button secondary small" data-action="priority-preview" data-preview-kind="${esc(kind)}" data-preview-project="${esc(project)}" data-preview-finding="${esc(finding.id)}" data-preview-asset="${esc(finding.asset_id || '')}">${esc(t('priorityPreviewCalculate'))}</button><p data-preview-status role="status"></p></details></section>`;
}

function priorityPreviewRange(result) {
  if (!Number.isInteger(result?.lower) || !Number.isInteger(result?.upper)) return t(result?.status === 'review' ? 'priorityPreviewReview' : 'priorityPreviewUnrated');
  return result.lower === result.upper ? `${result.lower} / 100` : `${result.lower}–${result.upper} / 100`;
}

function priorityPreviewHTML(report) {
  if (report?.policy !== 'priority-3' || !Array.isArray(report.results)) throw new Error(t('error_priority_preview_storage'));
  const selected = report.results[report.selected];
  const results = selected ? [selected,...report.results.filter(result=>result !== selected)] : report.results;
  const cards = results.slice(0,64).map(result => {
    const rows = (result.components || []).map(component => {
      let value = t('riskUnknown');
      if (component.known) {
        value = component.code === 'epss' ? Number.isFinite(result.epss?.probability) ? result.epss.probability.toLocaleString(formatLocale(),{style:'percent',maximumFractionDigits:3}) : t('riskUnknown')
          : component.code === 'criticality' || component.code === 'environment' ? projectContextLabel(component.code,component.value)
          : component.code === 'severity' ? t(['NONE','INFORMATIONAL'].includes(component.value.toUpperCase()) ? 'priorityPreviewInformational' : severityKey(component.value.toUpperCase())) : t('priorityPreviewExposure_' + component.value);
      }
      const points = component.known ? component.lower : `${component.lower}–${component.upper}`;
      const provenance = [component.source, validDate(component.as_of) ? fmtDate(component.as_of) : '', component.code === 'epss' ? result.epss?.model : ''].filter(Boolean).join(' · ');
      return `<tr><th scope="row">${esc(t('priorityPreviewComponent_' + component.code))}</th><td>${esc(value)}${provenance ? `<small>${esc(provenance)}</small>` : ''}</td><td>${esc(points)}</td></tr>`;
    }).join('');
    return `<article class="priority-preview-card"><div class="priority-preview-result"><code>${esc(result.cve)}</code><strong>${esc(priorityPreviewRange(result))}</strong>${result.band && !report.revalidation ? pill(result.band) : pill(t(result.status === 'review' ? 'priorityPreviewReview' : result.status === 'unrated' ? 'priorityPreviewUnrated' : 'priorityPreviewProvisional'),'review')}</div><div class="priority-preview-table"><table><thead><tr><th>${esc(t('priorityPreviewInput'))}</th><th>${esc(t('priorityPreviewEvidence'))}</th><th>${esc(t('priorityPreviewPoints'))}</th></tr></thead><tbody>${rows}</tbody></table></div></article>`;
  }).join('');
  const previous = report.previous ? `<p class="form-note">${esc(t('priorityPreviewPrevious'))}: ${esc(report.previous.cve)} · ${esc(priorityPreviewRange(report.previous))} · ${esc(fmtDate(report.previous.evaluated_at))}</p>` : '';
  return `<details open><summary>${esc(t('priorityPreviewTitle'))}${selected ? ` · ${esc(selected.cve)} · ${esc(priorityPreviewRange(selected))}` : ''}</summary><p class="form-note">${esc(t('priorityPreviewIntro'))}</p>${report.revalidation ? `<p class="priority-preview-revalidation">${esc(t('priorityPreviewRevalidate'))}</p>` : ''}${report.review_reason ? `<p class="form-note">${esc(t('priorityPreviewReason_' + report.review_reason))}</p>` : ''}${cards}<p class="form-note">${esc(report.policy)} · ${esc(report.profile)} · ${esc(fmtDate(report.evaluated_at))}</p>${previous}<details class="priority-preview-help"><summary>${esc(t('scannerMoreInfo'))}</summary><p class="form-note">${esc(t('priorityPreviewPolicyHint'))}</p><p class="form-note">${esc(t('priorityPreviewEvidenceHint'))}</p></details></details>`;
}

async function calculatePriorityPreview(button) {
  const panel = button.closest('[data-priority-preview]');
  if (!panel || button.disabled) return;
  const request = ++priorityPreviewRequest;
  const workspace = state?.data_directory, hash = location.hash;
  const current = () => request === priorityPreviewRequest && workspace === state?.data_directory && hash === location.hash && panel.isConnected !== false && $('#detail-dialog')?.open !== false;
  button.disabled = true;
  $('[data-preview-status]',panel).textContent = t('priorityPreviewCalculating');
  try {
    const report = await invoke('PreviewPriority',button.dataset.previewKind,button.dataset.previewProject,button.dataset.previewFinding,button.dataset.previewAsset || '');
    if (current()) panel.innerHTML = priorityPreviewHTML(report) + priorityExposureEditorHTML(report,button.dataset);
  } catch (error) {
    if (current()) $('[data-preview-status]',panel).innerHTML = `<span class="form-error" role="alert">${esc(formatError(error))}</span>`;
  } finally {button.disabled = false;}
}

function priorityPreviewAttributes(context) {
  return ['Kind','Project','Finding','Asset','Binding'].map(key=>`data-preview-${key.toLowerCase()}="${esc(context['preview'+key] || '')}"`).join(' ');
}

function priorityExposureEditorHTML(report, context) {
  const attrs=priorityPreviewAttributes({...context,previewBinding:report.target_binding});
  const links=(report.exposure_links || []).map(link=>`<li><code>${esc(link.cve)}</code><span>${esc(t('priorityExposureStatus_'+link.status))}${link.level ? ` · ${esc(t('priorityPreviewExposure_'+link.level))}` : ''} · ${esc(link.project_name || link.project)}${link.resource ? ` · ${esc(link.resource)}` : ''} · ${esc(fmtDate(link.observed_at || link.confirmed_at))}</span><button type="button" class="text-link" data-action="priority-exposure-remove" ${attrs} data-link-cve="${esc(link.cve)}">${esc(t('priorityExposureRemove'))}</button></li>`).join('');
  return `<details class="priority-exposure-editor"><summary>${esc(t('priorityExposureTitle'))}</summary><p class="form-note">${esc(t('priorityExposureHint'))}</p>${links ? `<ul class="priority-exposure-links">${links}</ul>` : ''}<button type="button" class="button secondary small" data-action="priority-exposure-options" ${attrs}>${esc(t('priorityExposureChoose'))}</button><div data-exposure-picker data-cves="${esc(JSON.stringify(report.results.map(result=>result.cve)))}"></div><p data-preview-status role="status"></p></details>`;
}

function priorityExposureRequest(button) {
  const panel=button.closest('[data-priority-preview]');
  if (!panel || button.disabled) return null;
  const sequence=++priorityPreviewRequest, workspace=state?.data_directory, hash=location.hash;
  button.disabled=true;
  return {panel,current:()=>sequence===priorityPreviewRequest && workspace===state?.data_directory && hash===location.hash && panel.isConnected!==false && $('#detail-dialog')?.open!==false};
}

async function loadPriorityExposureOptions(button) {
  const request=priorityExposureRequest(button);
  if (!request) return;
  const {panel,current}=request;
  const status=$('[data-preview-status]',panel);
  status.textContent=t('priorityExposureLoading');
  try {
    const options=await invoke('PriorityExposureOptions');
    if (!current()) return;
    const picker=$('[data-exposure-picker]',panel);
    const cves=JSON.parse(picker.dataset.cves);
    if (!options.length) {status.textContent=t('priorityExposureEmpty');return;}
    picker._exposureOptions=options;
    picker.innerHTML=`<label>${esc(t('priorityExposureCVE'))}<select data-exposure-cve>${cves.map(cve=>`<option>${esc(cve)}</option>`).join('')}</select></label><label>${esc(t('search'))}<input type="search" data-exposure-search placeholder="${esc(t('priorityExposureSearch'))}"></label><label>${esc(t('priorityExposureObservation'))}<select data-exposure-source size="5"></select></label><label class="priority-exposure-confirm"><input type="checkbox" data-exposure-confirm>${esc(t('priorityExposureConfirm'))}</label><button type="button" class="button secondary small" data-action="priority-exposure-save" ${priorityPreviewAttributes(button.dataset)} disabled>${esc(t('priorityExposureSave'))}</button>`;
    const select=$('[data-exposure-source]',picker), search=$('[data-exposure-search]',picker), confirm=$('[data-exposure-confirm]',picker), save=$('[data-action="priority-exposure-save"]',picker);
    const update=()=>{save.disabled=!confirm.checked || select.value==='';};
    const filter=()=>{
      const previous=select.value, query=search.value.trim().toLocaleLowerCase();
      select.innerHTML=`<option value="">${esc(t('priorityExposureSelect'))}</option>`+options.map((option,index)=>({option,index,text:`${option.project_name} · ${option.resource} · ${t('priorityPreviewExposure_'+option.level)} · ${fmtDate(option.checked_at)}`})).filter(row=>row.text.toLocaleLowerCase().includes(query)).map(row=>`<option value="${row.index}">${esc(row.text)}</option>`).join('');
      select.value=previous || '';
      if (select.selectedIndex<0) select.value='';
      update();
    };
    search.addEventListener('input',filter);select.addEventListener('change',update);confirm.addEventListener('change',update);filter();
    status.textContent=t('priorityExposureLimit');
  } catch(error) {if(current()) status.innerHTML=`<span class="form-error" role="alert">${esc(formatError(error))}</span>`;}
  finally {button.disabled=false;}
}

async function changePriorityExposure(button, remove=false) {
  const panel=button.closest('[data-priority-preview]');
  if (!panel || button.disabled) return;
  let link={cve:button.dataset.linkCve}, confirmed=false;
  if (!remove) {
    const picker=button.closest('[data-exposure-picker]');
    const index=$('[data-exposure-source]',picker).value;
    const option=index!=='' ? picker._exposureOptions?.[Number(index)] : null;
    confirmed=$('[data-exposure-confirm]',picker).checked;
    if (!option || !confirmed) return;
    link={cve:$('[data-exposure-cve]',picker).value,project:option.project,finding:option.finding,scope:option.scope};
  }
  const request=priorityExposureRequest(button);
  if (!request) return;
  const {current}=request;
  const status=$('[data-preview-status]',panel);
  status.textContent=t('priorityPreviewCalculating');
  try {
    const data=button.dataset;
    const report=await invoke('LinkPriorityExposure',data.previewKind,data.previewProject,data.previewFinding,data.previewAsset || '',data.previewBinding || '',link,confirmed);
    if(current()) panel.innerHTML=priorityPreviewHTML(report)+priorityExposureEditorHTML(report,data);
  } catch(error) {if(current()) status.innerHTML=`<span class="form-error" role="alert">${esc(formatError(error))}</span>`;}
  finally {button.disabled=false;}
}

function projectContextLabel(kind, value) {
  if (!value) return t('riskNotSet');
  const known = kind === 'criticality' ? ['low','normal','high','critical'] : ['development','staging','production'];
  return known.includes(value) ? t('projectContext_' + value) : value;
}

function projectContextOptions(kind, selected = '') {
  const values = kind === 'criticality' ? ['','low','normal','high','critical'] : ['','development','staging','production'];
  if (selected && !values.includes(selected)) values.push(selected);
  return values.map(value => `<option value="${esc(value)}" ${value === selected ? 'selected' : ''}>${esc(projectContextLabel(kind,value))}</option>`).join('');
}

function projectContextFieldsHTML(project) {
  return `<div class="form-grid span-2 project-context-fields">${['criticality','environment'].map(kind => `<label><span>${esc(t(kind === 'criticality' ? 'projectCriticality' : 'projectEnvironment'))}</span><select name="${kind}">${projectContextOptions(kind,project?.[kind] ?? (kind === 'criticality' && !project?.id ? 'normal' : ''))}</select></label>`).join('')}</div>`;
}

function riskExposure(finding, infrastructure) {
  if (!infrastructure) return 'unknown';
  if (finding?.rule === 'firewall') {
    if (finding.verification?.status === 'confirmed') return 'firewall_confirmed';
    if (finding.verification?.status === 'not_present') return 'not_present';
  }
  const evidence = finding?.exposure_evidence;
  if (!evidence?.peer_public) return 'unknown';
  if (evidence.source === 'firewall' && evidence.reachability === 'firewall_allowed') return 'firewall_observed';
  if (evidence.source === 'vpc_flow' && evidence.reachability === 'tcp_handshake_reported') return 'connection_observed';
  if (evidence.source === 'http_lb' && evidence.reachability === 'http_response') return 'request_observed';
  return 'unknown';
}

function riskContextHTML(project, finding, infrastructure = false) {
  const verified = infrastructure && validDate(finding?.verification?.checked_at);
  const stamp = infrastructure ? verified ? finding.verification.checked_at : finding?.last_seen : project?.data_checked_at;
  const valid = validDate(stamp) && new Date(stamp).getTime() <= Date.now() + 300000;
  const age = valid ? Date.now() - new Date(stamp).getTime() : null;
  const freshness = age === null ? 'unknown' : age >= 7 * 86400000 ? 'older' : 'recent';
  const needsAssessment = infrastructure ? project?.needs_assessment : project?.assets?.some(asset => asset.id === finding?.asset_id && asset.needs_assessment);
  const field = (key, value, note = '') => `<div><dt>${esc(t(key))}</dt><dd>${esc(value)}</dd>${note ? `<small>${esc(note)}</small>` : ''}</div>`;
  const evidenceLabel = infrastructure ? verified ? 'riskLastVerified' : 'riskLastObserved' : 'riskProjectDataChecked';
  return `<section class="risk-context" aria-label="${esc(t('riskContext'))}"><h3>${esc(t('riskContext'))}</h3><dl class="risk-context-grid">${field('projectCriticality',projectContextLabel('criticality',project?.criticality))}${field('projectEnvironment',projectContextLabel('environment',project?.environment))}${field('riskExposure',t('riskExposure_' + riskExposure(finding,infrastructure)))}${field(evidenceLabel,valid ? fmtDate(stamp) : t('riskUnknown'),t(needsAssessment ? 'riskNeedsAssessment' : 'riskFreshness_' + freshness))}</dl><details><summary>${esc(t('scannerMoreInfo'))}</summary><p class="form-note">${esc(t('riskContextHint'))}</p></details></section>`;
}

function epssFindingIDs(finding) {
  return [...new Set([finding.id,finding.artifact?.advisory,...(finding.aliases||[])].filter(value=>typeof value==='string'&&/^CVE-[0-9]{4}-[0-9]{4,19}$/.test(value)))].slice(0,64);
}
function epssPlaceholderHTML(finding) {
  return epssFindingIDs(finding).length?`<section class="detail-section" id="epss-finding" aria-live="polite"><h3>${esc(t('epssTitle'))}</h3><p class="form-note">${esc(t('epssLoading'))}</p></section>`:'';
}
function epssFindingsHTML(view,ids) {
  const probability=value=>value===0?'0%':value<0.0001?'<0.01%':value.toLocaleString(formatLocale(),{style:'percent',maximumFractionDigits:2});
  const rows=ids.map(id=>{
    const record=(view.records||[]).find(record=>record.cve===id);
    if(!record || !Number.isFinite(record.probability)||record.probability<0||record.probability>1||!Number.isFinite(record.percentile)||record.percentile<0||record.percentile>1)return `<p class="form-note"><code>${esc(id)}</code> · ${esc(t('epssUnavailable'))}</p>`;
    return `<article class="epss-result"><div class="detail-tags"><code>${esc(id)}</code>${epssStale(record.score_date)?pill(t('epssStale'),'review'):''}</div><dl class="epss-metrics"><div><dt>${esc(t('epssProbability'))}</dt><dd>${esc(probability(record.probability))}</dd></div><div><dt>${esc(t('epssPercentile'))}</dt><dd>${esc((record.percentile*100).toLocaleString(formatLocale(),{maximumFractionDigits:2}))}</dd></div><div><dt>${esc(t('epssScoreDate'))}</dt><dd>${esc(record.score_date)}</dd></div></dl><small>${esc(record.source)} · ${esc(record.model)}</small></article>`;
  }).join('');
  return `<h3>${esc(t('epssTitle'))}</h3>${rows}${!view.initialized?`<button type="button" class="button secondary small" data-action="configure-epss">${esc(t('epssConfigure'))}</button>`:''}<details class="epss-help"><summary>${esc(t('scannerMoreInfo'))}</summary><p class="form-note">${esc(t('epssFindingHint'))} <a href="https://www.first.org/epss/" target="_blank" rel="noreferrer">FIRST EPSS ↗</a></p></details>`;
}
async function loadEPSSForFinding(finding) {
  const ids=epssFindingIDs(finding),request=++epssDetailRequest;
  if(!ids.length)return;
  const workspace=state?.data_directory||'',hash=location.hash;
  const current=()=>request===epssDetailRequest&&workspace===(state?.data_directory||'')&&hash===location.hash&&$('#detail-dialog')?.open!==false&&$('#epss-finding');
  try {const view=await invoke('EPSSForCVEs',ids);if(current())$('#epss-finding').innerHTML=epssFindingsHTML(view,ids);}
  catch(error){if(current())$('#epss-finding').innerHTML=`<h3>${esc(t('epssTitle'))}</h3><p class="form-error" role="alert">${esc(formatError(error))}</p>`;}
}

// Render source assessments separately; the infrastructure score is priority
// and must never be passed here as a legacy CVSS score.
function cvssProvenanceHTML(assessments, legacyScore) {
  const entries = Array.isArray(assessments) ? assessments.filter(item => item && typeof item === 'object') : [];
  const unavailable = t('cvssUnavailable');
  const field = (label,value) => `<div><dt>${esc(t(label))}</dt><dd>${esc(value === undefined || value === null || value === '' ? unavailable : value)}</dd></div>`;
  const stamp = value => value && Number.isFinite(new Date(value).getTime()) ? new Date(value).toISOString() : unavailable;
  const cards = entries.map(item => {
    const score = typeof item.score === 'number' && Number.isFinite(item.score) && item.score >= 0 && item.score <= 10 ? item.score : unavailable;
    const occurrence = item.timestamp_scope === 'occurrence';
    const metrics = Object.entries(item.metrics || {}).map(([name,value]) => `<li><code>${esc(name)}: ${esc(value)}</code></li>`).join('');
    return `<article class="cvss-assessment"><h4>${esc(item.provider || unavailable)} · ${esc(t('cvssVersion'))} ${esc(item.version || unavailable)}</h4><dl class="storage-paths cvss-fields">${field(item.score_type === 'base' ? 'cvssBaseScore' : 'cvssReportedScore',score)}${field('cvssReportedSeverity',item.severity)}${field('cvssAdvisory',item.advisory)}${field('cvssSource',item.source)}${field('cvssSourceType',item.source_type)}${item.source_modified ? field('cvssSourceModified',stamp(item.source_modified)) : ''}${field('cvssVector',item.vector)}${field(occurrence ? 'cvssPublishedOccurrence' : 'cvssPublishedAdvisory',stamp(item.published))}${field(occurrence ? 'cvssModifiedOccurrence' : 'cvssModifiedAdvisory',stamp(item.modified))}${item.scope ? field('cvssScope',item.scope) : ''}${item.scenario ? field('cvssScenario',item.scenario) : ''}</dl>${metrics ? `<details class="cvss-metrics"><summary>${esc(t('cvssMetrics'))}</summary><ul>${metrics}</ul></details>` : ''}</article>`;
  }).join('');
  const legacy = !entries.length && Number.isFinite(legacyScore) && legacyScore > 0 ? `<p>${esc(t('cvssLegacyScore'))}: ${esc(legacyScore)}. ${esc(t('cvssLegacyHint'))}</p>` : '';
  return `<details class="detail-section cvss-provenance"><summary>${esc(t('cvssProvenance'))}${entries.length ? ` (${entries.length})` : ''}</summary><p class="form-note">${esc(t('cvssProvenanceHint'))}</p>${cards || `<p class="form-note">${esc(t('cvssNoProvenance'))}</p>${legacy}`}</details>`;
}

function showFinding(id,asset,project){
  const p = state.projects.find(p => p.id === project);
  const finding = p?.findings?.find(f => f.id === id && f.asset_id === asset);
  if (!finding) return;
  const f = {...finding, project_id:p.id, project_name:p.name};
  currentFinding=f;$('#detail-body').innerHTML=`<div class="detail-tags">${pill(t(severityKey(f.severity)),severityKey(f.severity))}${pill(f.id)}${pill(t(f.match),f.match==='review'?'review':'')}</div><h2 class="detail-title">${esc(f.title||f.id)}</h2><p class="subtitle">${esc(f.component)} ${esc(findingVersionLabel(f))} · ${esc(f.project_name)} · ${esc(f.sources.join(' + '))}</p>${f.generated_lockfile?`<div class="notice">${esc(t('scannerGeneratedLockfileWarning'))}</div>`:''}${f.match==='review'?`<div class="notice">${t('reviewWarning')}</div>`:f.match==='cpe'?`<div class="notice info">${t('cpeWarning')}</div>`:''}<p class="detail-description">${esc(f.description)}</p>${riskContextHTML(p,f)}${priorityPreviewPlaceholderHTML('software',p.id,f)}${cvssProvenanceHTML(f.cvss,f.score)}${epssPlaceholderHTML(f)}<div class="detail-section"><h3>${t('remediation')}</h3><div class="advice-actions"><select id="advice-provider" aria-label="${t('defaultProvider')}">${providerOptions(state.settings.ai_provider)}</select><button class="button primary small" data-action="advice">${t('getAdvice')}</button></div><div id="advice-setup-warning" class="notice advice-setup-warning" role="alert" hidden></div><p class="form-note">${t('aiDisclosure')}</p><div id="advice-result"></div></div><div class="detail-section"><h3>${t('references')}</h3><ul class="reference-list">${f.references?.length?f.references.map(u=>safeURL(u)?`<li><a href="${safeURL(u)}" target="_blank" rel="noreferrer">${esc(u)} ↗</a></li>`:'').join(''):`<li class="muted">${t('noReferences')}</li>`}</ul></div>`;updateAdviceSetupWarning(state.settings.ai_provider);showDialog($('#detail-dialog'));getAdvice('public');void loadEPSSForFinding(f);}
function adviceProviderIssue(provider) {
  if (!['openai','claude'].includes(provider)) return null;
  if (!state?.token_status?.[provider]) return {field:'key', message:t('adviceMissingAPIKey').replace('{provider}', () => t(provider))};
  if (!state?.settings?.[provider + '_model']?.trim()) return {field:'model', message:t('adviceMissingModel').replace('{provider}', () => t(provider))};
  return null;
}

function adviceConfigurationButton(provider, field) {
  return `<button type="button" class="button secondary small" data-action="configure-advice-provider" data-provider="${esc(provider)}" data-setup-field="${esc(field)}">${esc(t('configureAdviceProvider').replace('{provider}', () => t(provider)))}</button>`;
}

function updateAdviceSetupWarning(provider) {
  const issue = adviceProviderIssue(provider), notice = $('#advice-setup-warning');
  if (notice) {
    notice.hidden = !issue;
    notice.innerHTML = issue ? `<p>${esc(issue.message)}</p>${adviceConfigurationButton(provider, issue.field)}` : '';
  }
  return issue;
}

function configureAdviceProvider(provider, field) {
  if (!['openai','claude'].includes(provider)) return false;
  $('#detail-dialog').close();
  location.hash = 'settings/' + provider + (field === 'model' ? '/model' : '');
  return true;
}

async function getAdvice(provider) {
  const f = currentFinding, container = $('#advice-result');
  if (!f || !container) return;
  if (provider !== 'public' && updateAdviceSetupWarning(provider)) {
    $('#advice-setup-warning')?.scrollIntoView({block:'nearest'});
    return;
  }

  const request = ++adviceRequestSequence, btn = $('[data-action="advice"]');
  container.innerHTML = `<div class="advice-box"><p>${t('generating')}</p></div>`;
  if (btn) btn.disabled = true;
  try {
    const a = await invoke('Advice', f.project_id, {finding_id:f.id, asset_id:f.asset_id, provider});
    if (currentFinding !== f || request !== adviceRequestSequence) return;
    const warning = a.warning_message || a.warning;
    const code = a.warning_message?.code;
    const setup = ['advice_missing_api_key','advice_missing_model','advice_missing_credentials'].includes(code);
    const field = code === 'advice_missing_model' ? 'model' : 'key';
    container.innerHTML = `<div class="advice-box">${warning ? `<div class="advice-response-warning" role="alert"><p>${esc(messageText(warning))}</p>${setup ? adviceConfigurationButton(provider, field) : ''}</div>` : ''}<h3>${esc(t(a.provider))}</h3><p>${esc(a.text)}</p>${a.provider !== 'public' ? `<p class="form-note">${t('aiReview')}</p>` : ''}</div>`;
  } catch (err) {
    if (currentFinding === f && request === adviceRequestSequence) container.innerHTML = `<p class="form-error" role="alert">${esc(formatError(err))}</p>`;
  } finally {
    if (currentFinding === f && request === adviceRequestSequence && btn) btn.disabled = false;
  }
}
document.addEventListener('click',async e=>{if(changingDataDirectory)return;const pageButton=e.target.closest('[data-finding-page]');if(pageButton){if(!pageButton.disabled)turnFindingPage(pageButton.dataset.findingPage);return;}const close=e.target.closest('.close-dialog');if(close){close.closest('dialog').close();return;}if(e.target.closest('.asset-remove')){e.target.closest('.asset-field').remove();return;}const clear=e.target.closest('[data-clear-token]');if(clear){clearCredential(clear);return;}const dismiss=e.target.closest('[data-dismiss-workflow]');if(dismiss){dismissWorkflow(dismiss.dataset.projectId,dismiss.dataset.dismissWorkflow);return;}const toggle=e.target.closest('[data-toggle-workflow]');if(toggle){toggleWorkflow(toggle.dataset.toggleWorkflow);return;}const stepFailure=e.target.closest('[data-step-failure]');if(stepFailure){showWorkflowStepFailure(stepFailure.dataset.projectId,stepFailure.dataset.runId,Number(stepFailure.dataset.stepIndex));return;}const tab=e.target.closest('[data-tab]');if(tab){if(projectTab!==tab.dataset.tab){expandedRuns.clear();expandedNoticeGroups.clear();}projectTab=tab.dataset.tab;render();return;}const row=e.target.closest('[data-finding]');if(row){showFinding(row.dataset.finding,row.dataset.asset,row.dataset.project);return;}const target=e.target.closest('[data-action]');if(!target)return;if(target.dataset.action.startsWith('cloud-')){await handleCloudClick(e);return;}if(target.dataset.action.startsWith('infra-')){await handleInfrastructureClick(e);return;}try{switch(target.dataset.action){case'lockfile-options':openLockfileOptions(target.closest('[data-repository-profile]'));break;case'configure-packagist':openPackagistConfiguration();break;case'dismiss-database-warning':dismissDatabaseFreshnessWarning();break;case'clear-scope-search':clearScopeSearch(target);break;case'new-project':openNewProject();break;case'edit-project':location.hash='project/'+target.dataset.id+'/edit';break;case'cancel-project':cancelProject(target.closest('form'));break;case'add-project-asset':{const asset=componentFields();$('[data-project-assets]',target.closest('form')).append(asset);$('[data-field="name"]',asset).focus();break;}case'add-component':openComponent(target.dataset.id);break;case'scan-code':target.disabled=true;await scanProjectCode(target.dataset.id);break;case'sync':target.disabled=true;await syncProject(target.dataset.id,syncSelection[target.dataset.id]||'', $('#sync-mode')?.value||'auto',$('#sync-severity')?.value||'');break;case'sync-asset':target.disabled=true;await syncProject(target.dataset.id,target.dataset.asset,'auto',componentSyncSeveritySelection.get(stackKey(target.dataset.id,target.dataset.asset))||'');break;case'sync-all':{const severity=syncAllSeverity;target.disabled=true;for(const p of state.projects)if(!p.syncing)await invoke('Sync',p.id,severity?{severity}:{});await refresh();toast(t(state.projects.some(p=>p.runs?.[0]&&queuedWorkflow(p.runs[0]))?'syncRequestsSubmitted':'syncStarted'));break;}case'sample':target.disabled=true;await sample();break;case'delete-project':openProjectDeletion(target.dataset.id);break;
case'cancel-project-deletion':location.hash='project/'+target.closest('form').dataset.projectId+'/edit';break;
case'control-sync':target.disabled=true;try{await controlWorkflow(target.dataset.id,target.dataset.run,target.dataset.control);}finally{target.disabled=false;}break;case'delete-activity':target.disabled=true;try{await deleteActivity(target.dataset.id,target.dataset.run);}finally{target.disabled=false;}break;case'browse-data-directory':await browseFolder($('#data-directory'),'chooseDataDirectory',state.data_directory);break;case'add-repository': {
  const row = repositoryField();
  $('[data-project-repositories]', target.closest('form')).append(row);
  $('[data-repository-url]', row).focus();
  break;
}
case'remove-repository': {
  const row = target.closest('.project-repository');
  const add = $('[data-action="add-repository"]', target.closest('form'));
  row.remove();
  add.focus();
  break;
}
case'configure-github-token':configureGitHubToken(target.closest('form'));break;case'configure-advice-provider':configureAdviceProvider(target.dataset.provider,target.dataset.setupField);break;
case'scanner-info':openScannerInfo(target.dataset.scanner);break;
case'database-info':openDatabaseInfo(target.dataset.database);break;
case'focus-snyk-token': {
  const token = $('#credential-snyk');
  if (!token) break;
  const dialog = $('#scanner-info-dialog');
  if (dialog.open) dialog.close();
  token.scrollIntoView({block:'center'});
  token.focus({preventScroll:true});
  break;
}
case'return-to-project-form':if(projectTokenSetup)location.hash=projectTokenSetup.returnHash;break;
case'toggle-credential':await toggleCredential(target);break;
case'suggest-osv-ecosystems': {
    const selected = suggestedOSVEcosystems();
    $$('[data-osv-ecosystem]').forEach(input => {input.checked = selected.includes(input.value);});
    updateOSVEcosystemSelectionSummary();
    break;
  }
case'clear-api-response-cache':await clearAPIResponseCache(target);break;
case'configure-epss':$('#detail-dialog').close();location.hash='settings';break;
case'priority-preview':await calculatePriorityPreview(target);break;
case'priority-exposure-options':await loadPriorityExposureOptions(target);break;
case'priority-exposure-save':await changePriorityExposure(target);break;
case'priority-exposure-remove':await changePriorityExposure(target,true);break;
case'update-epss-database':case'stop-epss-database':case'rebuild-epss-database': {
    const action=target.dataset.action;
    if(action==='rebuild-epss-database' && !(await confirmAction(t('epssDBRebuildConfirm'))))break;
    target.disabled=true;
    try {await invoke({'update-epss-database':'UpdateEPSSDatabase','stop-epss-database':'StopEPSSDatabaseUpdate','rebuild-epss-database':'RebuildEPSSDatabase'}[action]);applyPollingState(await invoke('StateSince',state.version||''));}
    finally {target.disabled=Boolean(state.epss_database?.running)&&action!=='stop-epss-database';}
    break;
  }
case'update-osv-database':case'stop-osv-database':case'rebuild-osv-database': {
    const action = target.dataset.action;
    if (action !== 'stop-osv-database') {
      const saved = state.settings.osv_ecosystems ?? suggestedOSVEcosystems();
      const selected = $$('[data-osv-ecosystem]:checked').map(input => input.value);
      if (JSON.stringify([...saved].sort()) !== JSON.stringify([...selected].sort())) throw new Error(t('osvDBSaveFirst'));
    }
    if (action === 'rebuild-osv-database' && !(await confirmAction(t('osvDBRebuildConfirm')))) break;
    target.disabled = true;
    try {
      await invoke({'update-osv-database':'UpdateOSVDatabase','stop-osv-database':'StopOSVDatabaseUpdate','rebuild-osv-database':'RebuildOSVDatabase'}[action]);
      applyPollingState(await invoke('StateSince', state.version || ''));
    } finally {
      target.disabled = Boolean(state.osv_database?.running) && action !== 'stop-osv-database';
    }
    break;
  }
case'update-nvd-database':case'stop-nvd-database':case'rebuild-nvd-database':{
  const action=target.dataset.action;
  if(action==='rebuild-nvd-database'&&!(await confirmAction(t('nvdDBRebuildConfirm'))))break;
  target.disabled=true;
  try{
    await invoke({'update-nvd-database':'UpdateNVDDatabase','stop-nvd-database':'StopNVDDatabaseUpdate','rebuild-nvd-database':'RebuildNVDDatabase'}[action]);
    const next=await invoke('StateSince',state.version||'');applyPollingState(next);
  }finally{target.disabled=Boolean(state.nvd_database?.running)&&action!=='stop-nvd-database';}
  break;
}
case'update-cve-database':case'stop-cve-database':case'rebuild-cve-database':{
  const action=target.dataset.action;
  if(action==='rebuild-cve-database'&&!(await confirmAction(t('cveDBRebuildConfirm'))))break;
  target.disabled=true;
  try{
    await invoke({'update-cve-database':'UpdateCVEDatabase','stop-cve-database':'StopCVEDatabaseUpdate','rebuild-cve-database':'RebuildCVEDatabase'}[action]);
    const next=await invoke('StateSince',state.version||'');applyPollingState(next);
  }finally{target.disabled=Boolean(state.cve_database?.running)&&action!=='stop-cve-database';}
  break;
}
case'browse-local-repository':await browseFolder(target.closest('form').elements.local_path,'chooseRepositoryFolder');break;case'use-data-directory':{const input=$('#data-directory');if(!input.value.trim()){input.focus();return;}await changeDataDirectory(input.value);break;}case'reset-data-directory':await changeDataDirectory('');break;case'check-scanner':{const input=$('[data-scanner-check="'+target.dataset.scanner+'"]');if(input)await checkScanner(input);break;}case'advice':await getAdvice($('#advice-provider').value);break;}}catch(err){toast(formatError(err),true);target.disabled=false;}});
document.addEventListener('change',e=>{if(e.target.matches('[data-osv-ecosystem]'))updateOSVEcosystemSelectionSummary();if(e.target.matches('[data-project-scanner-mode]'))changeProjectScannerMode(e.target);if(e.target.matches('[data-project-scanner-tool]'))changeProjectScannerTool(e.target);if(e.target.matches('[data-scanner-check]'))checkScanner(e.target);if(e.target.matches('[data-sync-project]')){changeAssessmentSelection(e.target);}if(e.target.matches('[data-sync-mode-project]')){syncModeSelection[e.target.dataset.syncModeProject]=e.target.value;updateAssessmentAction(e.target.dataset.syncModeProject);}if(e.target.matches('[data-sync-severity-project]'))syncSeveritySelection[e.target.dataset.syncSeverityProject]=e.target.value;if(e.target.matches('[data-sync-all-severity]'))syncAllSeverity=e.target.value;if(e.target.matches('[data-sync-component-severity]'))componentSyncSeveritySelection.set(stackKey(e.target.dataset.projectId,e.target.dataset.assetId),e.target.value);});
document.addEventListener('input', e => {
  const input = e.target;
  if (input.matches('[data-repository-url]') || input.name === 'local_path') updateRepositoryProfileVisibility(input);
  if (input.matches('[data-scope-search]')) {
    filterScopeChoices(input);
    return;
  }
  if (!input.matches('[data-credential-input]')) return;
  input.placeholder = '';
  const field = input.closest('.credential-field');
  field.classList.remove('credential-preview-selected');
  const remove = $('[data-clear-token]', field);
  if (input.value.trim() && clearing.delete(remove.dataset.clearToken)) remove.textContent = t('clear');
  if (input.type === 'text' && input.value) return;
  if ($('[data-credential-toggle]', field).getAttribute('aria-pressed') === 'true') setCredentialVisibility(field, false);
});
function deselectCredentialPreview(event) {
  event.target.closest('.credential-field')?.classList.remove('credential-preview-selected');
}
document.addEventListener('focusout', deselectCredentialPreview);
document.addEventListener('pointerdown', deselectCredentialPreview);
document.addEventListener('keydown',e=>{if(handleCredentialKeydown(e))return;if(e.key==='Enter'&&e.target.id==='data-directory'){e.preventDefault();$('[data-action="use-data-directory"]')?.click();return;}if((e.key==='Enter'||e.key===' ')&&e.target.matches('[data-finding]')){e.preventDefault();e.target.click();}});
window.addEventListener('vulman-select-all', () => {
  const shortcut = new KeyboardEvent('keydown', {key:'a', metaKey:true, bubbles:true, cancelable:true});
  if (document.activeElement?.dispatchEvent(shortcut)) document.execCommand('selectAll');
});
$('#component-form').addEventListener('submit',saveComponent);$('#help-button').addEventListener('click',()=>showDialog($('#about-dialog')));
$('#detail-dialog').addEventListener('change', event => {
  if (event.target.id === 'advice-provider') updateAdviceSetupWarning(event.target.value);
});
$('#detail-dialog').addEventListener('close', () => {adviceRequestSequence++;});
$('#cloud-service-account-dialog').addEventListener('close', () => cloudSetupClosed('imported'));
$('#cloud-oauth-dialog').addEventListener('close', () => cloudSetupClosed('browser'));
$('#language-select').addEventListener('change',async e=>{const select=e.target;if(!state||changingDataDirectory||select.value===lang)return;select.disabled=true;try{await invoke('SaveSettings',{...state.settings,language:select.value});await refresh();}catch(err){select.value=lang;toast(formatError(err),true);}finally{select.disabled=false;}});
$('#confirm-action').addEventListener('click', () => $('#confirm-dialog').close('confirm'));
$('#lockfile-options-form').addEventListener('submit', applyLockfileOptions);
$('#lockfile-options-enabled').addEventListener('change', updateComposerPlatformOption);
$('#lockfile-options-dialog').addEventListener('close', () => {
  if (!$('#lockfile-options-dialog').open) lockfileOptionsContext = null;
});
const followExternalLink = async event => {
  if (event.type === 'auxclick' && event.button !== 1) return;
  const link = event.target.closest('a[target="_blank"]');
  if (!link) return;
  event.preventDefault();
  try {
    await invoke('OpenExternal', link.href);
  } catch (err) {
    toast(formatError(err), true);
  }
};
document.addEventListener('click', followExternalLink, true);
document.addEventListener('auxclick', followExternalLink, true);
// Dropped links and files must not navigate the privileged WebView.
document.addEventListener('drop', event => event.preventDefault(), true);
function renderNavigation() {
  cancelFindingSearch();
  if (lockfileOptionsContext && lockfileOptionsContext.hash !== location.hash) {
    lockfileOptionsContext = null;
    $('#lockfile-options-dialog').close();
  }
  if (pendingPageRender) cancelAnimationFrame(pendingPageRender);
  pendingPageRender = 0;

  const [page, severity] = route();
  if (page === 'vulnerabilities') filter.severity = findingSeverities.includes(severity) ? severity : '';
  if (page && page !== 'overview' && page !== 'vulnerabilities') {
    render();
    if (location.hash === githubTokenSettingsHash) {
      const token = $('#settings-form input[name="token_github"]');
      token?.scrollIntoView({block:'center'});
      token?.focus({preventScroll:true});
    } else if (page === 'settings' && ['openai','claude'].includes(severity)) {
      const field = route()[2] === 'model' ? severity + '_model' : 'token_' + severity;
      const input = $('#settings-form input[name="' + field + '"]');
      input?.scrollIntoView({block:'center'});
      input?.focus({preventScroll:true});
    } else {
      window.scrollTo(0, 0);
    }
    return;
  }

  const hash = location.hash;
  renderNav();
  $('#main').innerHTML = `<p class="loading" role="status">${esc(t('renderingPage'))}</p>`;
  window.scrollTo(0, 0);

  // Let the WebView paint the loading message before generating the page.
  pendingPageRender = requestAnimationFrame(() => {
    pendingPageRender = requestAnimationFrame(() => {
      pendingPageRender = 0;
      if (location.hash !== hash) return;
      try {
        render();
      } catch (err) {
        showPageError(err);
      }
    });
  });
}
function showPageError(err) {
  const title = Object.hasOwn(localizations, defaultLanguage) ? t('errorTitle') : 'Vulman';
  $('#main').innerHTML = `<div class="error-page"><h1>${esc(title)}</h1><p>${esc(formatError(err))}</p></div>`;
}

history.scrollRestoration = 'manual';
window.addEventListener('hashchange', () => {
  const scannerInfo = $('#scanner-info-dialog');
  if (scannerInfo.open) scannerInfo.close();
  const databaseInfo = $('#database-info-dialog');
  if (databaseInfo.open) databaseInfo.close();
  expandedRuns.clear();
  expandedNoticeGroups.clear();
  filter = {search:'', severity:'', project:'', match:'', stack:''};
  const [page, id, view] = route();
  const editor = $('#project-editor form');
  if (page !== 'project' || (view !== 'edit' && editor?.dataset?.projectId !== id)) projectTab = 'vulnerabilities';
  findingsPage = 1;
  infrastructureFilter = {search:'', severity:'', verification:'', category:''};
  infrastructurePage = 1;
  const returning = projectTokenSetup?.returnHash === location.hash ? projectTokenSetup.draft : null;
  if (location.hash !== newProjectHash &&
      (location.hash !== githubTokenSettingsHash || projectTokenSetup?.returnHash !== newProjectHash)) {
    newProjectReturnHash = '';
  }
  if (page !== 'project' || (view !== 'edit' && view !== 'delete') || projectDeleteDraft?.id !== id) projectDeleteDraft = null;
  if (state) renderNavigation();
  if (location.hash !== githubTokenSettingsHash) projectTokenSetup = null;
  if (returning) {
    const container = $('#project-editor');
    if (container) $('[data-action="configure-github-token"]', container)?.focus();
  }
});
async function pollState() {
  if (!state || changingDataDirectory || pollPending || pendingPageRender || document.hidden || $('dialog[open]')) return;
  pollPending = true;
  const current = state;
  try {
    const next = await invoke('StateSince', current.version);
    if (!changingDataDirectory && state === current && applyPollingState(next) === false) {
      const full = await invoke('State');
      if (!changingDataDirectory && state === current) applyPollingState(full);
    }
  } catch {
    toast(t('connectionLost'), true, 'connection-lost');
  } finally {
    pollPending = false;
  }
}
async function boot() {
  try {
    localizations = await invoke('Localizations');
    const select = $('#language-select');
    select.innerHTML = languageOptions();
    await refresh(false);
    select.disabled = false;
    renderNavigation();
    if (state.storage_warning) toast(t(state.storage_warning), true);
    setInterval(pollState, 2000);
    setInterval(pollInfrastructure, 2000);
  } catch (err) {
    showPageError(err);
  }
}

function scopeSearchHTML(disabled = false, searchKey = 'scopeSearch', emptyKey = 'scopeSearchEmpty') {
  return `<div class="scope-search" role="search">${icon('search')}<input type="search" data-scope-search aria-label="${esc(t(searchKey))}" placeholder="${esc(t(searchKey))}" autocomplete="off" spellcheck="false" ${disabled ? 'disabled' : ''}><button type="button" class="icon-button" data-action="clear-scope-search" aria-label="${esc(t('scopeSearchClear'))}" title="${esc(t('scopeSearchClear'))}" hidden>×</button></div><p class="scope-search-empty" data-scope-empty role="status" aria-live="polite" hidden>${esc(t(emptyKey))}</p>`;
}

function filterScopeChoices(input) {
  const menu = input.closest('.scope-picker-menu');
  if (!menu) return;
  const terms = input.value.normalize('NFKC').toLowerCase().trim().split(/\s+/).filter(Boolean);
  let matches = 0;
  for (const row of $$('.scope-group .scope-choice', menu)) {
    const text = (row.textContent || '').normalize('NFKC').toLowerCase();
    row.hidden = !terms.every(term => text.includes(term));
    if (!row.hidden) matches++;
  }
  for (const group of $$('.scope-group', menu)) {
    group.hidden = !$$('.scope-choice', group).some(row => !row.hidden);
  }
  $('[data-scope-empty]', menu).hidden = !terms.length || matches > 0;
  $('[data-action="clear-scope-search"]', menu).hidden = !input.value.length;
  menu.scrollTop = 0;
  const picker = menu.closest('details.scope-picker');
  if (picker) positionScopePicker(picker);
}

function clearScopeSearch(button) {
  const menu = button.closest('.scope-picker-menu');
  const input = menu && $('[data-scope-search]', menu);
  if (!input) return;
  input.value = '';
  filterScopeChoices(input);
  input.focus({preventScroll:true});
}

function scopePickerToggled(picker) {
  const search = $('[data-scope-search]', picker);
  if (picker.open) {
    positionScopePicker(picker);
    search?.focus({preventScroll:true});
  } else if (search) {
    search.value = '';
    filterScopeChoices(search);
  }
}

function positionScopePicker(picker) {
  if (!picker.open) return;
  const summary = $('summary', picker);
  const menu = $('.scope-picker-menu', picker);
  if (!summary || !menu) return;

  const rect = summary.getBoundingClientRect();
  const margin = 16, gap = 7;
  const below = Math.max(0, window.innerHeight - rect.bottom - gap - margin);
  const above = Math.max(0, rect.top - gap - margin);
  const desired = Math.min(420, menu.scrollHeight);
  const upwards = below < Math.min(200, desired) && above > below;
  menu.style.maxHeight = Math.floor(Math.min(420, upwards ? above : below)) + 'px';
  menu.style.top = upwards ? 'auto' : 'calc(100% + 7px)';
  menu.style.bottom = upwards ? 'calc(100% + 7px)' : 'auto';

  const width = menu.offsetWidth;
  const left = Math.min(Math.max(rect.right - width, margin), Math.max(margin, window.innerWidth - margin - width));
  menu.style.right = Math.round(rect.right - left - width) + 'px';
}

function positionOpenScopePickers(event) {
  if (event?.target?.closest?.('.scope-picker-menu')) return;
  $$('details.scope-picker[open]').forEach(positionScopePicker);
}
document.addEventListener('click', event => {
  const summary = event.target.closest('.assessment-notices > summary');
  if (!summary) return;
  const group = summary.parentElement, key = group.dataset.noticeGroup;
  // Native toggle events are queued; remember this click before polling can redraw the group.
  if (group.open) expandedNoticeGroups.delete(key);
  else expandedNoticeGroups.add(key);
}, true);
document.addEventListener('toggle', event => {
  if (event.target.matches('details.scope-picker')) scopePickerToggled(event.target);
  if (event.target.matches('details[data-notice-group]') && event.target.isConnected) {
    const key = event.target.dataset.noticeGroup;
    if (event.target.open) expandedNoticeGroups.add(key);
    else expandedNoticeGroups.delete(key);
  }
}, true);
document.addEventListener('scroll', positionOpenScopePickers, true);
window.addEventListener('resize', positionOpenScopePickers);

function closeAssessmentPicker(event) {
  if (event.type === 'keydown' && event.key === 'Enter' && event.target.matches?.('[data-scope-search]')) {
    event.preventDefault();
    return;
  }

  for (const picker of $$('details.scope-picker[open]')) {
    if (event.type === 'keydown') {
      if (event.key !== 'Escape' || !picker.contains(event.target)) continue;
      picker.open = false;
      $('summary', picker).focus();
    } else if (!picker.contains(event.target)) picker.open = false;
  }
}
document.addEventListener('click', closeAssessmentPicker, true);
document.addEventListener('keydown', closeAssessmentPicker, true);

// Infrastructure uses its own revision cursor and bounded result view. Software
// workspace polling never reloads or persists cloud log payloads.
let infrastructureState = {projects:[], findings:[], version:''};
let infrastructureLoaded = false, infrastructurePending = false;
let infrastructureWorkspace = '', infrastructureSelected = '';
let infrastructureRequest = 0;
let infrastructureImagePage = 1;
const networkLoggingOperations = new Map();
const networkLoggingErrors = new Map();
const networkLoggingFeedback = new Map();
let infrastructureFilter = {search:'', severity:'', verification:'', category:''}, infrastructurePage = 1;

function synchronizeInfrastructureWorkspace() {
  const workspace = state?.data_directory || state?.storage_paths?.database || '';
  if (workspace !== infrastructureWorkspace) {
    infrastructureRequest++;
    publicInventoryCache = null; publicInventoryRequest++;
    networkMapCache=null;networkMapRequest++;networkMapFocus=null;networkMapTool='coverage';networkMapPathState=null;networkMapPathSequence++;networkMapLinkSelection=null;networkMapSecurity=null;networkMapSecurityRequest++;networkMapSecurityPending='';networkMapSecurityError='';networkMapSecuritySelection=null;networkMapSecurityFilter={severity:'',findingsOnly:false};networkMapChangeFilter={search:'',status:'',type:''};networkMapChangePage=1;
    tcpScanCache=null;tcpScanRequest++;tcpScanDraft=null;
    infrastructureRunSections.clear();
    networkLoggingOperations.clear();networkLoggingErrors.clear();networkLoggingFeedback.clear();
    infrastructureState = {projects:[], findings:[], version:''};
    infrastructureLoaded = false;
    infrastructureWorkspace = workspace;
    infrastructureSelected = '';
  }
}

function infrastructureSelection() {
  const [page, id, view] = route();
  return page === 'infrastructure' && id && id !== 'new' && (!view || view === 'exposure' || view === 'map') ? id : '';
}

async function pollInfrastructure(force = false) {
  if (!state || changingDataDirectory || infrastructurePending || (!force && (document.hidden || $('dialog[open]')))) return;
  const [page, id, view] = route();
  if (!force && !['overview','infrastructure'].includes(page || 'overview')) return;
  const workspace = state.data_directory || state.storage_paths?.database || '';
  if (infrastructureWorkspace !== workspace) {
    publicInventoryCache = null; publicInventoryRequest++;
    networkMapCache=null;networkMapRequest++;networkMapFocus=null;networkMapTool='coverage';networkMapPathState=null;networkMapPathSequence++;networkMapLinkSelection=null;networkMapSecurity=null;networkMapSecurityRequest++;networkMapSecurityPending='';networkMapSecurityError='';networkMapSecuritySelection=null;networkMapSecurityFilter={severity:'',findingsOnly:false};networkMapChangeFilter={search:'',status:'',type:''};networkMapChangePage=1;
    tcpScanCache=null;tcpScanRequest++;tcpScanDraft=null;
    infrastructureRunSections.clear();
    networkLoggingOperations.clear();networkLoggingErrors.clear();networkLoggingFeedback.clear();
    infrastructureState = {projects:[], findings:[], version:''};
    infrastructureLoaded = false;
    infrastructureWorkspace = workspace;
    infrastructureSelected = '';
  }
  const selected = infrastructureSelection(), hash = location.hash;
  const version = !force && selected === infrastructureSelected ? infrastructureState.version : '';
  const request = ++infrastructureRequest;
  infrastructurePending = true;
  try {
    // Inventory pages poll summaries only; finding records have their own view.
    const next = await invoke('InfrastructureState', version, ['exposure','map'].includes(view) ? '' : selected);
    if (request !== infrastructureRequest || hash !== location.hash || changingDataDirectory ||
        workspace !== (state.data_directory || state.storage_paths?.database || '')) return;
    if (next.projects !== undefined) {
      const findingsChanged = next.findings !== undefined || selected !== infrastructureSelected;
      if (selected !== infrastructureSelected) infrastructureImagePage = 1;
      infrastructureState = {...next, rule_catalog:next.rule_catalog ?? infrastructureState.rule_catalog, findings:next.findings ?? (selected === infrastructureSelected ? infrastructureState.findings : []), images:next.images ?? (selected === infrastructureSelected ? infrastructureState.images : [])};
      infrastructureSelected = selected;
      infrastructureLoaded = true;
      if (page === 'infrastructure' && view === 'edit') {
        renderNetworkLoggingPanel(infrastructureState.projects.find(project => project.id === id));
      }
      if (page === 'infrastructure' && id !== 'new' && ($('#infra-load-status') || (view !== 'edit' && view !== 'delete'))) {
        if(id && view==='map' && $('#network-map-panel')){const project=infrastructureState.projects.find(project=>project.id===id);if(project){renderNetworkMapHeader(project);void loadNetworkMap(project);}else renderInfrastructure();}
        else if (id && view === 'exposure' && $('#infra-inventory')) {
          const project = infrastructureState.projects.find(project => project.id === id);
          if (project) renderPublicInventory(project); else renderInfrastructure();
        } else if (id && $('#infra-run')) {
          const project = infrastructureState.projects.find(project => project.id === id);
          if (project) {
            updateInfrastructureRun(project);
            renderNetworkLoggingPanel(project);
            if (findingsChanged) $('#infra-results').innerHTML = infrastructureResultsHTML();
          } else renderInfrastructure();
        } else renderInfrastructure();
      }
    }
    const widget = $('#infra-overview');
    if (widget) widget.innerHTML = infrastructureWidgetHTML();
    updateOverviewProjectMetric();
  } catch (error) {
    if (hash === location.hash && page === 'infrastructure') {
      const status = $('#infra-load-status');
      if (status) status.textContent = formatError(error);
      else toast(formatError(error), true);
    }
  } finally {
    infrastructurePending = false;
  }
}

function infrastructureWidgetHTML() {
  synchronizeInfrastructureWorkspace();
  const projects = infrastructureState.projects || [];
  const count = severity => projects.reduce((sum, project) => sum + (project.severity_counts?.[severity] || 0), 0);
  const confirmed = severity => projects.reduce((sum, project) => sum + (project.confirmed_severity_counts?.[severity] || 0), 0);
  return `<div class="panel infra-widget"><div class="panel-head"><h2>${esc(t('infrastructure'))}</h2>${icon('infrastructure')}</div><div class="infra-widget-body"><p>${esc(t(infrastructureLoaded ? 'infraWidgetHint' : 'infraLoading'))}</p><div class="detail-tags">${pill(t('critical') + ': ' + count('CRITICAL'),'critical')}${pill(t('high') + ': ' + count('HIGH'),'high')}</div><p class="infra-confirmed-counts">${esc(t('infraConfirmedAtLastCheck'))}: ${esc(t('critical'))} ${confirmed('CRITICAL')} · ${esc(t('high'))} ${confirmed('HIGH')}</p><a class="text-link" href="#infrastructure">${esc(t('infraOpen'))} ↗</a></div></div>`;
}

function cloudEditorScope() {
  return (state?.data_directory || '') + ':' + ($('#infra-project-form')?.dataset?.projectId || '');
}

function releaseCloudEditor() {
  const draftID = cloudConnection?.draft_id;
  clearTimeout(cloudBusy?.timer);
  cloudRequest++;
  cloudConnection = null;cloudAccessReport = null;cloudBusy = null;cloudScope = '';
  cloudOAuthSetup = null;
  cloudServiceAccountSetup = null;
  const setup = $('#cloud-oauth-dialog');
  if (setup?.open) setup.close();
  const serviceSetup = $('#cloud-service-account-dialog');
  if (serviceSetup?.open) serviceSetup.close();
  if (draftID) void invoke('DiscardCloudConnection',draftID).catch(()=>{});
}

function cloudConnectionsHTML(project = {}, pending) {
  const draft = pending || {...cloudConnection,project:project.cloud_project || cloudConnection?.project || ''};
  return `<section id="cloud-connections"><div class="section-heading"><div><h3>${esc(t('infraConnection'))}</h3><p>${esc(t('cloudConnectionsHint'))}</p></div><button type="button" class="button scanner-more-info small" data-action="cloud-help">${icon('info')}${esc(t('scannerMoreInfo'))}</button></div><div id="cloud-connection-body">${cloudConnectionBodyHTML(draft)}</div></section>`;
}

function cloudConnectionInput() {
  const value = key => $('[data-cloud-field="' + key + '"]')?.value?.trim() || '';
  return {provider:'gcp',project_id:$('#infra-project-form')?.dataset?.projectId || '',draft_id:cloudConnection?.draft_id || '',mode:value('mode'),project:value('project'),quota_project:cloudConnection?.quota_project || '',impersonate:cloudConnection?.impersonate || '',version:cloudConnection?.version || ''};
}

function cloudStorageHintHTML() {
  const actions = {save:t('saveProject'),cancel:t('cancel')};
  return esc(t('cloudStorageHint')).replace(/\{(save|cancel)\}/g,(_,key)=>`<strong>${esc(actions[key])}</strong>`);
}

function cloudConfiguredMode(connection = cloudConnection) {
  return connection?.configured || connection?.custom_oauth_configured ? connection.mode : '';
}

function cloudEditorLocked() {
  return !!cloudBusy && (cloudBusy.action !== 'signin' || !!cloudBusy.cancelling);
}

function cloudOperationCurrent(operation) {
  return cloudBusy === operation && state?.data_directory === operation.workspace && cloudConnection?.draft_id === operation.draftID && location.hash === operation.hash && !changingDataDirectory;
}

function cloudSignInStatus(operation) {
  const seconds = Math.max(0,Math.ceil(((operation.deadline || Date.now() + 300000) - Date.now()) / 1000));
  const remaining = Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2,'0');
  return t('cloudSigningIn').replace('{remaining}',remaining);
}

function startCloudSignInTimer(operation) {
  operation.deadline = Date.now() + 300000;
  const tick = () => {
    if (!cloudOperationCurrent(operation) || operation.cancelling) return;
    if (Date.now() >= operation.deadline) {
      void cancelCloudSetup().then(stopped=>{
        if (stopped && !cloudBusy && state?.data_directory === operation.workspace && cloudConnection?.draft_id === operation.draftID && location.hash === operation.hash) $('#cloud-error').textContent = t('error_cloud_login_timeout');
      });
      return;
    }
    const status = $('[data-cloud-signin-status]');
    if (status) status.textContent = cloudSignInStatus(operation);
    operation.timer = setTimeout(tick,1000);
  };
  tick();
}

function cancelCloudSetup(restoreMethod = true) {
  const operation = cloudBusy;
  if (!operation) return Promise.resolve(true);
  if (operation.cancellation) return operation.cancellation;
  const input = cloudConnectionInput();
  operation.cancelling = true;
  clearTimeout(operation.timer);
  renderCloudConnection(input);
  operation.cancellation = (async()=>{
    try {
      const next = await invoke('CancelCloudSetup',operation.draftID);
      if (!cloudOperationCurrent(operation)) return false;
      if (next?.draft_id === operation.draftID) cloudConnection = next;
      cloudBusy = null;
      renderCloudConnection({...cloudConnectionInput(),mode:restoreMethod ? cloudConfiguredMode() : input.mode});
      return true;
    } catch (error) {
      if (cloudOperationCurrent(operation)) {
        operation.cancelling = false;
        operation.cancellation = null;
        renderCloudConnection(input);
        $('#cloud-error').textContent = formatError(error);
      }
      return false;
    }
  })();
  return operation.cancellation;
}

function cloudSetupClosed(mode) {
  const dialog = $(mode === 'imported' ? '#cloud-service-account-dialog' : '#cloud-oauth-dialog');
  if (dialog?.open) return;
  const context = mode === 'imported' ? cloudServiceAccountSetup : cloudOAuthSetup;
  if (mode === 'imported') cloudServiceAccountSetup = null;
  else cloudOAuthSetup = null;
  if (!context || cloudBusy || changingDataDirectory || context.draftID !== cloudConnection?.draft_id || context.workspace !== state?.data_directory || context.hash !== location.hash || cloudConnectionInput().mode !== mode) return;
  renderCloudConnection({...cloudConnectionInput(),mode:cloudConfiguredMode()});
}

function cloudConnectionBodyHTML(draft = cloudConnection || {}) {
  const saved = cloudConnection || {}, mode = ['imported','browser'].includes(draft.mode) ? draft.mode : '', busy = !!cloudBusy, signingIn = cloudBusy?.action === 'signin' && !cloudBusy.cancelling, locked = cloudEditorLocked(), unavailable = locked || !saved.draft_id;
  const field = (key, label, placeholder = '') => `<label><span>${esc(t(label))}</span><input ${key === 'project' ? 'name="cloud_project" required minlength="6" pattern="[a-z][a-z0-9-]{4,28}[a-z0-9]"' : ''} data-cloud-field="${key}" value="${esc(draft[key] || '')}" maxlength="30" placeholder="${esc(placeholder)}" ${locked ? 'disabled' : ''}></label>`;
  const action = (name,label,disabled = false,style = 'secondary') => `<button type="button" class="button ${style} small" data-action="cloud-${name}" ${unavailable || disabled ? 'disabled' : ''}>${esc(t(label))}</button>`;
  const principal = saved.principal;
  const kind = saved.credential_kind;
  const connected = mode === 'browser' && saved.mode === 'browser' && saved.configured && saved.credential_kind === 'authorized_user';
  const auth = !mode ? '' : mode === 'imported' ? `${action('service-setup','cloudMode_imported',false,'primary')}${!saved.configured ? `<span class="form-note">${esc(t('cloudServiceAccountHint'))}</span>` : ''}`
    : `${action('signin',connected || signingIn ? 'cloudSignInAgain' : 'cloudSignIn',false,'primary')}${connected ? `<span class="cloud-login-status" role="status">${icon('check')}${esc(t('cloudGoogleConnected'))}</span>` : `<span class="form-note">${esc(t('cloudBrowserHint'))}</span>`}${saved.oauth_configured ? action('oauth','cloudCustomOAuth') : ''}`;
  const controls = `${mode ? action('check','cloudCheckAccess',!draft.project) + action('clear','cloudRemoveStored',!saved.configured && !saved.custom_oauth_configured,'danger') : ''}${saved.legacy_available ? action('legacy','cloudUsePrevious') : ''}${busy ? `<button type="button" class="button secondary small" data-action="cloud-cancel" ${cloudBusy.cancelling ? 'disabled' : ''}>${esc(t(signingIn ? 'cloudCancelSignIn' : 'cancel'))}</button><span role="status" data-cloud-signin-status>${esc(cloudBusy.cancelling ? t('cloudCancelling') : signingIn ? cloudSignInStatus(cloudBusy) : t('cloudWorking'))}</span>` : ''}`;
  return `<div class="cloud-connection-card"><div class="form-grid">${field('project','infraGCPProject','my-production-project')}<label><span>${esc(t('cloudAuthMethod'))}</span><select data-cloud-field="mode" ${unavailable ? 'disabled' : ''}>${['','imported','browser'].map(value=>`<option value="${value}" ${mode === value ? 'selected' : ''}>${esc(t(value ? 'cloudMode_' + value : 'cloudChooseMethod'))}</option>`).join('')}</select></label></div>${mode ? `<div class="cloud-actions cloud-auth-controls">${auth}${kind && mode !== 'browser' ? `<span class="form-note">${esc(t('cloudKind_' + kind))}${principal ? ' · ' + esc(principal) : ''}</span>` : ''}</div>` : ''}${controls ? `<div class="cloud-actions">${controls}</div>` : ''}${signingIn ? `<p class="form-note">${esc(t('cloudSignInWaitHint'))}</p>` : ''}<p class="form-note">${cloudStorageHintHTML()}</p><p class="form-error" id="cloud-error" role="alert"></p><div id="cloud-access-report">${cloudAccessReportHTML(cloudAccessReport)}</div></div>`;
}

function renderCloudConnection(draft) {
  const body = $('#cloud-connection-body');
  if (!body) return;
  body.innerHTML = cloudConnectionBodyHTML(draft);
  const save = $('#infra-project-form button[type="submit"]');
  if (save) save.disabled = cloudEditorLocked() || !cloudConnection?.draft_id;
  const project = infrastructureState.projects?.find(project=>project.id === $('#infra-project-form')?.dataset?.projectId);
  renderNetworkLoggingPanel(project);
  $('[data-cloud-field="mode"]')?.addEventListener('change',changeCloudAuthentication);
  $('[data-cloud-field="project"]')?.addEventListener('input',()=>{
    cloudAccessReport = null;
    const report = $('#cloud-access-report');if(report) report.innerHTML = '';
    const button = $('[data-action="cloud-check"]');
    if (button) button.disabled = cloudEditorLocked() || !cloudConnection?.draft_id || !cloudConnectionInput().mode || !$('[data-cloud-field="project"]').value.trim();
  });
}

async function changeCloudAuthentication() {
  if (!cloudConnection?.draft_id || changingDataDirectory) return;
  const input = cloudConnectionInput();
  if (cloudBusy?.action === 'signin' && !cloudBusy.cancelling && input.mode !== 'browser') {
    if (!(await cancelCloudSetup(false))) return;
  } else if (cloudBusy) return;
  cloudAccessReport = null;
  renderCloudConnection(input);
  if (input.mode === 'browser') await performCloudAction('signin');
  else if (input.mode === 'imported') showCloudServiceAccountSetup();
}

function showCloudOAuthSetup() {
  cloudOAuthSetup = {draftID:cloudConnection?.draft_id,workspace:state?.data_directory,hash:location.hash};
  $('#cloud-oauth-title').textContent = t('cloudOAuthSetupTitle');
  $('#cloud-oauth-body').innerHTML = `<p>${esc(t('cloudOAuthSetupHint'))}</p><ol><li>${esc(t('cloudOAuthSetupCreate'))} <a class="text-link" href="https://console.cloud.google.com/auth/clients" target="_blank" rel="noreferrer">${esc(t('cloudOAuthConsole'))} ↗</a></li><li>${esc(t('cloudOAuthSetupConsent'))}</li><li>${esc(t('cloudOAuthSetupImport'))}</li></ol><p class="form-note cloud-permissions-note">${esc(t('cloudOAuthSetupMaintainer'))}</p>`;
  const dialog = $('#cloud-oauth-dialog');
  if (!dialog.open) showDialog(dialog);
}

function showCloudServiceAccountSetup() {
  if (cloudBusy || !cloudConnection?.draft_id || changingDataDirectory || cloudConnectionInput().mode !== 'imported') return;
  cloudServiceAccountSetup = {draftID:cloudConnection.draft_id,workspace:state?.data_directory,hash:location.hash};
  const project = cloudConnectionInput().project;
  const query = project ? '?project=' + encodeURIComponent(project) : '';
  $('#cloud-service-account-title').textContent = t('cloudServiceAccountSetupTitle');
  $('#cloud-service-account-body').innerHTML = `<p>${esc(t('cloudServiceAccountSetupHint'))}</p><ol><li>${esc(t('cloudServiceAccountSetupCreate'))} <a class="text-link" href="https://console.cloud.google.com/iam-admin/serviceaccounts${esc(query)}" target="_blank" rel="noreferrer">${esc(t('cloudServiceAccountsConsole'))} ↗</a></li><li>${esc(t('cloudServiceAccountSetupPermissions'))} <a class="text-link" href="https://console.cloud.google.com/iam-admin/iam${esc(query)}" target="_blank" rel="noreferrer">${esc(t('cloudOpenIAM'))} ↗</a></li><li>${esc(t('cloudServiceAccountSetupKey'))}</li><li>${esc(t('cloudServiceAccountSetupImport'))}</li></ol><details><summary>${esc(t('cloudNeededPermissions'))}</summary>${cloudRequiredPermissionsHTML()}</details><p class="form-note">${esc(t('cloudServiceAccountKeyBlocked'))}</p><p class="form-note cloud-permissions-note">${esc(t('cloudServiceAccountSetupNotice'))}</p>`;
  const dialog = $('#cloud-service-account-dialog');
  if (!dialog.open) showDialog(dialog);
}

async function mountCloudConnection(pending) {
  const scope = cloudEditorScope(), hash = location.hash;
  if (scope === cloudScope && cloudConnection?.draft_id) {renderCloudConnection(pending || cloudConnectionInput());return;}
  releaseCloudEditor();cloudScope = scope;
  const request = ++cloudRequest;
  const projectID = $('#infra-project-form')?.dataset?.projectId || '';
  try {
    const next = await invoke('BeginCloudConnection',projectID);
    if (request !== cloudRequest || cloudEditorScope() !== scope || location.hash !== hash || changingDataDirectory) {
      if(next?.draft_id) void invoke('DiscardCloudConnection',next.draft_id).catch(()=>{});
      return;
    }
    const project = $('[data-cloud-field="project"]')?.value || '';
    cloudConnection = next;
    const mode = cloudConfiguredMode(next);
    renderCloudConnection({...next,...pending,mode,project:project || next.project || ''});
  } catch (error) {
    if (request === cloudRequest && location.hash === hash) $('#cloud-error').textContent = formatError(error);
  }
}

function cloudAccessReportHTML(report) {
  if (!report) return '';
  const permissionRows = report.permissions || [], apiRows = report.apis || [];
  const rows = permissionRows.map(permission=>`<tr><td><code>${esc(permission.name)}</code><small>${esc(permission.project || report.project)}</small>${permission.role ? `<small>${esc(t('cloudSuggestedRole'))}: ${esc(permission.role)}</small>` : ''}</td><td>${esc(t('cloudFeature_' + permission.feature))}${permission.optional ? `<small>${esc(t('cloudOptionalFeature'))}</small>` : ''}</td><td>${pill(t('cloudPermission_' + permission.status),permission.status === 'missing' && !permission.write ? 'review' : permission.status === 'granted' ? 'confirmed' : '')}</td></tr>`).join('');
  const apis = apiRows.map(api=>`<tr><td><code>${esc(api.name)}</code></td><td>${pill(t('cloudAPI_' + api.status),api.status === 'disabled' ? 'review' : '')}${api.reason ? `<small>${esc(t('cloudCheckReason_' + api.reason))}</small>` : ''}</td><td><a class="text-link" href="https://console.cloud.google.com/apis/library/${encodeURIComponent(api.name)}?project=${encodeURIComponent(report.project)}" target="_blank" rel="noreferrer">${esc(t('cloudOpenConsole'))} ↗</a></td></tr>`).join('');
  const counts = ['granted','missing','unknown'].map(status=>pill(t('cloudPermission_' + status) + ': ' + permissionRows.filter(row=>row.status === status && !row.write).length,status === 'missing' ? 'review' : '')).join('');
  return `<div class="cloud-access-result"><div class="section-heading"><h4>${esc(t('cloudAccessResults'))}</h4><span>${esc(report.project)} · ${esc(fmtDate(report.checked_at))}</span></div><div class="detail-tags">${pill(t(report.authenticated ? 'cloudAuthenticated' : 'cloudAuthenticationFailed'),report.authenticated ? '' : 'review')}${counts}</div>${report.reason ? `<p class="form-error">${esc(t('cloudCheckReason_' + report.reason))}${report.reason_api ? ` <a class="text-link" href="https://console.cloud.google.com/apis/library/${encodeURIComponent(report.reason_api)}?project=${encodeURIComponent(report.project)}" target="_blank" rel="noreferrer">${esc(report.reason_api)} ↗</a>` : ''}</p>` : ''}${permissionRows.some(row=>row.write && row.status === 'granted') ? `<p class="notice">${esc(t('cloudWriteAccessHint'))}</p>` : ''}<details open><summary>${esc(t('cloudEffectivePermissions'))}</summary><div class="cloud-permissions-scroll"><table><thead><tr><th>${esc(t('cloudPermission'))}</th><th>${esc(t('cloudFeature'))}</th><th>${esc(t('cloudStatus'))}</th></tr></thead><tbody>${rows}</tbody></table></div></details><details open><summary>${esc(t('cloudAPIAvailability'))}</summary><div class="cloud-permissions-scroll"><table><tbody>${apis}</tbody></table></div></details><p class="form-note">${esc(t('cloudCheckScopeHint'))}</p><p><a class="text-link" href="https://console.cloud.google.com/iam-admin/iam?project=${encodeURIComponent(report.project)}" target="_blank" rel="noreferrer">${esc(t('cloudOpenIAM'))} ↗</a></p></div>`;
}

function cloudRequiredPermissionsHTML() {
  const permissions = ['logging.logEntries.list','logging.privateLogEntries.list','compute.firewalls.get','resourcemanager.projects.getIamPolicy','resourcemanager.projects.get','containeranalysis.occurrences.list','serviceusage.services.use','serviceusage.services.get'];
  return `<ul>${permissions.map(permission=>`<li><code>${esc(permission)}</code></li>`).join('')}</ul>`;
}

function cloudSetupHelpHTML() {
  return `<p>${esc(t('cloudSetupIntro'))}</p><ol><li>${esc(t('cloudSetupServiceAccount'))} <a class="text-link" href="https://console.cloud.google.com/iam-admin/serviceaccounts" target="_blank" rel="noreferrer">${esc(t('cloudServiceAccountsConsole'))} ↗</a></li><li>${esc(t('cloudSetupBrowser'))} <a class="text-link" href="https://console.cloud.google.com/auth/clients" target="_blank" rel="noreferrer">${esc(t('cloudOAuthConsole'))} ↗</a></li></ol><h3>${esc(t('cloudNeededPermissions'))}</h3>${cloudRequiredPermissionsHTML()}<p>${esc(t('cloudAdminGuide'))}</p><p>${esc(t('cloudCheckScopeHint'))}</p><p>${cloudStorageHintHTML()}</p>`;
}

async function handleCloudClick(event) {
  const button = event.target.closest('[data-action^="cloud-"]');
  if (!button || changingDataDirectory) return;
  const action = button.dataset.action.slice(6);
  if (action === 'help') {
    $('#database-info-title').textContent = t('cloudSetupGuide');
    $('#database-info-body').innerHTML = cloudSetupHelpHTML();
    showDialog($('#database-info-dialog'));return;
  }
  if (action === 'cancel') {await cancelCloudSetup();return;}
  if (cloudBusy?.action === 'signin' && !(await cancelCloudSetup(false))) return;
  if (action === 'service-setup') {showCloudServiceAccountSetup();return;}
  if (action === 'import' && button.closest?.('#cloud-service-account-dialog')) {
    const setup = $('#cloud-service-account-dialog');
    const context = cloudServiceAccountSetup;
    if (!setup?.open || !context || context.draftID !== cloudConnection?.draft_id || context.workspace !== state?.data_directory || context.hash !== location.hash || cloudConnectionInput().mode !== 'imported') {
      cloudServiceAccountSetup = null;
      if (setup?.open) setup.close();
      return;
    }
    cloudServiceAccountSetup = null;
    setup.close();
  }
  if (action === 'oauth') {
    const setup = $('#cloud-oauth-dialog');
    if (button.closest?.('#cloud-oauth-dialog') && (!cloudOAuthSetup || cloudOAuthSetup.draftID !== cloudConnection?.draft_id || cloudOAuthSetup.workspace !== state?.data_directory || cloudOAuthSetup.hash !== location.hash)) {
      cloudOAuthSetup = null;
      if (setup?.open) setup.close();
      return;
    }
    cloudOAuthSetup = null;
    if (setup?.open) setup.close();
  }
  await performCloudAction(action);
}

async function performCloudAction(action) {
  if (cloudBusy || !cloudConnection?.draft_id || changingDataDirectory) return;
  const input = cloudConnectionInput(), hash = location.hash;
  if ((action === 'import' && input.mode !== 'imported') || (['signin','oauth'].includes(action) && input.mode !== 'browser') || (action === 'check' && !input.mode)) return;
  if (action === 'signin' && !cloudConnection.oauth_configured) {showCloudOAuthSetup();return;}
  if (action === 'clear' && !(await confirmAction(t('cloudRemoveConfirm')))) return;
  if (cloudConnection?.draft_id !== input.draft_id || location.hash !== hash || changingDataDirectory) return;
  const operation = {action,workspace:state?.data_directory,draftID:input.draft_id,hash};
  const isCurrent = () => cloudOperationCurrent(operation) && !operation.cancelling;
  let keepDraft = ['oauth','check'].includes(action);
  let renderDraft = input;
  cloudBusy = operation;renderCloudConnection(input);
  try {
    let next;
    if (action === 'check') {
      const report = await invoke('CheckCloudAccess',input);
      if (!isCurrent()) return;
      cloudAccessReport = report;
    } else {
      if (action === 'import' || action === 'oauth') next = await invoke('ImportCloudJSON',input,action === 'oauth' ? 'oauth_client' : 'credential');
      else if (action === 'signin') {
        startCloudSignInTimer(operation);
        next = await invoke('SignInGCP',input);
      }
      else if (action === 'clear') next = await invoke('ClearCloudCredentials',input);
      else if (action === 'legacy') next = await invoke('UseLegacyCloudConnection',input);
      if (!isCurrent()) return;
      if (action === 'oauth' && next?.version !== input.version && next?.oauth_configured) {
        cloudConnection = next;
        operation.action = 'signin';
        renderCloudConnection({...input,mode:'browser'});
        startCloudSignInTimer(operation);
        next = await invoke('SignInGCP',{...input,mode:'browser',version:next.version});
        if (!isCurrent()) return;
        keepDraft = false;
      }
      if (['import','oauth'].includes(action) && next?.version === input.version) {
        keepDraft = true;
        renderDraft = {...input,mode:cloudConfiguredMode(next)};
      }
      if (next) cloudConnection = next;
      if (operation.action === 'signin') {
        keepDraft = true;
        renderDraft = {...cloudConnectionInput(),mode:next.mode};
      }
      cloudAccessReport = null;
    }
    if (cloudBusy === operation) {
      cloudBusy = null;
      renderCloudConnection(keepDraft ? renderDraft : undefined);
    }
  } catch (error) {
    if (isCurrent()) {
      const current = operation.action === 'signin' ? {...cloudConnectionInput(),mode:cloudConfiguredMode()} : input;
      cloudBusy = null;renderCloudConnection(current);
      const output = $('#cloud-error');if(output) output.textContent = formatError(error);
    }
  } finally {
    clearTimeout(operation.timer);
    if (cloudBusy === operation && !operation.cancelling) {const current=isCurrent();cloudBusy=null;if(current)renderCloudConnection(input);}
  }
}

function networkLoggingKey(id) {
  return (state?.data_directory || state?.storage_paths?.database || '') + ':' + (id || '');
}

function networkLoggingEditorReady(project) {
  if (!$('#infra-project-form')) return !!project?.id;
  if (!project?.id || !cloudConnection?.configured || cloudBusy || !cloudConnection.version?.endsWith(':1')) return false;
  const input = cloudConnectionInput();
  const lookback = Number($('#infra-project-form').elements?.namedItem?.('lookback_days')?.value || project.lookback_days);
  return input.project === project.cloud_project && input.mode === cloudConnection.mode && lookback === project.lookback_days;
}

function networkLoggingCheckedTime(value) {
  const date = new Date(value);
  return value && Number.isFinite(date.getTime()) ? date.toLocaleString(formatLocale(),{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit'}) : '—';
}

function networkLoggingResultMessage(code) {
  return t({updated:'networkLoggingUpdated',unchanged:'networkLoggingUnchanged',cancelled:'networkLoggingCancelled'}[code] || 'networkLoggingUpdated');
}

function networkLoggingPanelHTML(project, editor = false) {
  const id = project?.id || '', key = networkLoggingKey(id), operation = networkLoggingOperations.get(key);
  const saved = project?.network_logging, feedback = networkLoggingFeedback.get(key);
  const report = saved?.project === project?.cloud_project && validDate(saved?.checked_at) ? saved : null;
  const enabled = !editor || networkLoggingEditorReady(project);
  const fresh = (!editor || enabled) && report?.project === project?.cloud_project && report?.project_revision === project?.revision && validDate(report?.checked_at) && Date.now() - new Date(report.checked_at).getTime() < 86400000;
  const row = (kind,label) => {
    const status = report?.[kind];
    const configuration = ['enabled','disabled','unknown','no_resources'].includes(status?.configuration) ? status.configuration : 'not_checked';
    const logs = ['present','none','unknown'].includes(status?.logs) ? status.logs : 'not_checked';
    const counts = status ? t('networkLoggingCounts').replace('{enabled}',Number(status.enabled || 0)).replace('{total}',Number(status.inspected || 0)) : t('networkLoggingCheckHint');
    const reason = status?.reason || status?.log_reason;
    return `<div class="network-logging-row"><div><strong>${esc(t(label))}</strong><small>${esc(counts)}</small></div><div class="detail-tags">${pill(t('networkLoggingConfig_' + configuration),['disabled','unknown'].includes(configuration) ? 'review' : '')}${status ? pill(t('networkLoggingLogs_' + logs),logs === 'none' ? 'review' : '') : ''}</div>${reason ? `<p class="form-note">${esc(t('networkLoggingReason_' + reason))}</p>` : ''}${status?.partial ? `<p class="form-note">${esc(t('networkLoggingPartial'))}</p>` : ''}</div>`;
  };
  const button = operation ? `<button type="button" class="button secondary small network-logging-checking" disabled>${icon('refresh')}${esc(t(operation.cancelling ? 'networkLoggingCancelling' : 'networkLoggingCheckingButton'))}</button><button type="button" class="button secondary small" data-action="infra-network-cancel" data-id="${esc(id)}" ${operation.cancelling ? 'disabled' : ''}>${esc(t('cancel'))}</button>` : `<button type="button" class="button secondary small" data-action="infra-network-check" data-id="${esc(id)}" ${!id || !enabled ? 'disabled' : ''}>${esc(t('networkLoggingCheck'))}</button>`;
  return `<section id="infra-network-logging" class="${editor ? '' : 'panel '}network-logging-panel" data-project="${esc(id)}" aria-busy="${operation ? 'true' : 'false'}"><div class="section-heading"><div><h3>${esc(t('networkLoggingTitle'))}</h3><p class="form-note">${esc(t('networkLoggingIntro'))}</p></div><div class="infra-actions">${!operation && feedback && (feedback === 'cancelled' || fresh) ? `<span class="network-logging-result" role="status">${icon(feedback === 'cancelled' ? 'info' : 'check')}${esc(networkLoggingResultMessage(feedback))}</span>` : ''}${button}<button type="button" class="button scanner-more-info small" data-action="infra-network-help" data-id="${esc(id)}">${icon('info')}${esc(t('scannerMoreInfo'))}</button></div></div><div class="network-logging-rows">${row('vpc_flow','infraSource_vpc_flow')}${row('firewall','infraSource_firewall')}${networkTCPLoggingRowHTML(report?.tcp_connection,id)}</div>${operation ? `<p class="form-note" role="status">${esc(t(operation.cancelling ? 'networkLoggingCancelling' : 'networkLoggingChecking'))}</p>` : ''}${editor && !enabled ? `<p class="form-note">${esc(t('networkLoggingSaveFirst'))}</p>` : ''}${report ? `<p class="form-note">${esc(t('networkLoggingChecked'))}: ${esc(networkLoggingCheckedTime(report.checked_at))} · ${esc(fmtDate(report.from))} — ${esc(fmtDate(report.to))}${!fresh ? ' · ' + esc(t('networkLoggingStale')) : ''}</p>` : ''}${networkLoggingErrors.get(key) ? `<p class="form-error" role="alert">${esc(networkLoggingErrors.get(key))}</p>` : ''}</section>`;
}

function networkTCPLoggingRowHTML(status,id) {
  const configuration = ['enabled','disabled','unknown','no_resources','legacy_only'].includes(status?.configuration) ? status.configuration : 'not_checked';
  const logs = ['present','none','unknown'].includes(status?.logs) ? status.logs : 'not_checked';
  const counts = status ? t('networkTCPCounts').replace('{enabled}',Number(status.enabled || 0)).replace('{total}',Number(status.inspected || 0)) : t('networkLoggingCheckHint');
  const legacy = status?.legacy_enabled ? ' · ' + t('networkTCPLegacyCount').replace('{count}',Number(status.legacy_enabled)) : '';
  const reason = status?.reason || status?.log_reason;
  return `<div class="network-logging-row"><div><strong>${esc(t('networkTCPTitle'))}</strong><small>${esc(counts + legacy)}</small></div><div class="infra-actions"><div class="detail-tags">${pill(t('networkTCPConfig_' + configuration),['disabled','unknown','legacy_only'].includes(configuration) ? 'review' : '')}${status ? pill(t('networkTCPLogs_' + logs),logs === 'none' ? 'review' : '') : ''}</div>${networkTCPHelpButtonHTML(id)}</div>${reason ? `<p class="form-note">${esc(t('networkLoggingReason_' + reason))}</p>` : ''}${status?.partial ? `<p class="form-note">${esc(t('networkLoggingPartial'))}</p>` : ''}</div>`;
}

function networkTCPHelpButtonHTML(id) {
  return `<button type="button" class="button scanner-more-info small" data-action="infra-network-tcp-help" data-id="${esc(id || '')}">${icon('info')}${esc(t('networkTCPSetup'))}</button>`;
}

function networkTCPHelpHTML(project) {
  const query = project?.cloud_project ? '?project=' + encodeURIComponent(project.cloud_project) : '';
  const link = (href,label) => `<a class="text-link" href="${href}" target="_blank" rel="noreferrer">${esc(t(label))} ↗</a>`;
  return `<p>${esc(t('networkTCPIntro'))}</p><ol>${['networkTCPStep1','networkTCPStep2','networkTCPStep3','networkTCPStep4'].map(key=>`<li>${esc(t(key))}</li>`).join('')}</ol><p>${link('https://console.cloud.google.com/networking/vpc-flow-logs' + query,'cloudOpenConsole')} · ${link('https://docs.cloud.google.com/vpc/docs/using-flow-logs','networkLoggingGuide')}</p><h3>${esc(t('networkTCPVerifyTitle'))}</h3><p>${esc(t('networkTCPVerify'))}</p><p>${esc(t('networkTCPLimits'))}</p><p class="form-note cloud-permissions-note">${esc(t('networkLoggingReadOnly'))}</p>`;
}

function renderNetworkLoggingPanel(project) {
  const panel = $('#infra-network-logging');
  if (!panel) return;
  const id = panel.dataset?.project || '';
  if (id && project?.id && id !== project.id) return;
  // Input handlers may still hold the project object used when the form opened.
  // Polling and completed checks update the current snapshot independently.
  if (id) project = infrastructureState.projects?.find(project=>project.id === id) || project;
  panel.outerHTML = networkLoggingPanelHTML(project,!!$('#infra-project-form'));
}

function networkLoggingHelpHTML(project) {
  const query = project?.cloud_project ? '?project=' + encodeURIComponent(project.cloud_project) : '';
  const link = (href,label) => `<a class="text-link" href="${href}" target="_blank" rel="noreferrer">${esc(t(label))} ↗</a>`;
  return `<p>${esc(t('networkLoggingHelpIntro'))}</p><p>${link('https://console.cloud.google.com/home/dashboard' + query,'cloudOpenConsole')}</p><h3>${esc(t('infraSource_vpc_flow'))}</h3><ol>${['networkLoggingFlowStep1','networkLoggingFlowStep2','networkLoggingFlowStep3'].map(key=>`<li>${esc(t(key))}</li>`).join('')}</ol><p>${link('https://docs.cloud.google.com/vpc/docs/using-flow-logs','networkLoggingGuide')}</p><details><summary>${esc(t('networkTCPTitle'))}</summary>${networkTCPHelpHTML(project)}</details><h3>${esc(t('infraSource_firewall'))}</h3><ol>${['networkLoggingFirewallStep1','networkLoggingFirewallStep2','networkLoggingFirewallStep3'].map(key=>`<li>${esc(t(key))}</li>`).join('')}</ol><p>${link('https://docs.cloud.google.com/firewall/docs/manage-vpc-firewall-rules-logging','networkLoggingGuide')}</p><h3>${esc(t('networkLoggingTroubleshootTitle'))}</h3><p>${esc(t('networkLoggingTroubleshoot'))}</p><p>${esc(t('networkLoggingPermissions'))}</p><p class="form-note">${esc(t('networkLoggingScope'))}</p><p class="form-note cloud-permissions-note">${esc(t('networkLoggingReadOnly'))}</p>`;
}

function openNetworkLoggingHelp(id, tcp = false) {
  const project = infrastructureState.projects?.find(project=>project.id === id) || {cloud_project:$('#infra-project-form') ? cloudConnectionInput().project : ''};
  $('#database-info-title').textContent = t(tcp ? 'networkTCPTitle' : 'networkLoggingTitle');
  $('#database-info-body').innerHTML = tcp ? networkTCPHelpHTML(project) : networkLoggingHelpHTML(project);
  showDialog($('#database-info-dialog'));
}

async function checkNetworkLogging(id) {
  const key = networkLoggingKey(id), workspace = infrastructureWorkspace || state?.data_directory;
  const project = infrastructureState.projects?.find(project=>project.id === id);
  if (!id || networkLoggingOperations.has(key) || changingDataDirectory) return;
  if (!networkLoggingEditorReady(project)) {
    networkLoggingErrors.set(key,t('networkLoggingSaveFirst'));
    renderNetworkLoggingPanel(project);
    return;
  }
  const operation = {id,workspace}, previous = project?.network_logging;
  networkLoggingOperations.set(key,operation);
  networkLoggingErrors.delete(key);networkLoggingFeedback.delete(key);
  renderNetworkLoggingPanel(project);
  try {
    const report = await invoke('CheckInfrastructureNetworkLogging',id);
    if (networkLoggingOperations.get(key) !== operation || operation.cancelling || key !== networkLoggingKey(id) || changingDataDirectory) return;
    const current = infrastructureState.projects?.find(project=>project.id === id);
    if (!current || current.cloud_project !== report?.project || current.revision !== report?.project_revision) {
      networkLoggingErrors.set(key,t('error_infra_conflict'));
      return;
    }
    if (!report.checked_at || !Number.isFinite(new Date(report.checked_at).getTime())) {
      networkLoggingErrors.set(key,t('error_infra_response'));
      return;
    }
    const unchanged = previous?.project === report.project && previous?.project_revision === report.project_revision &&
      ['vpc_flow','firewall','tcp_connection'].every(kind => sameSnapshotValue(previous[kind],report[kind]));
    current.network_logging = report;
    networkLoggingFeedback.set(key,unchanged ? 'unchanged' : 'updated');
    if (route()[0] === 'infrastructure' && route()[1] === id) toast(networkLoggingResultMessage(unchanged ? 'unchanged' : 'updated'));
  } catch (error) {
    if (networkLoggingOperations.get(key) === operation && key === networkLoggingKey(id) && !operation.cancelling) networkLoggingErrors.set(key,formatError(error));
  } finally {
    if (networkLoggingOperations.get(key) === operation && !operation.cancelling) networkLoggingOperations.delete(key);
    if (key === networkLoggingKey(id)) renderNetworkLoggingPanel(infrastructureState.projects?.find(project=>project.id === id));
  }
}

async function cancelNetworkLogging(id) {
  const key = networkLoggingKey(id), operation = networkLoggingOperations.get(key);
  if (!operation || operation.cancelling) return;
  operation.cancelling = true;renderNetworkLoggingPanel();
  try {
    await invoke('CancelInfrastructureNetworkLogging',id);
    if (key === networkLoggingKey(id) && networkLoggingOperations.get(key) === operation) networkLoggingFeedback.set(key,'cancelled');
  }
  catch (error) {if (key === networkLoggingKey(id)) networkLoggingErrors.set(key,formatError(error));}
  finally {if (networkLoggingOperations.get(key) === operation) {networkLoggingOperations.delete(key);if (key === networkLoggingKey(id)) renderNetworkLoggingPanel();}}
}

function infrastructureStatus(project) {
  const run = project.run;
  const key = run?.status === 'running' && run.phase === 'verification' ? 'infraVerifying' : run?.verification_only && run.status === 'complete' ? 'infraVerificationComplete' : run ? 'infraStatus_' + run.status : 'infraNotAssessed';
  return pill(t(key), run?.status === 'running' ? 'running pulse' : run?.status === 'complete' ? '' : 'review');
}

function infrastructureVerificationStatus(finding) {
  if (finding.artifact) return 'digest_matched';
  return ['firewall','public_iam'].includes(finding.rule) ? finding.verification?.status || 'not_checked' : 'not_applicable';
}

function infrastructureVerificationHTML(finding, detail = false) {
  if (finding.artifact) return pill(t('infraDigestMatched'),'confirmed') + (detail ? `<p class="form-note">${esc(t('infraArtifactMatchHint'))}</p>${infrastructureArtifactDetailsHTML(finding.artifact)}` : '');
  const status = infrastructureVerificationStatus(finding), verification = finding.verification;
  const badge = pill(t('infraVerification_' + status), ['unknown','conditional'].includes(status) ? 'review' : status === 'confirmed' ? 'confirmed' : '');
  if (finding.network_evidence) return badge + (detail ? infrastructureNetworkEvidenceHTML(finding.network_evidence, finding.threshold) : '');
  if (finding.traffic_evidence) return badge + (detail ? infrastructureTrafficEvidenceHTML(finding.traffic_evidence) : '');
  if (finding.exposure_evidence) return badge + (detail ? infrastructureExposureEvidenceHTML(finding.exposure_evidence) : '');
  if (finding.runtime_evidence) return badge + (detail ? infrastructureRuntimeEvidenceHTML(finding.runtime_evidence) : '');
  if (finding.exec_evidence) return badge + (detail ? infrastructureExecEvidenceHTML(finding.exec_evidence) : '');
  if (finding.kubernetes_evidence) return badge + (detail ? infrastructureKubernetesEvidenceHTML(finding.kubernetes_evidence) : '');
  if (finding.audit_evidence) return badge + (detail ? `<p class="form-note">${esc(t('infraAuditVerificationHint'))}</p>${infrastructureAuditEvidenceHTML(finding.audit_evidence)}` : '');
  if (finding.threshold) return badge + (detail ? `<p class="form-note">${esc(t('infraThresholdVerificationHint'))}</p>` : '');
  const checked = verification?.checked_at ? `<small>${esc(t('infraCheckedAt'))}: ${esc(fmtDate(verification.checked_at))}</small>` : '';
  if (!detail) return badge + checked;
  const reason = verification?.reason ? t('infraVerificationReason_' + verification.reason) : t(status === 'not_applicable' ? 'infraVerificationNotApplicableHint' : 'infraVerificationNotCheckedHint');
  const previous = ['unknown','conditional'].includes(status) && validDate(verification?.last_success_at)
    ? `<p class="form-note">${esc(t('infraPreviousVerification'))}: ${esc(t('infraVerification_' + verification.last_success_status))} · ${esc(fmtDate(verification.last_success_at))}</p>` : '';
  return `<section class="infra-verification-detail"><h3>${esc(t('infraCurrentConfiguration'))}</h3><div>${badge}${checked}</div><p>${esc(reason)}</p>${previous}<p class="form-note">${esc(t('infraVerificationScopeHint'))}</p></section>`;
}

function infrastructureVerificationProgressHTML(run) {
  if (!run || (!run.phase && !run.verification_total)) return '';
  if (run.phase === 'logs') return `<p class="form-note">${esc(t('infraVerificationAfterLogs'))}</p>`;
  return `<div class="infra-verification-progress"><label class="infra-budget"><span>${esc(t('infraConfigurationChecks'))}: ${run.verification_processed || 0} / ${run.verification_total || 0}</span><progress value="${run.verification_processed || 0}" max="${Math.max(1,run.verification_total || 0)}"></progress></label><div class="detail-tags">${pill(t('infraVerification_confirmed') + ': ' + (run.verification_confirmed || 0),'confirmed')}${pill(t('infraVerification_not_present') + ': ' + (run.verification_not_present || 0))}${pill(t('infraVerification_unknown') + ': ' + (run.verification_unknown || 0),'review')}</div><p class="form-note">${esc(t('infraVerificationScopeHint'))}</p></div>`;
}

function renderInfrastructure() {
  synchronizeInfrastructureWorkspace();
  const [, id, view] = route();
  if (id === 'new') {renderInfrastructureEditor(); return;}
  if (!infrastructureLoaded || (infrastructureSelection() && infrastructureSelection() !== infrastructureSelected)) {
    $('#main').innerHTML = heading(t('infrastructure')) + `<p id="infra-load-status" role="status">${esc(t('infraLoading'))}</p>`;
    if (!infrastructurePending) void pollInfrastructure(true);
    return;
  }
  if (id) {
    const project = infrastructureState.projects.find(project => project.id === id);
    if (!project) {$('#main').innerHTML = heading(t('infrastructure')) + `<p>${esc(t('error_infra_not_found'))}</p>`; return;}
    if (view === 'edit') {renderInfrastructureEditor(project); return;}
    if (view === 'delete') {renderInfrastructureDeletion(project); return;}
    if (view === 'exposure') { renderPublicExposurePage(project); return; }
    if(view==='map'){renderNetworkMapPage(project);return;}
    const actions = `<a class="button secondary" href="#infrastructure/${esc(id)}/edit">${icon('edit')}${esc(t('editProject'))}</a><button type="button" class="button secondary" data-action="infra-rule-catalog">${icon('info')}${esc(t('infraRuleCatalog'))}</button>`;
    $('#main').innerHTML = heading(project.name, project.description, actions) +
      `<div class="detail-tags">${pill('GCP · ' + project.cloud_project)}${project.environment ? pill(projectContextLabel('environment',project.environment)) : ''}${project.criticality ? pill(t('projectCriticality') + ': ' + projectContextLabel('criticality',project.criticality)) : ''}</div>${publicExposureTabs(project,false)}<p class="form-note">${esc(t('infraCoverageHint'))}</p><div id="infra-run">${infrastructureRunHTML(project)}</div><div class="infra-filters form-grid"><label><span>${esc(t('infraSearchLabel'))}</span><input type="search" id="infra-search" value="${esc(infrastructureFilter.search)}" placeholder="${esc(t('infraSearch'))}"></label><label><span>${esc(t('severity'))}</span><select id="infra-severity"><option value="">${esc(t('anySeverity'))}</option>${findingSeverities.map(severity => `<option value="${severity}" ${severity === infrastructureFilter.severity ? 'selected' : ''}>${esc(t(severityKey(severity)))}</option>`).join('')}</select></label><label><span>${esc(t('infraCategory'))}</span><select id="infra-category-filter">${infrastructureCategoryOptions(infrastructureFilter.category)}</select></label><label><span>${esc(t('infraEvidenceVerification'))}</span><select id="infra-verification-filter"><option value="">${esc(t('infraAllVerification'))}</option>${['confirmed','not_present','conditional','unknown','not_checked','digest_matched'].map(value=>`<option value="${value}" ${infrastructureFilter.verification === value ? 'selected' : ''}>${esc(t('infraVerification_' + value))}</option>`).join('')}</select></label></div><div id="infra-results">${infrastructureResultsHTML()}</div>`;
    $('#infra-search').addEventListener('input', event => {
      infrastructureFilter.search = event.target.value;
      infrastructurePage = 1;
      $('#infra-results').innerHTML = infrastructureResultsHTML();
    });
    $('#infra-severity').addEventListener('change', event => {
      infrastructureFilter.severity = event.target.value;
      infrastructurePage = 1;
      $('#infra-results').innerHTML = infrastructureResultsHTML();
    });
    $('#infra-category-filter').addEventListener('change', event => {
      infrastructureFilter.category = event.target.value;
      infrastructurePage = 1;
      $('#infra-results').innerHTML = infrastructureResultsHTML();
    });
    $('#infra-verification-filter').addEventListener('change', event => {
      infrastructureFilter.verification = event.target.value;
      infrastructurePage = 1;
      $('#infra-results').innerHTML = infrastructureResultsHTML();
    });
    return;
  }
  const rows = infrastructureState.projects.map(project => `<div class="infra-project-row"><a class="project-link" href="#infrastructure/${esc(project.id)}"><strong>${esc(project.name)}</strong><small>GCP · ${esc(project.cloud_project)}${project.environment ? ' · ' + esc(projectContextLabel('environment',project.environment)) : ''}</small></a><div class="detail-tags">${pill(t('critical') + ': ' + (project.severity_counts?.CRITICAL || 0),'critical')}${pill(t('high') + ': ' + (project.severity_counts?.HIGH || 0),'high')}${infrastructureStatus(project)}</div><a class="button secondary small" href="#infrastructure/${esc(project.id)}/edit">${icon('edit')}${esc(t('editProject'))}</a></div>`).join('');
  $('#main').innerHTML = heading(t('infrastructure'), t('infraSubtitle'), `<a class="button primary" href="#infrastructure/new">${icon('plus')}${esc(t('infraAdd'))}</a>`) + `<div class="panel"><div class="panel-head"><h2>${esc(t('infraProjects'))} (${infrastructureState.projects.length})</h2></div>${rows || `<div class="empty-state"><h3>${esc(t('infraEmpty'))}</h3><p>${esc(t('infraEmptyHint'))}</p><a class="button primary" href="#infrastructure/new">${esc(t('infraAdd'))}</a></div>`}</div>`;
}

const infrastructureRunSections = new Set();

function infrastructureRunDetails(project,section,title,body,badge='') {
  const key=JSON.stringify([infrastructureWorkspace,project.id,project.run?.id||'',section]);
  return `<details class="infra-run-details" data-infra-run-section="${esc(key)}" ${infrastructureRunSections.has(key)?'open':''}><summary><span>${esc(t(title))}</span><span class="infra-run-detail-badge">${badge}</span>${icon('chevron')}</summary><div class="infra-run-details-body" tabindex="0" role="region" aria-label="${esc(t(title))}">${body}</div></details>`;
}

// Native disclosures retain their state across progress-only polling renders.
// Ignore toggle events from detached DOM nodes replaced by a newer snapshot.
document.addEventListener('toggle',event=>{
  const details=event.target;
  if(!details?.matches?.('[data-infra-run-section]')||details.isConnected===false)return;
  const key=details.dataset.infraRunSection;
  if(details.open)infrastructureRunSections.add(key);else infrastructureRunSections.delete(key);
},true);

function updateInfrastructureRun(project) {
  const container=$('#infra-run');if(!container)return;
  const positions=new Map();let focused=null;
  $$('[data-infra-run-section]',container).forEach(details=>{
    const key=details.dataset.infraRunSection;
    if(details.open)infrastructureRunSections.add(key);else infrastructureRunSections.delete(key);
    positions.set(key,$('.infra-run-details-body',details)?.scrollTop||0);
    if(details.contains(document.activeElement))focused={key,body:$('.infra-run-details-body',details)?.contains(document.activeElement)};
  });
  container.innerHTML=infrastructureRunHTML(project);
  $$('[data-infra-run-section]',container).forEach(details=>{
    const key=details.dataset.infraRunSection,body=$('.infra-run-details-body',details);
    if(body)body.scrollTop=positions.get(key)||0;
    if(key===focused?.key)(focused.body?body:$('summary',details))?.focus({preventScroll:true});
  });
}

function infrastructureRunHTML(project) {
  const run=project.run,running=run?.status==='running';
  const pausedLogs=['interrupted','failed'].includes(run?.status);
  const resumable=run&&pausedLogs&&run.revision===project.revision;
  const timedOut=run?.reason==='time_limit';
  const action=(name,key,primary=false)=>`<button type="button" class="button ${primary?'primary':'secondary'} small" data-action="infra-${name}" data-id="${esc(project.id)}">${icon(name==='start'?'search':'clock')}${esc(t(key))}</button>`;
  const controls=running?action('pause','infraPause'):resumable&&timedOut?action('resume','infraResume',true)+action('start','infraStartNewAssessment'):action('start','infraAnalyze',true)+(pausedLogs?'':action('verify','infraVerifyCurrent'))+(resumable?action('resume','infraResume'):'');
  const head=`<div class="panel-head"><div class="infra-run-title"><h2>${esc(t(run?.verification_only?'infraLatestVerification':'infraLatestRun'))}</h2>${infrastructureStatus(project)}</div><div class="infra-actions">${controls}</div></div>`;
  const safety=infrastructureRunDetails(project,'safety','infraRunDataSafety',`<p class="form-note">${esc(t('infraNoRawLogs'))}</p>`,`<span>${esc(t('infraRunSafetyShort'))}</span>`);
  if(!run)return `<section class="panel infra-run infra-run-compact">${head}<div class="infra-run-body"><p class="form-note">${esc(t('infraNotAssessed'))}</p>${safety}</div></section>`;

  const reason=timedOut?t(resumable?'infraTimeLimitResumable':'infraTimeLimitLegacy'):run.failure?messageText(run.failure):run.reason?t('infraReason_'+run.reason):'';
  const limited=run.status==='partial'||!!reason||['limited','unavailable'].includes(run.tcp_prefetch?.status)||['network_unknown','network_skipped','threshold_skipped','images_unknown','verification_unknown','rbac_skipped','exec_skipped','runtime_skipped','exposure_skipped','tls_unassessed','volume_unassessed','beacon_unassessed','traffic_limited','iam_changes_skipped'].some(key=>Number(run[key])>0);
  const shortStatus=timedOut?t(resumable?'infraRunTimeResume':'infraRunTimeRestart'):run.failure?t('infraRunFailedShort'):run.reason?t('infraRunCoverageShort'):project.needs_assessment?t('infraRunNeedsAssessmentShort'):'';
  const notice=shortStatus?`<div class="infra-run-notice" role="status">${icon(timedOut?'clock':'info')}<span>${esc(shortStatus)}</span>${timedOut?`<a class="text-link" href="#infrastructure/${esc(project.id)}/edit">${esc(t('infraRunAdjustLimitsShort'))}</a>`:''}</div>`:'';
  const metric=(label,value,detail='')=>`<div class="infra-run-metric"><dt>${esc(t(label))}</dt><dd><strong>${esc(value)}</strong>${detail?`<small>${esc(detail)}</small>`:''}</dd></div>`;
  const number=value=>Number(value||0).toLocaleString(formatLocale());
  const metrics=`<dl class="infra-run-metrics">${run.verification_only?metric('infraConfigurationChecks',Number(run.verification_processed||0),' / '+Number(run.verification_total||0)):metric('infraEvents',number(run.processed),' / '+number(project.max_events))}${metric('infraDownloaded',(Number(run.bytes||0)/1048576).toFixed(2)+' MiB',' / '+Number(project.max_mib||0)+' MiB')}${metric('infraUniqueFindings',number(project.finding_count))}${metric('infraTimeBudget',Number(project.max_minutes||0)+' '+t('infraMinutes'))}</dl>`;
  const used=Math.min(100,Math.max(0,Math.round(Number(run.processed||0)/Math.max(1,Number(project.max_events||0))*100)));
  const budget=run.verification_only?'':`<div class="infra-budget"><div class="infra-budget-caption"><span>${esc(t('infraBudgetUsed'))}</span><strong>${used}%</strong></div><progress value="${Number(run.processed||0)}" max="${Math.max(1,Number(project.max_events||0))}" aria-label="${esc(t('infraBudgetUsed'))}"></progress></div>`;
  const needs=project.needs_assessment?`<p class="form-note">${esc(t(resumable&&timedOut?'infraTimeLimitContinue':'infraNeedsAssessment'))}</p>`:'';
  const diagnostics=`${reason?`<p class="form-note" role="status">${esc(reason)}</p>${timedOut?`<a class="text-link" href="#infrastructure/${esc(project.id)}/edit">${esc(t('infraAdjustLimits'))}</a>`:''}`:''}${needs}${run.rbac_checked||run.rbac_skipped?`<p class="form-note">${esc(t('infraRBACProgress').replace('{checked}',run.rbac_checked||0).replace('{skipped}',run.rbac_skipped||0))}</p>`:''}${infrastructureExecProgressHTML(run)}${infrastructureRuntimeProgressHTML(run)}${infrastructureExposureProgressHTML(run)}${infrastructureTrafficProgressHTML(run)}${infrastructureTCPPrefetchHTML(run)}${infrastructureWindowProgressHTML(run,project)}${infrastructureVerificationProgressHTML(run)}${infrastructureArtifactProgressHTML(run)}`;
  const details=infrastructureRunDetails(project,'coverage','infraRunCoverageDetails',diagnostics,limited?pill(t('infraRunCoverageReview'),'review'):'');
  const period=run.verification_only?`${t('infraCheckedAt')}: ${fmtDate(run.started_at)}`:`${fmtDate(run.from)} — ${fmtDate(run.to)}`;
  return `<section class="panel infra-run infra-run-compact">${head}<div class="infra-run-body"><p class="infra-run-period">${esc(period)}</p>${metrics}${budget}${notice}${details}${safety}</div></section>`;
}

function infrastructurePriorityRated(finding) {
  return finding.priority ? finding.priority.rated === true : finding.severity !== 'UNKNOWN' && Number.isFinite(finding.score) && finding.score > 0;
}

function infrastructurePriorityText(finding) {
  return infrastructurePriorityRated(finding) ? esc(finding.score) + ' / 100' : esc(t('infraUnrated'));
}

function infrastructureThresholdEvidenceText(threshold) {
  return t(threshold.metric === 'distinct_destination_ports' ? 'infraPortScanThresholdEvidence' : 'infraThresholdEvidence').replace('{count}',threshold.count).replace('{seconds}',threshold.seconds).replace('{limit}',threshold.limit);
}

function infrastructurePriorityHTML(finding) {
  const priority = finding.priority;
  const components = (priority?.components || []).map(component=>{
    const points = Number(component.points);
    const value = Number.isInteger(points) ? (points > 0 ? '+' : '') + points : '—';
    return `<div><dt>${esc(t('infraPriority_' + component.code))}</dt><dd>${esc(value)}</dd></div>`;
  }).join('');
  const threshold = finding.threshold;
  const evidence = threshold ? infrastructureThresholdEvidenceText(threshold) : '';
  return `<details class="infra-priority" open><summary>${esc(t('infraPriorityExplanation'))}</summary><p class="form-note">${esc(t('infraRuleVersion'))}: ${esc(finding.rule_version || '—')}${priority?.version ? ' · ' + esc(priority.version) : ''}</p>${components ? `<dl class="infra-priority-components">${components}</dl>` : `<p class="form-note">${esc(t(infrastructurePriorityRated(finding) ? 'infraLegacyPriorityHint' : 'infraUnratedHint'))}</p>`}<p><strong>${esc(t('infraRisk'))}: ${infrastructurePriorityText(finding)}</strong></p>${threshold ? `<p class="form-note">${esc(evidence)}</p><p class="form-note">${esc(fmtDate(threshold.from))} — ${esc(fmtDate(threshold.to))}</p><p class="form-note">${esc(t(threshold.metric === 'distinct_destination_ports' ? 'infraPortScanGrouping' : 'infraThresholdGrouping'))}</p>` : ''}<p class="form-note">${esc(t('infraScoringHint'))}</p></details>`;
}

function infrastructureWindowProgressHTML(run,project) {
  if (!run || !['infra-2','infra-3','infra-4','infra-5','infra-6','infra-7','infra-8','infra-9','infra-10','infra-11','infra-12','infra-13','infra-14','infra-15','infra-16'].includes(run.rules) || run.verification_only) return '';
  const message = t('infraWindowProgress').replace('{evaluated}',run.threshold_evaluated || 0).replace('{skipped}',run.threshold_skipped || 0);
  const iam = t('infraIAMProgress').replace('{evaluated}',run.iam_changes_evaluated || 0).replace('{skipped}',run.iam_changes_skipped || 0);
  const network = t('infraNetworkProgress').replace('{parsed}',run.network_parsed || 0).replace('{skipped}',run.network_skipped || 0);
  const roles = ['infra-6','infra-7','infra-8','infra-9','infra-10','infra-11','infra-12','infra-13','infra-14','infra-15','infra-16'].includes(run.rules) ? `<p class="form-note">${esc(t('infraNetworkRolesProgress').replace('{requests}',run.network_requests || 0).replace('{replies}',run.network_replies || 0).replace('{unknown}',run.network_unknown || 0))}</p>${run.network_unknown ? `<p class="form-note">${esc(t('infraNetworkRoleCoverage'))}</p>${['infra-7','infra-8','infra-9','infra-10','infra-11','infra-12','infra-13','infra-14','infra-15','infra-16'].includes(run.rules) ? `<p class="form-note">${esc(t('infraNetworkUnknownReasons').replace('{unresolved}',run.network_unresolved || 0).replace('{conflicting}',run.network_conflicting || 0))}</p>` : ''}${networkTCPHelpButtonHTML(project?.id)}` : ''}` : '';
  const recovered = run.network_direction_recovered ? `<p class="form-note">${esc(t('infraFirewallDirectionRecovered').replace('{count}',run.network_direction_recovered))}</p>` : '';
  return `${['infra-5','infra-6','infra-7','infra-8','infra-9','infra-10','infra-11','infra-12','infra-13','infra-14','infra-15','infra-16'].includes(run.rules) && (run.network_requested || run.network_parsed || run.network_skipped) ? `<p class="form-note">${esc(network)}</p>${roles}${run.network_pending ? `<p class="form-note">${esc(t('infraNetworkPending').replace('{count}',run.network_pending))}</p>` : ''}${run.network_grouping_skipped ? `<p class="form-note">${esc(t('infraNetworkGroupingSkipped').replace('{count}',run.network_grouping_skipped))}</p>` : ''}${recovered}${run.network_skipped ? `<p class="form-note">${esc(t('infraNetworkSkipped'))}</p>` : ''}${!run.network_parsed && run.window_rules?.port_scan?.enabled !== false && run.status !== 'running' ? `<p class="form-note">${esc(t('infraNetworkNotObserved'))}</p>` : ''}` : ''}<p class="form-note">${esc(message)}</p>${run.threshold_skipped ? `<p class="form-note">${esc(t('infraWindowCoverage'))}</p>` : ''}${run.iam_changes_evaluated || run.iam_changes_skipped ? `<p class="form-note">${esc(iam)}</p>${run.iam_changes_skipped ? `<p class="form-note">${esc(t('infraIAMCoverage'))}</p>` : ''}` : ''}`;
}

function infrastructureTCPPrefetchHTML(run) {
  const progress = run?.tcp_prefetch;
  if (!progress || run.verification_only) return '';
  const counts = t('infraTCPPrefetchCounts').replace('{records}',progress.records || 0).replace('{proofs}',progress.proofs || 0);
  const reason = progress.failure ? messageText(progress.failure) : progress.reason ? t('infraTCPPrefetchReason_' + progress.reason) : '';
  return `<div class="infra-artifact-progress"><div class="detail-tags"><strong>${esc(t('infraTCPPrefetch'))}</strong>${pill(t('infraTCPPrefetch_' + progress.status),['limited','unavailable'].includes(progress.status) ? 'partial' : progress.status === 'running' ? 'running' : '')}</div><p class="form-note">${esc(counts)}</p>${reason ? `<p class="form-note" role="status">${esc(reason)}</p>` : ''}${progress.cache_at_capacity ? `<p class="form-note">${esc(t('infraTCPPrefetchCacheLimit'))}</p>` : ''}<p class="form-note">${esc(t('infraTCPPrefetchHint'))}</p></div>`;
}

function infrastructureNetworkEvidenceHTML(evidence, threshold) {
  const field = (key,value) => `<div><dt>${esc(t(key))}</dt><dd>${esc(value)}</dd></div>`;
  const role = evidence.role ? `${field('infraNetworkRole',t('infraNetworkRole_' + evidence.role))}${field('infraNetworkRoleSource',t('infraNetworkRoleSource_' + evidence.role_source))}` : '';
  const legacy = !evidence.role ? `<p class="form-note">${esc(t('infraNetworkLegacyRole'))}</p>` : '';
  const recovered = evidence.direction_source === 'firewall_rule' ? `<p class="form-note">${esc(t('infraFirewallDirectionEvidence'))}</p>` : '';
  return `<section class="infra-network-evidence"><h3>${esc(t('infraNetworkEvidence'))}</h3>${threshold ? `<p><strong>${esc(infrastructureThresholdEvidenceText(threshold))}</strong></p>` : ''}<dl class="storage-paths infra-network-fields">${field('infraNetworkSource',t('infraSource_' + evidence.source))}${field('infraNetworkProtocol',t('infraNetworkProtocol_' + evidence.protocol))}${field('infraNetworkDirection',t('infraNetworkDirection_' + evidence.direction))}${field('infraNetworkDisposition',t('infraNetworkDisposition_' + evidence.disposition))}${role}${field('infraNetworkSourceFingerprint',String(evidence.source_fingerprint || '').slice(0,16))}${field('infraNetworkDestinationFingerprint',String(evidence.destination_fingerprint || '').slice(0,16))}</dl>${recovered}${legacy}<p class="form-note">${esc(t('infraPortScanCoverage'))}</p></section>`;
}

const infrastructureTrafficDefaults = {
  beacon:{enabled:true,connections:6,window_seconds:600,min_interval_seconds:10,jitter_percent:20},
  volume:{enabled:true,window_seconds:300,min_mib:100,multiplier:4,baseline_windows:3},
};

function infrastructureRuleToggle(name,key,enabled,shortKey=key,value) {
  return `<label class="check-row infra-rule-toggle" title="${esc(t(key))}"><span>${esc(t(shortKey))}</span><input type="checkbox" name="${esc(name)}" ${value===undefined?'':`value="${esc(value)}" `}${enabled?'checked':''} role="switch" aria-label="${esc(t(key))}"></label>`;
}

function infrastructureRuleHeader(group,key) {
  return `<div class="infra-rule-group-head"><h3>${esc(t(key))}</h3><button type="button" class="button scanner-more-info small" data-action="infra-rule-help" data-rule-group="${group}">${icon('info')}${esc(t('scannerMoreInfo'))}</button></div>`;
}

function infrastructureAnalysisSettingsHTML(project) {
  const sources=project.sources||['audit','application'];
  const switches=['audit','application','vpc_flow','firewall'].map(source=>infrastructureRuleToggle('sources','infraSource_'+source,sources.includes(source),'infraSource_'+source,source)).join('');
  return `<section class="infra-rule-group infra-analysis-settings">${infrastructureRuleHeader('analysis','infraAnalysisSettings')}<div class="infra-analysis-grid"><label class="infra-analysis-lookback"><span>${esc(t('infraLookback'))}</span><select name="lookback_days">${[1,3,7,30].map(days=>`<option value="${days}" ${days===Number(project.lookback_days||3)?'selected':''}>${days} ${esc(t('infraDays'))}</option>`).join('')}</select></label><fieldset class="infra-log-sources"><legend>${esc(t('infraLogSources'))}</legend><div class="infra-rule-toggle-grid">${switches}</div></fieldset></div></section>`;
}

function infrastructureRuleHelpHTML(group) {
  const sections={
    analysis:[['infraAnalysisSettings','infraNetworkSourceHint']],
    window:[['infraWindowRules','infraWindowSettingsHint']],
    kubernetes:[['infraRule_kubernetes_rbac','infraRBACCoverage'],['infraRule_kubernetes_exec','infraExecCoverage'],['infraRuleRuntimeTitle','infraRuntimeCoverage']],
    exposure:[['infraExposureSettings','infraExposureCoverage']],
    traffic:[['infraTrafficSettings','infraTrafficCoverage']],
  };
  if(!sections[group])return '';
  return sections[group].map(([title,body])=>`<h3>${esc(t(title))}</h3><p>${esc(t(body))}</p>`).join('')+`<p class="form-note">${esc(t('infraRuleEditsHint'))}</p>`;
}

function openInfrastructureRuleHelp(group) {
  const html=infrastructureRuleHelpHTML(group);if(!html)return;
  $('#database-info-title').textContent=t('infraRuleHelpTitle');
  $('#database-info-body').innerHTML=html;
  showDialog($('#database-info-dialog'));
}

function infrastructureKubernetesRulesHTML(project) {
  return `<section class="infra-rule-group">${infrastructureRuleHeader('kubernetes','infraRBACSettings')}<input type="hidden" name="rbac_present" value="1"><input type="hidden" name="exec_present" value="1"><div class="infra-rule-toggle-grid">${infrastructureRuleToggle('kubernetes_rbac','infraRule_kubernetes_rbac',project.kubernetes_rbac!==false,'infraRuleShortRBAC')}${infrastructureRuleToggle('kubernetes_exec','infraRule_kubernetes_exec',project.kubernetes_exec!==false,'infraRuleShortExec')}${infrastructureRuntimeRulesHTML(project)}</div></section>`;
}

function revealInfrastructureSetting(event) {
  let parent=event.target.parentElement;
  while(parent&&parent!==event.currentTarget){if(parent.tagName==='DETAILS')parent.open=true;parent=parent.parentElement;}
}

function infrastructureTrafficRulesHTML(project) {
  const fields={beacon:[['connections','infraBeaconConnections',4,32],['window_seconds','infraWindowSeconds',60,3600],['min_interval_seconds','infraBeaconInterval',5,300],['jitter_percent','infraBeaconJitter',0,50]],volume:[['window_seconds','infraWindowSeconds',60,3600],['min_mib','infraTrafficMinMiB',1,1048576],['multiplier','infraTrafficMultiplier',2,20],['baseline_windows','infraTrafficBaseline',2,12]]};
  return `<section class="infra-rule-group">${infrastructureRuleHeader('traffic','infraTrafficSettings')}<input type="hidden" name="traffic_present" value="1"><div class="infra-rule-config-list">${Object.entries(fields).map(([rule,items])=>{
    const values={...infrastructureTrafficDefaults[rule],...project.traffic_rules?.[rule]};
    return `<div class="infra-rule-config">${infrastructureRuleToggle('traffic_'+rule+'_enabled',rule==='beacon'?'infraRule_potential_c2_beaconing':'infraRule_egress_volume_anomaly',values.enabled,rule==='beacon'?'infraRuleShortBeacon':'infraRuleShortVolume')}<details class="infra-rule-thresholds"><summary>${esc(t('infraTrafficThresholds'))}${icon('chevron')}</summary><div class="form-grid">${items.map(([field,label,min,max])=>`<label><span>${esc(t(label))}</span><input type="number" name="traffic_${rule}_${field}" min="${min}" max="${max}" step="1" value="${esc(values[field])}" required></label>`).join('')}</div></details></div>`;
  }).join('')}</div></section>`;
}

function infrastructureTrafficInput(data) {
  if (data.get('traffic_present') !== '1') return undefined;
  return Object.fromEntries(Object.entries(infrastructureTrafficDefaults).map(([rule,defaults])=>[rule,Object.fromEntries(Object.entries(defaults).map(([field,value])=>[field,field === 'enabled' ? data.get('traffic_' + rule + '_' + field) === 'on' : Number(data.get('traffic_' + rule + '_' + field) ?? value)]))]));
}

function infrastructureTrafficProgressHTML(run) {
  if (!['infra-13','infra-14','infra-15','infra-16'].includes(run?.rules) || run.verification_only || run.traffic_rules && !run.traffic_rules.beacon?.enabled && !run.traffic_rules.volume?.enabled) return '';
  const volume = ['infra-14','infra-15','infra-16'].includes(run.rules) ? `<p class="form-note">${esc(t('infraTrafficVolumeProgress').replace('{windows}',run.traffic_volume_windows || 0).replace('{comparisons}',run.traffic_volume_comparisons || 0).replace('{delayed}',run.traffic_delayed || 0))}</p>` : '';
  const bounds = ['infra-15','infra-16'].includes(run.rules) ? `<p class="form-note">${esc(t('infraTrafficBoundsProgress').replace('{bounded}',run.traffic_bounded || 0).replace('{connections}',run.traffic_connection_only || 0))}</p>` : '';
  const beacon = run.rules === 'infra-16' ? `<p class="form-note">${esc(t('infraBeaconMeasurementProgress').replace('{evaluated}',run.beacon_evaluated || 0).replace('{comparisons}',run.beacon_comparisons || 0).replace('{peak}',run.beacon_peak || 0).replace('{pending}',run.beacon_pending || 0).replace('{excluded}',run.beacon_excluded || 0))}</p>` : '';
  return `${volume}${bounds}${beacon}<p class="form-note">${esc(t('infraTrafficProgress').replace('{checked}',run.traffic_checked || 0).replace('{skipped}',run.traffic_skipped || 0).replace('{beacon}',run.beacon_unassessed || 0).replace('{volume}',run.volume_unassessed || 0))}</p><p class="form-note">${esc(t('infraTrafficStateProgress').replace('{warmup}',run.traffic_warmup || 0).replace('{late}',run.traffic_late || 0).replace('{limited}',run.traffic_limited || 0))}</p>`;
}

function infrastructureTrafficEvidenceHTML(evidence) {
  const message=evidence.kind === 'periodic_outbound'
    ? t(evidence.measurement_time ? 'infraBeaconMeasurementEvidence' : 'infraBeaconEvidence').replace('{count}',evidence.samples).replace('{seconds}',evidence.seconds).replace('{interval}',(Number(evidence.median_millis)/1000).toFixed(3)).replace('{jitter}',evidence.jitter_percent)
    : t(evidence.conservative_bounds ? 'infraVolumeBoundsEvidence' : 'infraVolumeEvidence').replace('{upper}',(Number(evidence.sampled_bytes_upper)/1048576).toFixed(2)).replace('{mib}',(Number(evidence.sampled_bytes)/1048576).toFixed(2)).replace('{baseline}',(Number(evidence.baseline_bytes)/1048576).toFixed(2)).replace('{windows}',evidence.baseline_windows).replace('{multiplier}',evidence.multiplier).replace('{seconds}',evidence.seconds);
  return `<section class="infra-audit-evidence"><h3>${esc(t('infraTrafficEvidence'))}</h3><p>${esc(message)}</p><p class="form-note">${esc(t('infraTrafficHistorical'))}</p></section>`;
}

function infrastructureExposureRulesHTML(project) {
  const settings={public_ip:true,open_port:true,missing_tls:true,...project.exposure_rules};
  const labels={public_ip:'infraRuleShortIP',open_port:'infraRuleShortPort',missing_tls:'infraRuleShortTLS'};
  return `<section class="infra-rule-group">${infrastructureRuleHeader('exposure','infraExposureSettings')}<input type="hidden" name="exposure_present" value="1"><div class="infra-rule-toggle-grid">${Object.keys(labels).map(id=>infrastructureRuleToggle('exposure_'+id,'infraExposureRule_'+id,settings[id],labels[id])).join('')}</div></section>`;
}

function infrastructureExposureProgressHTML(run) {
  if (!['infra-12','infra-13','infra-14','infra-15','infra-16'].includes(run?.rules) || run.verification_only || run.exposure_rules && !Object.values(run.exposure_rules).some(Boolean)) return '';
  return `<p class="form-note">${esc(t('infraExposureProgress').replace('{checked}',run.exposure_checked || 0).replace('{skipped}',run.exposure_skipped || 0).replace('{tls}',run.tls_unassessed || 0))}</p>`;
}

function infrastructureExposureEvidenceHTML(evidence) {
  return `<section class="infra-audit-evidence"><h3>${esc(t('infraExposureEvidence'))}</h3><p>${esc(t('infraExposureSource_' + evidence.source))} · ${esc(t('infraExposureProtocol_' + evidence.protocol))} · ${esc(t('infraExposureService_' + evidence.service))}</p><p>${esc(t('infraExposureReach_' + evidence.reachability))}</p><p>${esc(t(evidence.endpoint_public ? 'infraExposurePublicEndpoint' : 'infraExposureEndpointUnknown'))} · ${esc(t('infraExposureTLS_' + evidence.tls))}</p><p class="form-note">${esc(t('infraExposureHistorical'))}</p></section>`;
}

function infrastructureRuntimeRulesHTML(project) {
  const settings={namespace_entry:true,token_read:true,defense_evasion:true,...project.kubernetes_runtime};
  const labels={namespace_entry:'infraRuleShortNamespace',token_read:'infraRuleShortToken',defense_evasion:'infraRuleShortDefense'};
  return `<input type="hidden" name="runtime_present" value="1">${Object.keys(labels).map(id=>infrastructureRuleToggle('runtime_'+id,'infraRule_kubernetes_runtime_'+id,settings[id],labels[id])).join('')}`;
}

function infrastructureRuntimeProgressHTML(run) {
  if (!['infra-11','infra-12','infra-13','infra-14','infra-15','infra-16'].includes(run?.rules) || run.verification_only || run.kubernetes_runtime && !Object.values(run.kubernetes_runtime).some(Boolean)) return '';
  return `<p class="form-note">${esc(t('infraRuntimeProgress').replace('{checked}',run.runtime_checked || 0).replace('{skipped}',run.runtime_skipped || 0))}</p>`;
}

function infrastructureRuntimeEvidenceHTML(evidence) {
  return `<section class="infra-audit-evidence"><h3>${esc(t('infraRuntimeEvidence'))}</h3><p>${esc(t('infraRuntimeSignal_' + evidence.signal))}</p><p>${esc(t('infraExecOperation_' + evidence.operation))} · ${esc(t('infraRuntimeSource_' + evidence.source))}</p><p class="form-note">${esc(t('infraRuntimeHistorical'))}</p></section>`;
}

function infrastructureExecProgressHTML(run) {
  if (!['infra-10','infra-11','infra-12','infra-13','infra-14','infra-15','infra-16'].includes(run?.rules) || run.verification_only || run.kubernetes_exec === false) return '';
  return `<p class="form-note">${esc(t('infraExecProgress').replace('{checked}',run.exec_checked || 0).replace('{skipped}',run.exec_skipped || 0))}</p>`;
}

function infrastructureExecEvidenceHTML(evidence) {
  return `<section class="infra-audit-evidence"><h3>${esc(t('infraExecEvidence'))}</h3><p>${esc(t('infraExecOperation_' + evidence.operation))} · ${esc(t('infraExecOutcome_' + evidence.outcome))}</p><p class="form-note">${esc(t('infraExecHistorical'))}</p></section>`;
}

function infrastructureKubernetesEvidenceHTML(evidence) {
  const classes=(evidence.classes || []).map(value=>esc(t('infraRBACClass_' + value))).join(' · ');
  return `<section class="infra-audit-evidence"><h3>${esc(t('infraRBACEvidence'))}</h3><p>${esc(t('infraRBACOperation_' + evidence.operation))} · ${esc(evidence.kind)} · ${esc(t('infraRBACScope_' + evidence.scope))}</p><p>${classes}</p>${evidence.self_binding ? `<p>${esc(t('infraRBACSelf'))}</p>` : ''}${evidence.names_restricted ? `<p>${esc(t('infraRBACRestricted'))}</p>` : ''}<p class="form-note">${esc(t('infraRBACHistorical'))}</p></section>`;
}

function infrastructureAuditEvidenceHTML(evidence) {
  const classes = (evidence.role_classes || []).map(value => esc(t('infraIAMClass_' + value))).join(', ');
  return `<section class="infra-audit-evidence"><h3>${esc(t('infraAuditEvidence'))}</h3><p>${esc(t('infraAuditSource_' + evidence.source))}</p>${classes ? `<p>${esc(t('infraIAMRoleClasses'))}: ${classes}</p>` : ''}${evidence.self_grant ? `<p>${esc(t('infraIAMSelfGrant'))}</p>` : ''}${evidence.conditional ? `<p class="form-note">${esc(t('infraIAMConditional'))}</p>` : ''}${evidence.policy_kind ? `<p>${esc(t('infraPolicyKind'))}: ${esc(t('infraPolicyKind_' + evidence.policy_kind))}</p>` : ''}</section>`;
}

const infrastructureCategories = ['vulnerability','misconfiguration','secret_exposure','attack_attempt','anomaly','exposure','administrative_activity','other'];

function infrastructureCatalogRule(finding) {
  return (infrastructureState.rule_catalog?.rules || []).find(rule => rule.id === finding.rule && rule.version === finding.rule_version);
}

function infrastructureFindingCategory(finding) {
  // Resolve old presentation categories without rewriting encrypted records.
  const rule = infrastructureCatalogRule(finding) || (infrastructureState.rule_catalog?.rules || []).find(rule => rule.id === finding.rule && rule.current);
  const category = rule?.category || finding.category;
  return infrastructureCategories.includes(category) ? category : 'other';
}

function infrastructureCategoryOptions(selected = '') {
  return `<option value="">${esc(t('infraAllCategories'))}</option>` + infrastructureCategories.map(category => `<option value="${category}" ${selected === category ? 'selected' : ''}>${esc(t('infraCategory_' + category))}</option>`).join('');
}

function infrastructureRuleDocumentationHTML(rule) {
  return [['infraRuleEvidence',rule.evidence_key],['infraRuleRationale',rule.rationale_key],['infraRuleRemediation',rule.remediation_key]].map(([label,key]) => `<section class="infra-rule-guidance"><h3>${esc(t(label))}</h3><p>${esc(t(key))}</p></section>`).join('');
}

function infrastructureRuleGuidanceHTML(finding) {
  const rule = infrastructureCatalogRule(finding);
  const identity = `<p class="form-note"><strong>${esc(t('infraRuleID'))}:</strong> <code>${esc(finding.rule)}</code> · ${esc(t('infraRuleVersion'))} ${esc(finding.rule_version || '—')}</p>`;
  return identity + (rule ? infrastructureRuleDocumentationHTML(rule) : `<p class="form-note">${esc(t('infraRuleUnknown'))}</p>`);
}

function infrastructureCatalogResultsHTML(search = '', category = '', historical = false) {
  const query = search.trim().toLocaleLowerCase();
  return (infrastructureState.rule_catalog?.rules || []).filter(rule =>
    (historical || rule.current) && (!category || category === rule.category) &&
    (!query || [rule.id,t('infraRule_' + rule.id),t('infraCategory_' + rule.category),t(rule.evidence_key),t(rule.rationale_key),t(rule.remediation_key)].join(' ').toLocaleLowerCase().includes(query))
  ).map(rule => `<details class="infra-catalog-rule"><summary><span><strong>${esc(t('infraRule_' + rule.id))}</strong><small><code>${esc(rule.id)}</code> · v${esc(rule.version)} · ${esc(t(rule.current ? 'infraRuleCurrent' : 'infraRuleHistorical'))}</small></span>${pill(t('infraCategory_' + rule.category))}${rule.severity === 'SOURCE' ? pill(t('infraRuleSourceSeverity')) : pill(t(severityKey(rule.severity)),severityKey(rule.severity))}</summary><div class="infra-catalog-body">${infrastructureRuleDocumentationHTML(rule)}<details class="infra-catalog-tests"><summary>${esc(t('infraRuleTests'))}</summary><ul>${(rule.tests || []).map(test => `<li><code>${esc(test)}</code></li>`).join('')}</ul></details></div></details>`).join('') || `<p class="form-note" role="status">${esc(t('infraRuleCatalogEmpty'))}</p>`;
}

function openInfrastructureRuleCatalog() {
  $('#database-info-title').textContent = t('infraRuleCatalog');
  $('#database-info-body').innerHTML = `<p class="form-note">${esc(t('infraRuleCatalogHint'))} <code>${esc(infrastructureState.rule_catalog?.version || '')}</code></p><div class="infra-catalog-filters"><label><span>${esc(t('search'))}</span><input type="search" id="infra-catalog-search" placeholder="${esc(t('infraRuleCatalogSearch'))}"></label><label><span>${esc(t('infraCategory'))}</span><select id="infra-catalog-category">${infrastructureCategoryOptions()}</select></label></div><label class="check-row infra-catalog-history"><input type="checkbox" id="infra-catalog-historical"><span>${esc(t('infraRuleIncludeHistorical'))}</span></label><div id="infra-catalog-results">${infrastructureCatalogResultsHTML()}</div>`;
  const update = () => {$('#infra-catalog-results').innerHTML = infrastructureCatalogResultsHTML($('#infra-catalog-search').value,$('#infra-catalog-category').value,$('#infra-catalog-historical').checked);};
  $('#infra-catalog-search').addEventListener('input',update);
  $('#infra-catalog-category').addEventListener('change',update);
  $('#infra-catalog-historical').addEventListener('change',update);
  showDialog($('#database-info-dialog'),'infraRuleCatalog');
}

function infrastructureResultsHTML() {
  const search = infrastructureFilter.search.toLocaleLowerCase();
  const findings = (infrastructureState.findings || []).filter(finding =>
    (!infrastructureFilter.category || infrastructureFilter.category === infrastructureFindingCategory(finding)) &&
    (!infrastructureFilter.severity || infrastructureFilter.severity === finding.severity) &&
    (!infrastructureFilter.verification || infrastructureFilter.verification === infrastructureVerificationStatus(finding)) &&
    (!search || [t('infraRule_' + finding.rule), t('infraCategory_' + infrastructureFindingCategory(finding)), finding.resource, finding.artifact?.advisory, finding.artifact?.package, finding.artifact?.digest].join(' ').toLocaleLowerCase().includes(search)));
  const pages = Math.max(1, Math.ceil(findings.length / 100));
  infrastructurePage = Math.min(infrastructurePage, pages);
  const rows = findings.slice((infrastructurePage - 1) * 100, infrastructurePage * 100).map(finding => `<tr><td><button type="button" class="text-link" data-action="infra-finding" data-id="${esc(finding.id)}">${esc(finding.artifact?.advisory || t('infraRule_' + finding.rule))}</button>${finding.artifact?.package ? `<small>${esc(finding.artifact.package)} ${esc(finding.artifact.version || '')}</small>` : ''}<small class="infra-finding-category">${esc(t('infraCategory_' + infrastructureFindingCategory(finding)))}</small><small>${esc(t('infraResource'))}: ${esc(finding.resource)}</small></td><td>${pill(t(severityKey(finding.severity)),severityKey(finding.severity))}</td><td>${infrastructurePriorityText(finding)}<small>${esc(t('infraConfidence_' + finding.confidence))}</small></td><td>${infrastructureVerificationHTML(finding)}</td><td>${esc(finding.occurrences)}${finding.threshold ? `<small>${esc(t('infraThresholdBursts'))}</small>` : ''}</td><td>${esc(fmtDate(finding.last_seen))}</td></tr>`).join('');
  return infrastructureImagesHTML() + `<div class="panel infra-findings"><div class="panel-head"><h2>${esc(t('infraFindings'))} (${findings.length})</h2><span class="muted">${esc(t('infraInitialRules'))}</span></div>${rows ? `<div class="infra-table-scroll"><table><thead><tr>${['infraFindings','severity','infraRisk','infraEvidenceVerification','infraOccurrences','infraLastSeen'].map(key => `<th>${esc(t(key))}</th>`).join('')}</tr></thead><tbody>${rows}</tbody></table></div>` : `<div class="empty-state"><p>${esc(t('infraNoFindings'))}</p></div>`}<div class="infra-pagination"><button type="button" class="button secondary small" data-action="infra-previous" ${infrastructurePage <= 1 ? 'disabled' : ''}>←</button><span>${infrastructurePage} / ${pages}</span><button type="button" class="button secondary small" data-action="infra-next" ${infrastructurePage >= pages ? 'disabled' : ''}>→</button></div></div>`;
}

function infrastructureArtifactDetailsHTML(artifact) {
  const fields = [['infraImageDigest',artifact.digest],['infraAdvisory',artifact.advisory],['component',artifact.package],['version',artifact.version],['infraFixedVersion',artifact.fixed_version]];
  return `<dl class="storage-paths">${fields.filter(([,value]) => value).map(([label,value]) => `<div><dt>${esc(t(label))}</dt><dd>${esc(value)}</dd></div>`).join('')}</dl>`;
}

function infrastructureArtifactProgressHTML(run) {
  if (run.verification_only || (!['artifacts','done'].includes(run.phase) && !run.images_total && !run.artifact_requests)) return '';
  return `<div class="infra-artifact-progress"><label class="infra-budget"><span>${esc(t('infraDeploymentImages'))}: ${run.images_processed || 0} / ${run.images_total || 0}</span><progress value="${run.images_processed || 0}" max="${Math.max(1,run.images_total || 0)}"></progress></label><p class="form-note">${esc(t('infraImagesUnverified'))}: ${run.images_unknown || 0} · ${esc(t('infraArtifactReads'))}: ${run.artifact_requests || 0}</p></div>`;
}

function infrastructureImagesHTML() {
  const images = infrastructureState.images || [];
  if (!images.length) return '';
  const pages = Math.max(1,Math.ceil(images.length / 100));
  infrastructureImagePage = Math.min(infrastructureImagePage,pages);
  const rows = images.slice((infrastructureImagePage - 1) * 100, infrastructureImagePage * 100).map(image => `<tr><td><button type="button" class="text-link" data-action="infra-image" data-id="${esc(image.id)}">${esc(image.digest || t('infraImageNoDigest'))}</button><small>${esc(t('infraResource'))}: ${esc(image.resource)}</small></td><td>${pill(t('infraImageStatus_' + image.status),image.status === 'unknown' ? 'review' : '')}<small>${esc(t('infraImageReason_' + (image.reason || image.status)))}</small></td><td>${Number(image.findings || 0)}</td><td>${esc(fmtDate(image.checked_at))}</td></tr>`).join('');
  return `<section class="panel infra-findings infra-images"><div class="panel-head"><h2>${esc(t('infraDeploymentImages'))} (${images.length})</h2></div><p class="form-note">${esc(t('infraArtifactCoverage'))}</p><div class="infra-table-scroll"><table><thead><tr>${['infraImageDigest','infraImageStatus','infraImageFindings','infraCheckedAt'].map(key => `<th>${esc(t(key))}</th>`).join('')}</tr></thead><tbody>${rows}</tbody></table></div>${pages > 1 ? `<div class="infra-pagination"><button type="button" class="button secondary small" data-action="infra-image-previous" ${infrastructureImagePage <= 1 ? 'disabled' : ''}>←</button><span>${infrastructureImagePage} / ${pages}</span><button type="button" class="button secondary small" data-action="infra-image-next" ${infrastructureImagePage >= pages ? 'disabled' : ''}>→</button></div>` : ''}</section>`;
}

const infrastructureWindowRuleDefaults = {
  authentication_failures:{enabled:true,threshold:10,window_seconds:60},
  authorization_denials:{enabled:true,threshold:20,window_seconds:60},
  policy_denials:{enabled:true,threshold:5,window_seconds:60},
  port_scan:{enabled:true,threshold:20,window_seconds:60},
};

function infrastructureWindowRulesHTML(project) {
  const rows = Object.entries(infrastructureWindowRuleDefaults).map(([id, defaults]) => {
    const rule = {...defaults,...project.window_rules?.[id]}, prefix = 'window_' + id + '_';
    const field = (name,key,max) => `<label><span>${esc(t(key))}</span><input type="number" name="${prefix + name}" value="${esc(rule[name])}" min="${id === 'port_scan' && name === 'threshold' ? 2 : 1}" max="${max}" step="1" required ${rule.enabled ? '' : 'disabled'}></label>`;
    return `<div class="infra-window-rule infra-rule-config" data-window-rule="${id}">${infrastructureRuleToggle(prefix+'enabled','infraRule_'+id,rule.enabled)}<details class="infra-rule-thresholds"><summary>${esc(t('infraTrafficThresholds'))}${icon('chevron')}</summary><div class="form-grid infra-window-threshold-fields">${field('threshold',id === 'port_scan' ? 'infraWindowDistinctPorts' : 'infraWindowThreshold',1000)}${field('window_seconds','infraWindowSeconds',3600)}</div></details></div>`;
  }).join('');
  return `<section class="infra-window-settings infra-rule-group">${infrastructureRuleHeader('window','infraWindowRules')}<input type="hidden" name="window_rules_present" value="1"><div class="infra-window-rule-list">${rows}</div></section>`;
}

function bindInfrastructureWindowRules(form) {
  form.querySelectorAll('[data-window-rule]').forEach(row => {
    const toggle = row.querySelector('input[type="checkbox"]');
    toggle.addEventListener('change', () => {
      row.querySelectorAll('input[type="number"]').forEach(input => {input.disabled = !toggle.checked;});
    });
  });
}

function infrastructureFormInput(form) {
  const data = new FormData(form);
  const windowRules = data.get('window_rules_present') === '1' ? Object.fromEntries(Object.entries(infrastructureWindowRuleDefaults).map(([id,defaults]) => {
    const prefix = 'window_' + id + '_';
    const number = field => Number(data.get(prefix + field) ?? form.elements?.namedItem(prefix + field)?.value ?? defaults[field]);
    return [id,{enabled:data.get(prefix + 'enabled') === 'on',threshold:number('threshold'),window_seconds:number('window_seconds')}];
  })) : undefined;
  return {name:data.get('name'), description:data.get('description'), environment:data.get('environment'), criticality:data.get('criticality') || '', provider:'gcp',window_rules:windowRules,traffic_rules:infrastructureTrafficInput(data),exposure_rules:data.get('exposure_present') === '1' ? Object.fromEntries(['public_ip','open_port','missing_tls'].map(id=>[id,data.get('exposure_' + id) === 'on'])) : undefined,kubernetes_runtime:data.get('runtime_present') === '1' ? Object.fromEntries(['namespace_entry','token_read','defense_evasion'].map(id=>[id,data.get('runtime_' + id) === 'on'])) : undefined,kubernetes_exec:data.get('exec_present') === '1' ? data.get('kubernetes_exec') === 'on' : undefined,kubernetes_rbac:data.get('rbac_present') === '1' ? data.get('kubernetes_rbac') === 'on' : undefined,
    cloud_project:data.get('cloud_project'), lookback_days:Number(data.get('lookback_days')),
    max_events:Number(data.get('max_events')), max_mib:Number(data.get('max_mib')), max_minutes:Number(data.get('max_minutes')),
    max_verifications:Number(data.get('max_verifications') || 200), sources:data.getAll('sources'), revision:Number(form.dataset.revision || 0)};
}

function renderInfrastructureEditor(project) {
  const existing = $('#infra-project-form');
  const sameEditor = existing?.dataset?.projectId === (project?.id || '') && cloudScope === (state?.data_directory || '') + ':' + (project?.id || '');
  const draft = sameEditor ? infrastructureFormInput(existing) : null;
  const pending = sameEditor ? cloudConnectionInput() : null;
  if (!sameEditor) releaseCloudEditor();
  const p = draft || project || {lookback_days:3,sources:['audit','application'],max_events:10000,max_mib:64,max_minutes:10,max_verifications:200};
  const input = (name,key,options='')=>`<label><span>${esc(t(key))}</span><input name="${name}" value="${esc(p[name] || (name === 'max_verifications' ? 200 : ''))}" ${options}></label>`;
  const remove = project ? `<a class="button danger" href="#infrastructure/${esc(project.id)}/delete">${esc(t('infraDelete'))}</a>` : '';
  $('#main').innerHTML = heading(t(project ? 'infraEdit' : 'infraAdd'),'',remove) + `<div class="panel project-editor"><form id="infra-project-form" data-project-id="${esc(project?.id || '')}" data-revision="${draft?.revision ?? project?.revision ?? 0}"><div class="project-form-body"><div class="form-grid">${input('name','projectName','required maxlength="120"')}${projectContextFieldsHTML(p)}<label class="span-2"><span>${esc(t('description'))}</span><textarea name="description" rows="2" maxlength="4000">${esc(p.description || '')}</textarea></label></div>${cloudConnectionsHTML(p,pending)}${project ? `<p class="form-note">${esc(t('infraScopeChangeWarning'))}</p>` : ''}${infrastructureAnalysisSettingsHTML(p)}${project ? networkLoggingPanelHTML(project, true) : ''}${infrastructureWindowRulesHTML(p)}${infrastructureKubernetesRulesHTML(p)}${infrastructureExposureRulesHTML(p)}${infrastructureTrafficRulesHTML(p)}<details class="infra-advanced"><summary>${esc(t('advancedSettings'))}</summary><div class="form-grid">${input('max_events','infraMaxEvents','type="number" min="100" max="100000" step="1" required')}${input('max_mib','infraMaxMiB','type="number" min="1" max="1024" step="1" required')}${input('max_minutes','infraMaxMinutes','type="number" min="1" max="120" step="1" required')}${input('max_verifications','infraMaxVerifications','type="number" min="1" max="1000" step="1" required')}</div><p class="form-note">${esc(t('infraLimitsHint'))}</p><p class="form-note">${esc(t('infraCoverageHint'))}</p><p class="form-note">${esc(t('infraNoRawLogs'))}</p></details></div><div class="project-form-actions"><p class="form-error" id="infra-form-error" role="alert"></p><a class="button secondary" href="#infrastructure${project ? '/' + esc(project.id) : ''}">${esc(t('cancel'))}</a><button type="submit" class="button primary" ${!cloudConnection?.draft_id || cloudEditorLocked() ? 'disabled' : ''}>${esc(t('saveProject'))}</button></div></form></div>`;
  bindInfrastructureWindowRules($('#infra-project-form'));
  $('#infra-project-form').addEventListener('submit',saveInfrastructureProject);
  $('#infra-project-form').addEventListener('invalid',revealInfrastructureSetting,true);
  $('#infra-project-form').addEventListener('input',()=>renderNetworkLoggingPanel(project));
  $('#infra-project-form').addEventListener('change',()=>renderNetworkLoggingPanel(project));
  void mountCloudConnection(pending);
}

async function saveInfrastructureProject(event) {
  event.preventDefault();
  const form = event.currentTarget, submit = $('button[type="submit"]', form);
  const workspace = state?.data_directory, hash = location.hash;
  const isCurrent = () => state?.data_directory === workspace && location.hash === hash && $('#infra-project-form') === form && form.isConnected !== false;
  submit.disabled = true;
  try {
    if (cloudBusy?.action === 'signin') {
      if (!(await cancelCloudSetup()) || !isCurrent()) return;
      submit.disabled = true;
    }
    const project = await invoke('SaveInfrastructureProjectWithConnection',form.dataset.projectId,infrastructureFormInput(form),cloudConnectionInput());
    if (state?.data_directory !== workspace) return;
    infrastructureLoaded = false;
    if (!isCurrent()) return;
    location.hash = 'infrastructure/' + project.id;
    toast(t('saved'));
  } catch (error) {
    if (isCurrent()) $('#infra-form-error').textContent = formatError(error);
  } finally {submit.disabled = false;}
}

function renderInfrastructureDeletion(project) {
  $('#main').innerHTML = heading(t('infraDelete'), project.name) + `<div class="panel project-editor"><form id="infra-delete-form"><div class="project-form-body"><p class="notice">${esc(t('infraDeleteWarning'))}</p><label><span>${esc(t('infraDeleteName'))}: <strong>${esc(project.name)}</strong></span><input name="confirmation" required autocomplete="off"></label><p class="form-error" id="infra-delete-error" role="alert"></p></div><div class="project-form-actions"><a class="button secondary" href="#infrastructure/${esc(project.id)}/edit">${esc(t('cancel'))}</a><button type="submit" class="button danger">${esc(t('infraDelete'))}</button></div></form></div>`;
  $('#infra-delete-form').addEventListener('submit', async event => {
    event.preventDefault();
    const form = event.currentTarget, button = $('button[type="submit"]', form);
    button.disabled = true;
    try {
      await invoke('DeleteInfrastructureProject', project.id, new FormData(form).get('confirmation'));
      infrastructureLoaded = false;
      location.hash = 'infrastructure';
    } catch (error) {$('#infra-delete-error').textContent = formatError(error);}
    finally {button.disabled = false;}
  });
}

async function handleInfrastructureClick(event) {
  const target = event.target.closest('[data-action^="infra-"]');
  if (!target || changingDataDirectory) return;
  const action = target.dataset.action.slice(6), id = target.dataset.id;
  try {
    if(action.startsWith('map-')){await handleNetworkMapAction(action.slice(4),id,target);return;}
    if (action === 'exposure-info') {openPublicExposureInfo(target.dataset.infoKind,id);return;}
    if (action === 'rule-catalog') {openInfrastructureRuleCatalog();return;}
    if (action === 'rule-help') {openInfrastructureRuleHelp(target.dataset.ruleGroup);return;}
    if (action.startsWith('tcp-')) { await handleTCPScanAction(action,id,target); return; }
    if (action.startsWith('inventory-')) { await handlePublicInventoryAction(action, id, target); return; }
    if (action === 'network-help') {openNetworkLoggingHelp(id);return;}
    if (action === 'network-tcp-help') {openNetworkLoggingHelp(id,true);return;}
    if (action === 'network-check') {await checkNetworkLogging(id);return;}
    if (action === 'network-cancel') {await cancelNetworkLogging(id);return;}
    if (action === 'finding') {
      const finding = infrastructureState.findings.find(finding => finding.id === id);
      if (!finding) return;
      currentFinding = null;
      $('#detail-body').innerHTML = `<div class="detail-tags">${pill(t(severityKey(finding.severity)),severityKey(finding.severity))}${pill(t('infraConfidence_' + finding.confidence))}${pill(t('infraRisk') + ': ' + infrastructurePriorityText(finding))}${pill(t('infraCategory_' + infrastructureFindingCategory(finding)))}</div><h2 class="detail-title">${esc(t('infraRule_' + finding.rule))}</h2>${infrastructureVerificationHTML(finding, true)}${infrastructureRuleGuidanceHTML(finding)}${riskContextHTML(infrastructureState.projects?.find(project=>project.id === infrastructureSelected),finding,true)}${finding.rule === 'deployment_vulnerability' ? priorityPreviewPlaceholderHTML('deployment_image',infrastructureSelected,finding)+cvssProvenanceHTML(finding.cvss)+epssPlaceholderHTML(finding) : ''}${infrastructurePriorityHTML(finding)}<dl class="storage-paths"><div><dt>${esc(t('infraResource'))}</dt><dd>${esc(finding.resource)}</dd></div><div><dt>${esc(t('infraLastSeen'))}</dt><dd>${esc(fmtDate(finding.last_seen))}</dd></div><div><dt>${esc(t(finding.threshold ? 'infraThresholdBursts' : 'infraOccurrences'))}</dt><dd>${esc(finding.occurrences)}</dd></div></dl><p>${esc(t('infraNoRawLogs'))}</p>`;
      showDialog($('#detail-dialog'),'infraFindingDetail');
      if(finding.rule==='deployment_vulnerability')void loadEPSSForFinding(finding);
      return;
    }
    if (action === 'image-previous' || action === 'image-next') {
      infrastructureImagePage = Math.max(1, infrastructureImagePage + (action === 'image-next' ? 1 : -1));
      $('#infra-results').innerHTML = infrastructureResultsHTML();
      return;
    }
    if (action === 'image') {
      const image = (infrastructureState.images || []).find(item => item.id === id);
      if (!image) return;
      currentFinding = null;
      $('#detail-body').innerHTML = `<h2>${esc(t('infraDeploymentImages'))}</h2><p>${esc(t('infraImageEvidenceHint'))}</p>${infrastructureArtifactDetailsHTML(image)}<p>${esc(t('infraImageReason_' + (image.reason || image.status)))}</p>${image.reason === 'provider_metadata_unavailable' ? `<p><a class="text-link" href="https://docs.cloud.google.com/kubernetes-engine/security-bulletins" target="_blank" rel="noreferrer">${esc(t('infraGKESecurityBulletins'))} ↗</a></p>` : ''}<p>${esc(t('infraCheckedAt'))}: ${esc(fmtDate(image.checked_at))}</p><p>${esc(t('infraImageScanAt'))}: ${esc(fmtDate(image.scan_at))}</p><p class="form-note">${esc(t('infraArtifactCoverage'))}</p>`;
      showDialog($('#detail-dialog'),'infraFindingDetail');
      return;
    }
    if (action === 'previous' || action === 'next') {
      infrastructurePage = Math.max(1, infrastructurePage + (action === 'next' ? 1 : -1));
      $('#infra-results').innerHTML = infrastructureResultsHTML();
      return;
    }
    target.disabled = true;
    if (action === 'verify') await invoke('VerifyInfrastructureProject', id);
    else if (action === 'pause') await invoke('PauseInfrastructureProject', id);
    else if (action === 'start' || action === 'resume') await invoke('AnalyzeInfrastructureProject', id, action === 'resume');
    await pollInfrastructure(true);
  } catch (error) {
    toast(formatError(error), true);
  } finally {target.disabled = false;}
}


let publicInventoryCache = null, publicInventoryRequest = 0, publicInventoryPage = 1, publicInventorySearch = '', publicInventoryTimer, publicInventoryProject = '';

function publicExposureTabs(project, exposure) {return networkMapTabs(project,exposure?'exposure':'');}

function renderPublicExposurePage(project) {
  if(publicInventoryProject!==project.id){publicInventoryProject=project.id;publicInventoryPage=1;publicInventorySearch='';publicInventoryRequest++;publicInventoryCache=null;}
  $('#main').innerHTML = heading(project.name,project.description,`<a class="button secondary" href="#infrastructure/${esc(project.id)}/edit">${icon('edit')}${esc(t('editProject'))}</a>`) + publicExposureTabs(project,true) + `<section class="panel infra-inventory" id="infra-inventory"><div id="infra-inventory-header"></div><div class="infra-inventory-search"><label><span>${esc(t('infraInventorySearch'))}</span><input type="search" id="infra-inventory-search" maxlength="200" value="${esc(publicInventorySearch)}" placeholder="${esc(t('infraInventorySearchHint'))}"></label></div><div id="infra-inventory-results" aria-live="polite"></div></section><section class="panel infra-inventory infra-tcp" id="infra-tcp"><div id="infra-tcp-header"></div><div id="infra-tcp-results" aria-live="polite"></div></section>`;
  $('#infra-inventory-search').addEventListener('input',event=>{
    publicInventorySearch=event.target.value;publicInventoryPage=1;publicInventoryRequest++;
    clearTimeout(publicInventoryTimer);
    publicInventoryTimer=setTimeout(()=>{if(route()[2]==='exposure')void loadPublicInventory(project,true);},200);
  });
  renderPublicInventory(project);
}

function publicExposureInfoButton(kind,id) {
  return `<button type="button" class="button scanner-more-info small" data-action="infra-exposure-info" data-info-kind="${kind}" data-id="${esc(id)}">${icon('info')}${esc(t('scannerMoreInfo'))}</button>`;
}

function publicExposureInfoHTML(kind,project={}) {
  if(kind==='inventory') {
    const summary=project.public_inventory||{};
    const sources=summary.sources||[];
    const coverage=sources.length?`<h3>${esc(t('infraExposureSourceCoverage'))}</h3><dl class="exposure-source-details">${sources.map(source=>`<div><dt>${esc(t('infraInventorySource_'+source.name))}</dt><dd>${esc(t('infraInventoryStatus_'+source.status))}${source.reason?' · '+esc(t('infraInventoryReason_'+source.reason)):''}</dd></div>`).join('')}</dl>`:'';
    return ['infraInventoryHint','infraInventorySafety','infraInventoryPermissions','infraInventoryLimits'].map(key=>`<p>${esc(t(key))}</p>`).join('')+coverage+(summary.status!=='not_checked'&&summary.status!=='complete'?`<p>${esc(t(summary.complete?'infraInventoryRetained':'infraInventoryPartial'))}</p>`:'');
  }
  if(kind==='tcp') {
    const summary=project.tcp_scan||{},run=summary.current||{};
    const settings=run.settings;
    const plan=settings?`<h3>${esc(t('exposureScanSettings'))}</h3><dl class="exposure-source-details">${[['tcpScanPortRanges',settings.ports],['tcpScanConcurrency',settings.concurrency],['tcpScanRate',settings.rate],['tcpScanTimeout',settings.timeout_ms],['tcpScanDuration',settings.max_minutes]].map(([key,value])=>`<div><dt>${esc(t(key))}</dt><dd>${esc(value)}</dd></div>`).join('')}</dl>`:'';
    return ['tcpScanDisclosure','tcpScanHint','tcpScanNeedsInventory','tcpScanLimits'].map(key=>`<p>${esc(t(key))}</p>`).join('')+plan+(summary.completed&&run.status!=='complete'?`<p>${esc(t('tcpScanRetained'))}</p>`:'')+(summary.stale?`<p>${esc(t('tcpScanStale'))}</p>`:'');
  }
  return '';
}

function openPublicExposureInfo(kind,id) {
  const project=infrastructureState.projects?.find(project=>project.id===id)||{};
  const body=publicExposureInfoHTML(kind,project);if(!body)return;
  $('#database-info-title').textContent=t(kind==='inventory'?'infraPublicExposure':'tcpScanTitle');
  $('#database-info-body').innerHTML=body;
  showDialog($('#database-info-dialog'));
}

function publicInventoryHeaderHTML(project) {
  const summary=project.public_inventory||{status:'not_checked'},running=summary.status==='running';
  const control=(action,label)=>`<button class="button secondary small" data-action="infra-inventory-${action}" data-id="${esc(project.id)}" ${project.tcp_scan?.current?.status==='running'?'disabled':''}>${esc(t(label))}</button>`;
  const counts=['ipv4','ipv6','prefixes','in_use','reserved'].map(key=>`<span class="exposure-stat"><span>${esc(t('infraInventoryCount_'+key))}</span><strong>${summary.status==='not_checked'?'—':Number(summary[key]||0).toLocaleString(formatLocale())}</strong></span>`).join('');
  const stamp=summary.checked_at&&!String(summary.checked_at).startsWith('0001')?`<span class="exposure-timestamp">${esc(t('infraInventoryLastComplete'))}: ${esc(fmtDate(summary.checked_at))}</span>`:'';
  const notices=[];
  if(!['complete','not_checked'].includes(summary.status))notices.push(t(summary.complete?'infraInventoryRetainedShort':'infraInventoryPartialShort'));
  const issue=summary.sources?.find(source=>source.reason)?.reason||summary.reason;
  if(issue&&!['incomplete','interrupted'].includes(issue))notices.push(t('infraInventoryReason_'+issue));
  return `<div class="panel-head"><div class="exposure-panel-title"><h2>${esc(t('infraPublicExposure'))}</h2>${pill(t('infraInventoryStatus_'+summary.status),summary.status==='partial'?'review':'')}</div><div class="button-group">${running?control('cancel','cancel'):control('refresh','infraInventoryRefresh')}${summary.status==='interrupted'?control('resume','infraInventoryResume'):''}${publicExposureInfoButton('inventory',project.id)}</div></div><div class="infra-inventory-summary exposure-compact-summary"><div class="exposure-summary-row"><div class="exposure-stats">${counts}</div>${stamp}</div>${notices.length?`<p class="exposure-inline-notice" role="status">${esc(notices.join(' '))}</p>`:''}</div>`;
}

function renderPublicInventory(project) {
  const header=$('#infra-inventory-header');if(!header)return;
  header.innerHTML=publicInventoryHeaderHTML(project);
  renderTCPScanPanel(project);
  const revision=project.public_inventory?.revision || 0;
  const key=JSON.stringify([infrastructureWorkspace,project.id,revision,publicInventoryPage,publicInventorySearch]);
  if(publicInventoryCache?.key===key) { $('#infra-inventory-results').innerHTML=publicInventoryRowsHTML(publicInventoryCache.view,project.id);return; }
  void loadPublicInventory(project);
}

async function loadPublicInventory(project,force=false) {
  if(route()[2]!=='exposure'||route()[1]!==project.id)return;
  const key=JSON.stringify([infrastructureWorkspace,project.id,project.public_inventory?.revision||0,publicInventoryPage,publicInventorySearch]);
  if(!force&&publicInventoryCache?.key===key)return;
  const request=++publicInventoryRequest, workspace=infrastructureWorkspace, hash=location.hash;
  const area=$('#infra-inventory-results');if(!area)return;
  area.setAttribute('aria-busy','true');
  try {
    const view=await invoke('PublicExposureInventory',project.id,publicInventoryPage,publicInventorySearch);
    if(request!==publicInventoryRequest||workspace!==infrastructureWorkspace||hash!==location.hash||changingDataDirectory)return;
    publicInventoryCache={key,view};
    const current=infrastructureState.projects.find(item=>item.id===project.id);
    if(current)current.public_inventory=view.summary;
    $('#infra-inventory-header').innerHTML=publicInventoryHeaderHTML({...project,public_inventory:view.summary});
    $('#infra-inventory-results').innerHTML=publicInventoryRowsHTML(view,project.id);
  } catch(error) {if(request===publicInventoryRequest&&hash===location.hash&&workspace===infrastructureWorkspace){$('#infra-inventory-results').textContent=formatError(error);}}
  finally {if(request===publicInventoryRequest&&hash===location.hash)$('#infra-inventory-results')?.setAttribute('aria-busy','false');}
}

function publicInventoryRowsHTML(view,id) {
  const rows=view.rows||[],summary=view.summary||{},total=Number(view.total||0),page=Number(view.page||1);
  const empty=summary.status==='not_checked'?'infraInventoryEmpty':summary.complete?'infraInventoryNoMatches':'infraInventoryNoComplete';
  if(!rows.length)return `<div class="empty-state"><p>${esc(t(empty))}</p></div>`;
  return `<div class="infra-table-scroll" tabindex="0" role="region" aria-label="${esc(t('infraPublicExposure'))}"><table><thead><tr><th>${esc(t('infraInventoryAddress'))}</th><th>${esc(t('infraInventoryStatusLabel'))}</th><th>${esc(t('infraResource'))}</th><th>${esc(t('infraInventoryScope'))}</th></tr></thead><tbody>${rows.map(row=>`<tr><td><code>${esc(row.address)}</code><small>${esc(t('infraInventoryCount_'+(row.prefix?'prefixes':row.family)))}</small></td><td>${pill(t('infraInventoryCount_'+row.status))}</td><td>${(row.resources||[]).map(resource=>`<small>${esc(t('infraInventoryKind_'+resource.kind))} · ${esc(resource.name)}</small>`).join('')}</td><td>${[...new Set((row.resources||[]).map(resource=>resource.scope))].map(scope=>`<small>${esc(scope)}</small>`).join('')}</td></tr>`).join('')}</tbody></table></div><div class="infra-inventory-pagination"><span>${(page-1)*25+1}–${Math.min(page*25,total)} / ${total}</span><div class="button-group"><button class="button secondary small" data-action="infra-inventory-previous" data-id="${esc(id)}" ${page<=1?'disabled':''}>${esc(t('previousPage'))}</button><button class="button secondary small" data-action="infra-inventory-next" data-id="${esc(id)}" ${page*25>=total?'disabled':''}>${esc(t('nextPage'))}</button></div></div>`;
}

async function handlePublicInventoryAction(action,id,target) {
  const project=infrastructureState.projects.find(item=>item.id===id);if(!project)return;
  target.disabled=true;
  try {
    if(action==='inventory-previous'||action==='inventory-next') {
      publicInventoryPage=Math.max(1,publicInventoryPage+(action==='inventory-next'?1:-1));
      await loadPublicInventory(project,true);return;
    }
    if(action==='inventory-cancel') await invoke('CancelPublicExposureInventory',id);
    else await invoke('RefreshPublicExposureInventory',id,action==='inventory-resume');
    publicInventoryCache=null;
    await pollInfrastructure(true);
  } finally {target.disabled=false;}
}


let tcpScanCache=null,tcpScanRequest=0,tcpScanPage=1,tcpScanProject='',tcpScanDraft=null;

function tcpPortRanges(ports) {
  const ranges=[];
  for(let index=0;index<(ports||[]).length;index++) {
    const first=Number(ports[index]);let last=first;
    while(index+1<ports.length&&Number(ports[index+1])===last+1)last=Number(ports[++index]);
    ranges.push(first===last?String(first):`${first}-${last}`);
  }
  return ranges;
}

function tcpScanHeaderHTML(project) {
  const summary=project.tcp_scan||{},run=summary.current||{status:'not_scanned'},running=run.status==='running';
  const ready=project.public_inventory?.complete&&project.public_inventory?.status!=='running';
  const controls=running?`<button class="button secondary small" data-action="infra-tcp-cancel" data-id="${esc(project.id)}">${esc(t('tcpScanStop'))}</button>`:`<button class="button secondary small" data-action="infra-tcp-new" data-id="${esc(project.id)}" ${ready?'':'disabled'}>${esc(t('tcpScanStart'))}</button>${summary.can_resume?`<button class="button secondary small" data-action="infra-tcp-resume" data-id="${esc(project.id)}">${esc(t('tcpScanResume'))}</button>`:''}`;
  const counts=['open','closed','timeout','errors'].map(key=>`<span class="exposure-stat"><span>${esc(t('tcpScanCount_'+key))}</span><strong>${Number(run[key]||0).toLocaleString(formatLocale())}</strong></span>`).join('');
  const stamp=summary.completed?`<span class="exposure-timestamp">${esc(t('tcpScanLastComplete'))}: ${esc(fmtDate(summary.completed.finished_at))}</span>`:'';
  const notices=[];
  if(!ready)notices.push(t('tcpScanNeedsInventoryShort'));
  if(summary.completed&&run.status!=='complete')notices.push(t('tcpScanRetainedShort'));
  if(summary.stale)notices.push(t('tcpScanStaleShort'));
  if(run.reason)notices.push(t('tcpScanReason_'+run.reason));
  return `<div class="panel-head"><div class="exposure-panel-title"><h2>${esc(t('tcpScanTitle'))}</h2>${pill(t('tcpScanStatus_'+run.status))}</div><div class="button-group">${controls}${publicExposureInfoButton('tcp',project.id)}</div></div><div class="infra-inventory-summary exposure-compact-summary"><div class="exposure-summary-row"><div class="exposure-stats">${counts}</div>${stamp}</div>${run.total?`<div class="exposure-scan-progress"><span>${Number(run.processed||0).toLocaleString(formatLocale())} / ${Number(run.total).toLocaleString(formatLocale())} ${esc(t('tcpScanAttempts'))}</span><progress class="tcp-scan-progress" max="${Number(run.total)}" value="${Number(run.processed||0)}" aria-label="${esc(t('tcpScanTitle'))}"></progress></div>`:''}<p class="exposure-caption">${esc(t('tcpScanShortHint'))}</p>${notices.length?`<p class="exposure-inline-notice" role="status">${esc(notices.join(' '))}</p>`:''}</div>`;
}

function renderTCPScanPanel(project) {
  if(!$('#infra-tcp-header'))return;
  if(tcpScanProject!==project.id){tcpScanProject=project.id;tcpScanPage=1;tcpScanCache=null;tcpScanRequest++;}
  $('#infra-tcp-header').innerHTML=tcpScanHeaderHTML(project);
  const key=JSON.stringify([infrastructureWorkspace,project.id,project.tcp_scan?.revision||0,tcpScanPage]);
  if(tcpScanCache?.key===key){$('#infra-tcp-results').innerHTML=tcpScanRowsHTML(tcpScanCache.view,project.id);return;}
  if(!project.tcp_scan?.revision){$('#infra-tcp-results').innerHTML=`<p class="infra-inventory-summary form-note">${esc(t('tcpScanEmpty'))}</p>`;return;}
  void loadTCPScanResults(project);
}

async function loadTCPScanResults(project) {
  const workspace=infrastructureWorkspace,hash=location.hash,request=++tcpScanRequest;
  const key=JSON.stringify([workspace,project.id,project.tcp_scan?.revision||0,tcpScanPage]);
  try {
    const view=await invoke('PublicTCPScanResults',project.id,tcpScanPage,'');
    if(request!==tcpScanRequest||hash!==location.hash||workspace!==infrastructureWorkspace||changingDataDirectory)return;
    tcpScanCache={key,view};
    $('#infra-tcp-results').innerHTML=tcpScanRowsHTML(view,project.id);
    $('#infra-tcp-header').innerHTML=tcpScanHeaderHTML({...project,tcp_scan:view.summary});
  } catch(error){if(request===tcpScanRequest&&hash===location.hash&&workspace===infrastructureWorkspace)$('#infra-tcp-results').textContent=formatError(error);}
}

function tcpScanRowsHTML(view,id) {
  if(!view.rows?.length)return `<p class="infra-inventory-summary form-note">${esc(t('tcpScanEmpty'))}</p>`;
  return `<div class="infra-table-scroll" tabindex="0" role="region" aria-label="${esc(t('tcpScanTitle'))}"><table><thead><tr><th>${esc(t('infraInventoryAddress'))}</th><th>${esc(t('tcpScanOpenPorts'))}</th><th>${esc(t('tcpScanCoverage'))}</th><th>${esc(t('tcpScanInconclusive'))}</th></tr></thead><tbody>${view.rows.map(row=>{const ranges=tcpPortRanges(row.open_ports);return `<tr><td><code>${esc(row.address)}</code></td><td>${ranges.length?`<button class="text-link" data-action="infra-tcp-detail" data-id="${esc(id)}" data-address="${esc(row.address)}">${esc(ranges.slice(0,12).join(', '))}${ranges.length>12?'…':''}</button>`:esc(t(row.processed===row.total?'tcpScanNoOpen':'tcpScanPending'))}</td><td>${Number(row.processed)} / ${Number(row.total)}<small>${esc(t('tcpScanCount_closed'))}: ${Number(row.closed)}</small></td><td>${esc(t('tcpScanCount_timeout'))}: ${Number(row.timeout)}<small>${esc(t('tcpScanCount_errors'))}: ${Number(row.errors)}</small></td></tr>`;}).join('')}</tbody></table></div><div class="infra-inventory-pagination"><span>${(view.page-1)*25+1}–${Math.min(view.page*25,view.total)} / ${Number(view.total)}</span><div class="button-group">${['previous','next'].map(action=>`<button class="button secondary small" data-action="infra-tcp-${action}" data-id="${esc(id)}" ${(action==='previous'?view.page<=1:view.page*25>=view.total)?'disabled':''}>${esc(t(action+'Page'))}</button>`).join('')}</div></div>`;
}

function tcpScanDialogHTML(options) {
  const settings=options.settings,resume=options.resume,readOnly=resume?'readonly':'';
  const number=(name,key,min,max)=>`<label><span>${esc(t(key))}</span><input type="number" name="${name}" min="${min}" max="${max}" step="1" required value="${Number(settings[name])}" ${readOnly}></label>`;
  return `<p class="notice">${esc(t('tcpScanDisclosure'))}</p><p class="form-note">${esc(t('tcpScanInventoryDate'))}: ${esc(fmtDate(options.inventory_checked_at))}</p><div class="form-grid"><label class="span-2"><span>${esc(t('tcpScanPortRanges'))}</span><input name="ports" required maxlength="4096" value="${esc(settings.ports)}" ${readOnly}></label>${number('concurrency','tcpScanConcurrency',1,32)}${number('rate','tcpScanRate',1,100)}${number('timeout_ms','tcpScanTimeout',250,5000)}${number('max_minutes','tcpScanDuration',1,30)}</div><p class="form-note">${esc(t('tcpScanLimits'))}</p>${resume?'':`<label><span>${esc(t('tcpScanTargetSearch'))}</span><input type="search" id="tcp-target-search" maxlength="100"></label>`}<div id="tcp-targets" class="tcp-targets"></div><p id="tcp-target-count" class="form-note"></p><label class="checkbox-line tcp-scan-consent"><input type="checkbox" name="confirmed" required><span>${esc(t('tcpScanConsent'))}</span></label>`;
}

function renderTCPTargets() {
  if(!tcpScanDraft)return;
  const search=($('#tcp-target-search')?.value||'').trim().toLowerCase();
  const addresses=tcpScanDraft.options.addresses.filter(address=>address.toLowerCase().includes(search)).slice(0,128);
  $('#tcp-targets').innerHTML=addresses.map(address=>`<label><input type="checkbox" value="${esc(address)}" ${tcpScanDraft.addresses.has(address)?'checked':''} ${tcpScanDraft.resume?'disabled':''}><code>${esc(address)}</code></label>`).join('');
  $('#tcp-target-count').textContent=t('tcpScanSelected').replace('{count}',tcpScanDraft.addresses.size);
}

async function openTCPScan(id,resume) {
  const workspace=infrastructureWorkspace,hash=location.hash;
  const options=await invoke('PublicTCPScanOptions',id,resume);
  if(hash!==location.hash||workspace!==infrastructureWorkspace||changingDataDirectory)return;
  tcpScanDraft={id,resume,workspace,hash,options,addresses:new Set(resume?options.addresses:[])};
  $('#tcp-scan-dialog-body').innerHTML=tcpScanDialogHTML(options);
  $('#tcp-scan-error').textContent='';
  $('#tcp-scan-submit').textContent=t(resume?'tcpScanResume':'tcpScanStart');
  renderTCPTargets();
  if(!resume)$('#tcp-target-search').addEventListener('input',renderTCPTargets);
  $('#tcp-targets').onchange=event=>{
    if(!tcpScanDraft||tcpScanDraft.resume||event.target.type!=='checkbox')return;
    if(event.target.checked&&tcpScanDraft.addresses.size>=128){event.target.checked=false;$('#tcp-scan-error').textContent=t('error_infra_tcp_targets');return;}
    if(event.target.checked)tcpScanDraft.addresses.add(event.target.value);else tcpScanDraft.addresses.delete(event.target.value);
    $('#tcp-target-count').textContent=t('tcpScanSelected').replace('{count}',tcpScanDraft.addresses.size);
  };
  showDialog($('#tcp-scan-dialog'));
}

async function submitTCPScan(event) {
  event.preventDefault();
  const draft=tcpScanDraft,form=event.target;
  if(!draft||draft.hash!==location.hash||draft.workspace!==infrastructureWorkspace||changingDataDirectory)return;
  const confirmed=form.elements.namedItem('confirmed').checked;
  if(!confirmed||draft.addresses.size===0){$('#tcp-scan-error').textContent=t(confirmed?'error_infra_tcp_targets':'error_infra_tcp_consent');return;}
  const settings=Object.fromEntries(['ports','concurrency','rate','timeout_ms','max_minutes'].map(name=>[name,name==='ports'?form.elements.namedItem(name).value:Number(form.elements.namedItem(name).value)]));
  const button=$('#tcp-scan-submit');button.disabled=true;
  try {
    await invoke('StartPublicTCPScan',draft.id,{settings,addresses:[...draft.addresses],inventory_revision:draft.options.inventory_revision,confirmed},draft.resume);
    if(draft.workspace!==infrastructureWorkspace||draft.hash!==location.hash||tcpScanDraft!==draft)return;
    tcpScanDraft=null;$('#tcp-scan-dialog').close();tcpScanCache=null;
    await pollInfrastructure(true);
  }catch(error){if(tcpScanDraft===draft)$('#tcp-scan-error').textContent=formatError(error);}
  finally{button.disabled=false;}
}

async function handleTCPScanAction(action,id,target) {
  if(action==='tcp-new'||action==='tcp-resume'){await openTCPScan(id,action==='tcp-resume');return;}
  if(action==='tcp-detail'){
    const row=tcpScanCache?.view?.rows?.find(row=>row.address===target.dataset.address);if(!row)return;
    $('#detail-body').innerHTML=`<h2>${esc(t('tcpScanOpenPorts'))}</h2><p><code>${esc(row.address)}</code></p><p class="tcp-port-list">${esc(tcpPortRanges(row.open_ports).join(', '))}</p><p class="form-note">${esc(t('tcpScanHint'))}</p>`;
    showDialog($('#detail-dialog'),'tcpScanTitle');return;
  }
  const project=infrastructureState.projects.find(project=>project.id===id);if(!project)return;
  if(action==='tcp-previous'||action==='tcp-next'){tcpScanPage=Math.max(1,tcpScanPage+(action==='tcp-next'?1:-1));await loadTCPScanResults(project);return;}
  target.disabled=true;
  try{await invoke('CancelPublicTCPScan',id);await pollInfrastructure(true);}finally{target.disabled=false;}
}

$('#tcp-scan-form').addEventListener('submit',submitTCPScan);
$('#tcp-scan-dialog').addEventListener('close',()=>{tcpScanDraft=null;});



// Network maps are loaded separately from findings and only when their revision
// changes. Filters and grouping operate on an already bounded graph snapshot.
let networkMapCache=null,networkMapRequest=0,networkMapTimer=null;
let networkMapFilter={search:'',kind:'',evidence:'',grouped:true};
let networkMapZoom=.85;
let networkMapFocus=null;
let networkMapTool='coverage';
let networkMapLinkSelection=null;
let networkMapSecurity=null,networkMapSecurityRequest=0,networkMapSecurityPending='',networkMapSecurityError='';
let networkMapSecuritySelection=null;
let networkMapSecurityFilter={severity:'',findingsOnly:false};
let networkMapChangeFilter={search:'',status:'',type:''},networkMapChangePage=1,networkMapChangesTimer=null;

function networkMapTabs(project,active) {
 const tabs=[['','vulnerabilities','vulnerabilities'],['exposure','infraPublicExposure','globe'],['map','networkMapTitle','globe']];
 return `<nav class="tabs infra-inventory-tabs" aria-label="${esc(t('infrastructure'))}">${tabs.map(([path,label,glyph])=>`<a class="${active===path?'active':''}" ${active===path?'aria-current="page"':''} href="#infrastructure/${esc(project.id)}${path?'/'+path:''}">${icon(glyph)}<span>${esc(t(label))}</span></a>`).join('')}</nav>`;
}

function renderNetworkMapPage(project) {
 if(networkMapCache?.project!==project.id){networkMapCache=null;networkMapRequest++;networkMapFocus=null;networkMapTool='coverage';networkMapPathState=null;networkMapPathSequence++;networkMapLinkSelection=null;networkMapSecurity=null;networkMapSecurityRequest++;networkMapSecurityPending='';networkMapSecurityError='';networkMapSecuritySelection=null;networkMapSecurityFilter={severity:'',findingsOnly:false};networkMapChangeFilter={search:'',status:'',type:''};networkMapChangePage=1;networkMapFilter={search:'',kind:'',evidence:'',grouped:true};networkMapZoom=.85;}
 $('#main').innerHTML=heading(project.name,project.description,`<a class="button secondary" href="#infrastructure/${esc(project.id)}/edit">${icon('edit')}${esc(t('editProject'))}</a>`)+networkMapTabs(project,'map')+`<section class="panel network-map" id="network-map-panel"><div id="network-map-header"></div><div class="map-controls" hidden><div class="map-filters"><label><span>${esc(t('networkMapSearchLabel'))}</span><input type="search" id="map-search" maxlength="200" value="${esc(networkMapFilter.search)}" placeholder="${esc(t('networkMapSearch'))}"></label><label><span>${esc(t('networkMapResources'))}</span><select id="map-kind"><option value="">${esc(t('networkMapAllResources'))}</option>${['load_balancing','network','subnet','instance','cluster','namespace','workload','pod','service','database','cache','forwarding_rule','backend','proxy','url_map','router','address','endpoint'].map(kind=>`<option value="${kind}" ${networkMapFilter.kind===kind?'selected':''}>${esc(t('mapKind_'+kind))}</option>`).join('')}</select></label><label><span>${esc(t('networkMapEvidence'))}</span><select id="map-evidence"><option value="">${esc(t('networkMapAllLinks'))}</option>${['observed','configured','inferred'].map(kind=>`<option value="${kind}" ${networkMapFilter.evidence===kind?'selected':''}>${esc(t('mapEvidence_'+kind))}</option>`).join('')}</select></label></div><div class="map-toolbar"><label class="check-row infra-rule-toggle map-group-toggle"><span>${esc(t('networkMapGroup'))}</span><input type="checkbox" role="switch" id="map-grouped" ${networkMapFilter.grouped?'checked':''}></label><div class="button-group"><button type="button" class="button secondary small" data-action="infra-map-zoom-out" aria-label="${esc(t('networkMapZoomOut'))}">−</button><button type="button" class="button secondary small" data-action="infra-map-reset">${esc(t('networkMapReset'))}</button><button type="button" class="button secondary small" data-action="infra-map-zoom-in" aria-label="${esc(t('networkMapZoomIn'))}">+</button></div></div></div><div class="map-focus-bar" id="map-focus-bar" hidden></div><div id="network-map-content" aria-live="polite"></div><details class="map-tools-panel" id="map-tools-panel"><summary><span>${esc(t('mapToolsTitle'))}</span><span id="map-tools-active-label">${esc(t('mapCoverageTitle'))}</span>${icon('chevron')}</summary><div class="map-tools-body">${networkMapToolsButtonsHTML(false)}<section id="map-tool-coverage" aria-label="${esc(t('mapCoverageTitle'))}"><div id="map-coverage-details"></div></section><section id="map-tool-changes" aria-label="${esc(t('mapChangesTitle'))}" hidden><div id="map-changes"></div></section><section id="map-tool-security" aria-label="${esc(t('mapSecurityTitle'))}" hidden><div id="map-security" aria-live="polite"></div></section><section id="map-tool-paths" aria-label="${esc(t('mapPathTitle'))}" hidden><div id="map-paths"></div></section></div></details></section>`;
 $('#map-tools-panel').addEventListener('toggle',()=>updateNetworkMapTools());
 $('#map-search').addEventListener('input',event=>{networkMapFilter.search=event.target.value;clearTimeout(networkMapTimer);networkMapTimer=setTimeout(()=>renderNetworkMapGraph(),150);});
 for(const [selector,key] of [['#map-kind','kind'],['#map-evidence','evidence']])$(selector).addEventListener('change',event=>{networkMapFilter[key]=event.target.value;renderNetworkMapGraph();});
 $('#map-grouped').addEventListener('change',event=>{networkMapFilter.grouped=event.target.checked;renderNetworkMapGraph();});
 renderNetworkMapHeader(project);void loadNetworkMap(project);
}

function networkMapCoverageHTML(current) {
  if (current.status === 'not_checked') return '';
  const c = current.coverage, progress = current.progress || {};
  const number = value => Number(value || 0).toLocaleString(formatLocale());
  const mib = value => (Number(value || 0) / 1048576).toFixed(2) + ' MiB';
  const heading = `<span>${esc(t('mapCoverageTitle'))}</span>`;
  if (!c || c.version !== 1) return `<details class="map-detail-section map-coverage" id="map-coverage"><summary>${heading}<span class="map-coverage-stop">${esc(t('mapCoverageLegacyShort'))}</span>${icon('chevron')}</summary><div class="map-coverage-body"><p>${esc(t('mapCoverageLegacy'))}</p></div></details>`;

  const stateLabel = value => {
    if (value === 'pending') return t('mapCoveragePending');
    if (value === 'disabled') return t('mapCoverageDisabled');
    if (value === 'limit') return t('mapCoverageStateLimited');
    const key = ['complete','partial','running','interrupted','not_checked'].includes(value) ? 'infraInventoryStatus_' + value : 'infraInventoryReason_' + value;
    return t(key) === key ? t('mapCoverageUnavailable') : t(key);
  };
  const limits = c.limits || {};
  const budget = [['mapCoverageEvents',number(progress.records) + ' / ' + number(limits.events)],['mapCoverageDownload',mib(progress.bytes) + ' / ' + mib(limits.bytes)],['networkMapResources',number(progress.nodes) + ' / ' + number(limits.nodes)],['networkMapLinks',number(progress.edges) + ' / ' + number(limits.edges)],['mapCoveragePages',number(progress.pages) + ' / ' + number(limits.pages)],['mapCoverageTime',number(limits.minutes) + ' ' + t('mapCoverageMinutes')]];
  const sources = ['inventory','vpc_flow','firewall','http_lb','other'].filter(key => c.sources && Object.hasOwn(c.sources,key)).map(key => {
    const count = c.sources[key];
    return `<tr><th scope="row">${esc(t('mapCoverageSource_' + key))}${validDate(count.first) && validDate(count.last) ? `<small>${esc(fmtDate(count.first))} — ${esc(fmtDate(count.last))}</small>` : ''}</th><td>${number(count.read)}</td><td>${number(count.mapped)}</td><td>${number(count.skipped)}</td><td>${key === 'http_lb' ? number(count.unknown_backend) : '—'}</td></tr>`;
  }).join('');
  const skipKeys = ['inventory_type','inventory_identity','inventory_data','resource_type','invalid_payload','invalid_endpoint','unsupported_protocol','invalid_port','invalid_http_envelope','invalid_client_address','non_public_client','invalid_server_address','unspecified'];
  const skipped = skipKeys.filter(key => Number(c.skips?.[key]) > 0).map(key => `<div><dt>${esc(t('mapSkip_' + key))}</dt><dd>${number(c.skips[key])}</dd></div>`).join('');
  const stop = t('mapCoverageStop_' + c.stop);
  return `<details class="map-detail-section map-coverage" id="map-coverage"><summary>${heading}<span class="map-coverage-stop">${esc(stop)}</span>${icon('chevron')}</summary><div class="map-coverage-body">
    <p class="map-coverage-caption">${esc(t('mapCoverageLatest'))}${validDate(c.from) && validDate(c.to) ? ` ${esc(fmtDate(c.from))} — ${esc(fmtDate(c.to))}` : ''}</p>
    <div class="map-coverage-states"><span>${esc(t('mapCoverageInventory'))}: ${esc(stateLabel(current.inventory))}</span><span>${esc(t('mapCoverageLogs'))}: ${esc(stateLabel(current.logs))}</span></div>
    <dl class="map-coverage-budgets">${budget.map(([key,value]) => `<div><dt>${esc(t(key))}</dt><dd>${esc(value)}</dd></div>`).join('')}</dl>
    <div class="map-coverage-table" tabindex="0" role="region" aria-label="${esc(t('mapCoverageSources'))}"><table><thead><tr>${['mapCoverageSources','mapCoverageRead','mapCoverageMapped','mapCoverageSkipped','networkMapBackendUnknown'].map(key => `<th scope="col">${esc(t(key))}</th>`).join('')}</tr></thead><tbody>${sources}</tbody></table></div>
    ${skipped ? `<h3>${esc(t('mapCoverageSkipReasons'))}</h3><dl class="map-coverage-skips">${skipped}</dl>` : `<p class="map-coverage-caption">${esc(t('mapCoverageNoSkips'))}</p>`}
    <p class="map-coverage-caption">${esc(t('mapCoverageCountsHint'))}</p></div></details>`;
}

function networkMapCurrentSummary(project,summary) {
  const saved=project.network_map;
  return summary&&(!saved||Number(summary.revision||0)>Number(saved.revision||0))?summary:saved||summary||{status:'not_checked',progress:{}};
}

function networkMapNotices(current) {
  const notices=[],published=validDate(current.published_at);
  if(current.stale)notices.push(t('networkMapStale'));
  if(current.status==='interrupted')notices.push(t(published?'networkMapInterrupted':'networkMapInterruptedFirst'));
  if(current.status==='partial')notices.push(t('networkMapPartial'));
  if(current.logs==='permission_denied')notices.push(t('networkMapLogsUnavailable'));
  if(['unavailable','credentials','permission_denied','api_disabled'].includes(current.inventory))notices.push(t('networkMapInventoryUnavailable'));
  return notices;
}

function networkMapToolsButtonsHTML(showCounts=true) {
  return `<div class="map-tools-nav" role="group" aria-label="${esc(t('mapToolsTitle'))}">${[['coverage','mapCoverageTitle'],['changes','mapChangesTitle'],['security','mapSecurityTitle'],['paths','mapPathTitle']].map(([tool,key])=>`<button type="button" class="button secondary small" data-action="infra-map-tool" data-map-tool="${tool}" aria-expanded="false" aria-controls="map-tool-${tool}">${esc(t(key))}${tool==='security'&&showCounts?'<small id="map-tools-finding-count"></small>':''}</button>`).join('')}</div>`;
}

function updateNetworkMapTools() {
  const panel=$('#map-tools-panel');if(!panel)return;
  const keys={coverage:'mapCoverageTitle',changes:'mapChangesTitle',security:'mapSecurityTitle',paths:'mapPathTitle'};
  for(const tool of Object.keys(keys)){
    const section=$('#map-tool-'+tool);if(section)section.hidden=tool!==networkMapTool;
    for(const picker of $$('details.scope-picker[open]',section))if(tool!==networkMapTool)picker.open=false;
  }
  const label=$('#map-tools-active-label');if(label)label.textContent=t(keys[networkMapTool]);
  for(const button of $$('[data-action="infra-map-tool"]')){
    button.setAttribute('aria-expanded',String(!!panel.open&&button.dataset.mapTool===networkMapTool));
    if(button.dataset.mapTool==='security'){
      const filtered=!!networkMapSecurityFilter.severity||networkMapSecurityFilter.findingsOnly;
      button.classList.toggle('has-active-filter',filtered);
      button.title=filtered?[networkMapSecurityFilter.severity?t(severityKey(networkMapSecurityFilter.severity)):'',networkMapSecurityFilter.findingsOnly?t('mapSecurityWithFindings'):''].filter(Boolean).join(' · '):'';
    }
  }
  if(panel.open){
    const inner=$({coverage:'#map-coverage',changes:'#map-change-panel',paths:'#map-path-panel'}[networkMapTool]||'#map-tool-security');
    if(inner?.tagName==='DETAILS')inner.open=true;
  }
  const data=networkMapCache?.view&&networkMapSecurityForView(networkMapCache.view),count=$('#map-tools-finding-count');
  if(count){count.textContent=data?' '+Number(data.matched+data.unmatched).toLocaleString(formatLocale()):'';count.title=data?t('mapSecurityMatched')+': '+data.matched+' · '+t('mapSecurityUnmatched')+': '+data.unmatched:'';}
}

function toggleNetworkMapTool(tool) {
  if(!['coverage','changes','security','paths'].includes(tool)||route()[2]!=='map')return;
  const panel=$('#map-tools-panel');if(!panel)return;
  const close=panel.open&&networkMapTool===tool;
  networkMapTool=tool;panel.open=!close;updateNetworkMapTools();
  if(panel.open)panel.scrollIntoView({block:'nearest',behavior:'smooth'});
}

function networkMapLegendHTML() {
  return `<div class="map-legend">${['observed','configured','inferred'].map(kind=>`<span class="map-key ${kind}">${esc(t('mapEvidence_'+kind))}</span>`).join('')}<span class="map-legend-note">${esc(t('networkMapSampled'))}</span></div>`;
}

function networkMapHeaderHTML(project,summary) {
  const current=networkMapCurrentSummary(project,summary),progress=current.progress||{},published=validDate(current.published_at);
  const count=value=>Number(value||0).toLocaleString(formatLocale());
  const action=(name,key)=>`<button type="button" class="button secondary small" data-action="infra-map-${name}" data-id="${esc(project.id)}">${esc(t(key))}</button>`;
  const controls=current.status==='running'?action('cancel','cancel'):action('refresh','networkMapRefresh')+(current.can_resume?action('resume','networkMapResume'):'');
  const notices=networkMapNotices(current),period=validDate(current.from)&&validDate(current.to)?fmtDate(current.from)+' — '+fmtDate(current.to):'';
  const phase=['running','interrupted'].includes(current.status)?`<div class="map-progress" role="status"><span>${esc(t('mapPhase_'+progress.phase))}</span><span>${count(progress.records)} ${esc(t('networkMapRecords'))}</span><span>${esc((Number(progress.bytes||0)/1048576).toFixed(2)+' MiB')}</span></div>`:'';
  return `<div class="panel-head"><div class="exposure-panel-title"><h2>${esc(t('networkMapTitle'))}</h2>${pill(t('infraInventoryStatus_'+current.status),['partial','interrupted'].includes(current.status)?'review':'')}</div><div class="button-group">${controls}<button type="button" class="button scanner-more-info small" data-action="infra-map-info" aria-haspopup="dialog" aria-controls="network-map-dialog">${icon('info')}${esc(t('scannerMoreInfo'))}</button></div></div><div class="map-overview-bar"><div class="map-summary map-summary-compact"><div class="exposure-stats">${['networkMapResources','networkMapLinks'].map((key,index)=>`<span class="exposure-stat"><span>${esc(t(key))}</span><strong>${published?count(index?current.edges:current.nodes):'—'}</strong></span>`).join('')}</div>${notices.length?`<button type="button" class="map-attention" data-action="infra-map-tool" data-map-tool="coverage" aria-controls="map-tool-coverage" title="${esc(notices.join(' '))}">${icon('info')}${esc(t('mapToolsReview'))}</button><span class="map-status-announcement" role="status">${esc(notices.join(' '))}</span>`:''}<span class="exposure-timestamp" title="${esc(period)}">${published?esc(fmtDate(current.published_at)):esc(t('networkMapNotPublished'))}</span></div>${networkMapToolsButtonsHTML()}</div>${phase}`;
}

function renderNetworkMapHeader(project) {
  const current=networkMapCurrentSummary(project,networkMapCache?.project===project.id?networkMapCache.view.summary:null);
  const header=$('#network-map-header');if(header)header.innerHTML=networkMapHeaderHTML(project,current);
  const coverage=$('#map-coverage-details');
  if(coverage){const open=$('#map-coverage')?.open;coverage.innerHTML=networkMapNotices(current).map(notice=>`<p class="map-tool-notice">${esc(notice)}</p>`).join('')+(networkMapCoverageHTML(current)||`<p class="map-tool-notice">${esc(t('networkMapNotPublished'))}</p>`);if(open&&$('#map-coverage'))$('#map-coverage').open=true;}
  updateNetworkMapTools();
}

async function loadNetworkMap(project,force=false) {
 const workspace=state?.data_directory||state?.storage_paths?.database||'',hash=location.hash;
 if(!force&&networkMapCache?.project===project.id&&networkMapCache.view.summary.published_at===project.network_map?.published_at){networkMapCache.view.summary=project.network_map;void loadNetworkMapSecurity(project);return;}
 const sequence=++networkMapRequest;
 try {
  const view=await invoke('NetworkMap',project.id);
  if(sequence!==networkMapRequest||hash!==location.hash||workspace!==(state?.data_directory||state?.storage_paths?.database||'')||route()[2]!=='map')return;
  if(view.schema!==1||!Array.isArray(view.nodes)||!Array.isArray(view.edges)||view.nodes.length>2000||view.edges.length>5000)throw new Error(t('error_infra_map_unavailable'));
  networkMapCache={project:project.id,workspace,revision:view.summary.revision,view};
  renderNetworkMapHeader(project);renderNetworkMapGraph();void loadNetworkMapSecurity(project);
 }catch(error){if(sequence===networkMapRequest&&hash===location.hash){const content=$('#network-map-content');if(content)content.innerHTML=`<p class="map-empty form-error" role="alert">${esc(formatError(error))}</p>`;}}
}

function networkMapSecurityForView(view) {
  const context = networkMapFocusContext();
  return context?.view===view && networkMapSecurity?.project===context.project && networkMapSecurity.workspace===context.workspace && networkMapSecurity.data.published_at===view.summary.published_at ? networkMapSecurity.data : null;
}

async function loadNetworkMapSecurity(project,force=false) {
  const context=networkMapFocusContext();
  if (!context || context.project!==project.id || !validDate(context.view.summary.published_at)) return;
  const published=context.view.summary.published_at, workspace=context.workspace;
  const key=JSON.stringify([workspace,project.id,published,project.network_map?.findings_revision||0,project.revision||0]);
  if (!force && (networkMapSecurity?.key===key || networkMapSecurityPending===key)) return;
  const sequence=++networkMapSecurityRequest;
  networkMapSecurityPending=key;networkMapSecurityError='';
  try {
    const data=await invoke('NetworkMapSecurity',project.id);
    const active=networkMapFocusContext();
    if (sequence!==networkMapSecurityRequest || active?.project!==project.id || active.workspace!==workspace || active.view.summary.published_at!==published || changingDataDirectory) return;
    if(data.published_at && data.published_at!==published)return;
    if (data.schema!==1 || data.published_at!==published || !Array.isArray(data.findings) || data.findings.length>5000) throw new Error(t('error_infra_map_unavailable'));
    networkMapSecurity={key,project:project.id,workspace,data};
    renderNetworkMapGraph();
  } catch(error) {
    const active=networkMapFocusContext();
    if (sequence!==networkMapSecurityRequest || active?.workspace!==workspace || active.project!==project.id || active.view.summary.published_at!==published) return;
    networkMapSecurity=null;networkMapSecurityError=formatError(error);renderNetworkMapGraph();
  } finally {
    if (sequence===networkMapSecurityRequest) networkMapSecurityPending='';
  }
}

function networkMapSecurityLevel(entries) {
  const levels=['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'];
  return levels.find(level=>entries.some(entry=>(levels.includes(entry.finding.severity)?entry.finding.severity:'UNKNOWN')===level)) || 'UNKNOWN';
}

function renderNetworkMapSecurity(view) {
  const root=$('#map-security');if(!root)return;
  const data=networkMapSecurityForView(view);
  const hint=t('mapSecurityHint');
  if (!data) {
    root.innerHTML=`<div class="map-security-panel"><strong>${esc(t('mapSecurityTitle'))}</strong><p>${esc(t(networkMapSecurityError?'mapSecurityUnavailable':validDate(view.summary.published_at)?'mapSecurityLoading':'mapSecurityNoMap'))}</p>${networkMapSecurityError?`<button type="button" class="button secondary small" data-action="infra-map-security-retry">${esc(t('mapSecurityRetry'))}</button>`:''}</div>`;
    return;
  }
  const f=networkMapSecurityFilter,paused=!!networkMapActivePath(view);
  root.innerHTML=`<div class="map-security-panel"><div class="map-security-heading"><strong>${esc(t('mapSecurityTitle'))}</strong><div class="map-security-counts"><span>${esc(t('mapSecurityMatched'))}: <b>${Number(data.matched||0)}</b></span><button type="button" class="text-link" data-action="infra-map-security-gaps">${esc(t('mapSecurityUnmatched'))}: <b>${Number(data.unmatched||0)}</b></button></div></div><p>${esc(hint)}</p><div class="map-security-filters"><label><span>${esc(t('severity'))}</span><select id="map-security-severity" ${paused?'disabled':''}><option value="">${esc(t('allSeverities'))}</option>${['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'].map(level=>`<option value="${level}" ${f.severity===level?'selected':''}>${esc(t(severityKey(level)))}</option>`).join('')}</select></label><label><span>${esc(t('networkMapResources'))}</span><select id="map-security-only" ${paused?'disabled':''}><option value="">${esc(t('networkMapAllResources'))}</option><option value="findings" ${f.findingsOnly?'selected':''}>${esc(t('mapSecurityWithFindings'))}</option></select></label></div></div>`;
  $('#map-security-severity').addEventListener('change',event=>{networkMapSecurityFilter.severity=event.target.value;renderNetworkMapGraph();$('#map-security-severity').focus();});
  $('#map-security-only').addEventListener('change',event=>{networkMapSecurityFilter.findingsOnly=event.target.value==='findings';renderNetworkMapGraph();$('#map-security-only').focus();});
}

function openNetworkMapSecurityList(members,mode='matched',page=1) {
  const view=networkMapFocusContext()?.view, data=view&&networkMapSecurityForView(view);
  if(!data)return;
  const selected=new Set(members||[]), severity=networkMapSecurityFilter.severity;
  const entries=data.findings.filter(entry=>(mode==='gaps'?!entry.node:selected.has(entry.node))&&(!severity||entry.finding.severity===severity));
  const pages=Math.max(1,Math.ceil(entries.length/50));page=Math.max(1,Math.min(page,pages));
  networkMapSecuritySelection={members,mode,page,revision:data.revision};
  const names=new Map(view.nodes.map(node=>[node.id,node.name]));
  const rows=entries.slice((page-1)*50,page*50).map(entry=>`<li><button type="button" class="map-security-finding text-link" data-action="infra-map-security-finding" data-map-finding="${esc(entry.finding.id)}" data-map-security-revision="${esc(data.revision)}">${esc(entry.finding.artifact?.advisory||t('infraRule_'+entry.finding.rule))}</button>${pill(t(severityKey(entry.finding.severity)),severityKey(entry.finding.severity))}<small>${esc(entry.node?names.get(entry.node):t('mapSecurityReason_'+entry.reason))}</small><small>${esc(fmtDate(entry.finding.last_seen))}</small></li>`).join('');
  showNetworkMapDialog(t(mode==='gaps'?'mapSecurityUnmatched':'mapSecurityTitle'),`<p class="map-dialog-note">${esc(t(mode==='gaps'?'mapSecurityGapHint':'mapSecurityAssociation'))}</p><p class="map-dialog-note">${esc(t('mapSecurityHistory'))}</p><ul class="map-security-list">${rows||`<li>${esc(t('mapSecurityEmpty'))}</li>`}</ul><div class="map-change-pagination"><span>${entries.length} · ${page} / ${pages}</span><div class="button-group"><button type="button" class="button secondary small" data-action="infra-map-security-prev" ${page===1?'disabled':''}>${esc(t('previousPage'))}</button><button type="button" class="button secondary small" data-action="infra-map-security-next" ${page===pages?'disabled':''}>${esc(t('nextPage'))}</button></div></div>`);
}

function pageNetworkMapSecurityList(offset) {
  const selection=networkMapSecuritySelection, view=networkMapFocusContext()?.view;
  if(!selection||!view||networkMapSecurityForView(view)?.revision!==selection.revision)return;
  openNetworkMapSecurityList(selection.members,selection.mode,selection.page+offset);
}

function openNetworkMapSecurityFinding(target) {
  const view=networkMapFocusContext()?.view,data=view&&networkMapSecurityForView(view);
  if(!data || data.revision!==target.dataset.mapSecurityRevision)return;
  const entry=data.findings.find(item=>item.finding.id===target.dataset.mapFinding);if(!entry)return;
  const f=entry.finding, node=view.nodes.find(node=>node.id===entry.node);
  showNetworkMapDialog(f.artifact?.advisory||t('infraRule_'+f.rule),`<div class="detail-tags">${pill(t(severityKey(f.severity)),severityKey(f.severity))}${pill(t('infraCategory_'+infrastructureFindingCategory(f)))}</div><p class="map-dialog-note">${esc(node?t('mapSecurityAssociation'):t('mapSecurityReason_'+entry.reason))}</p>${node?networkMapDetailRows([['mapField_resource',node.resource]]):''}<p class="map-dialog-note">${esc(t('mapSecurityHistory'))}</p>${infrastructureVerificationHTML(f,true)}${infrastructureRuleGuidanceHTML(f)}${f.cvss?.length?cvssProvenanceHTML(f.cvss):''}${infrastructurePriorityHTML(f)}${networkMapDetailRows([['infraRisk',f.score],['mapSecurityConfidence',t('infraConfidence_'+f.confidence)],['infraLastSeen',fmtDate(f.last_seen)],['infraOccurrences',f.occurrences]])}${f.artifact?networkMapDetailRows([['infraImageDigest',f.artifact.digest],['mapSecurityPackage',f.artifact.package],['mapSecurityVersion',f.artifact.version]]):''}`);
}

const networkMapPathLimits=Object.freeze({nodes:2000,edges:5000,hops:6,paths:5,work:20000,predecessors:10000,queue:2000,batch:256});
let networkMapPathState=null,networkMapPathSequence=0,networkMapPathScope=0;

// Shortest resource sequences are computed on raw identities, never grouped
// cards. Parallel evidence is kept together, without inventing a conversation.
// The generator yields cooperatively; all work and retained state are bounded.
function* networkMapPathSearch(view,options,budget={}) {
  const limits=networkMapPathLimits;
  const cap=key=>Math.min(limits[key],Math.max(1,Math.floor(Number(budget[key])||limits[key])));
  const workLimit=cap('work'),queueLimit=cap('queue'),predecessorLimit=cap('predecessors'),pathLimit=cap('paths');
  const result={status:'complete',paths:[],work:0,visited:0,hops:Number(options.hops),direction:options.direction,evidence:options.evidence};
  if (!Array.isArray(view.nodes)||!Array.isArray(view.edges)||view.nodes.length>limits.nodes||view.edges.length>limits.edges) return {...result,status:'memory_limit'};
  const nodes=new Set(view.nodes.map(node=>node.id));
  if (!nodes.has(options.from)||!nodes.has(options.to)||options.from===options.to||!Number.isInteger(result.hops)||result.hops<1||result.hops>limits.hops||!['forward','both'].includes(options.direction)||!['','observed','configured','inferred'].includes(options.evidence)) return {...result,status:'invalid'};

  const adjacency=new Map();
  const add=(from,to,id)=>{
    if(!adjacency.has(from))adjacency.set(from,new Map());
    const next=adjacency.get(from);
    if(!next.has(to))next.set(to,{to,members:[]});
    next.get(to).members.push(id);
  };
  for(const edge of view.edges){
    if(result.work>=workLimit)return {...result,status:'work_limit'};
    result.work++;
    if(nodes.has(edge.from)&&nodes.has(edge.to)&&edge.from!==edge.to&&(!options.evidence||edge.kind===options.evidence)){
      add(edge.from,edge.to,edge.id);
      if(options.direction==='both')add(edge.to,edge.from,edge.id);
    }
    if(result.work%limits.batch===0)yield {work:result.work,visited:result.visited};
  }
  for(const [node,next] of adjacency)adjacency.set(node,[...next.values()].sort((a,b)=>a.to.localeCompare(b.to)));

  const distance=new Map([[options.from,0]]),predecessors=new Map(),queue=[options.from];
  let predecessorCount=0,hopBound=false;
  result.visited=1;
  search: for(let head=0;head<queue.length;head++){
    const node=queue[head],depth=distance.get(node);
    if(distance.has(options.to)&&depth>=distance.get(options.to))break;
    if(depth>=result.hops){
      for(const arc of adjacency.get(node)||[]){
        if(result.work>=workLimit){result.status='work_limit';break search;}
        result.work++;
        if(!distance.has(arc.to)){hopBound=true;break;}
        if(result.work%limits.batch===0)yield {work:result.work,visited:result.visited};
      }
      continue;
    }
    for(const arc of adjacency.get(node)||[]){
      if(result.work>=workLimit){result.status='work_limit';break search;}
      result.work++;
      if(!distance.has(arc.to)){
        if(queue.length>=queueLimit){result.status='memory_limit';break search;}
        distance.set(arc.to,depth+1);queue.push(arc.to);result.visited++;
      }
      if(distance.get(arc.to)===depth+1){
        if(predecessorCount>=predecessorLimit){result.status='memory_limit';break search;}
        if(!predecessors.has(arc.to))predecessors.set(arc.to,[]);
        predecessors.get(arc.to).push({from:node,members:arc.members});predecessorCount++;
      }
      if(result.work%limits.batch===0)yield {work:result.work,visited:result.visited};
    }
  }
  if(!distance.has(options.to))return {...result,status:result.status==='complete'&&hopBound?'hop_limit':result.status};

  const stack=[{node:options.to,index:0}],reverseNodes=[options.to],reverseSteps=[];
  while(stack.length){
    if(result.work>=workLimit){result.status='work_limit';break;}
    result.work++;
    const frame=stack[stack.length-1];
    if(frame.node===options.from){
      if(result.paths.length>=pathLimit){if(result.status==='complete')result.status='result_limit';break;}
      result.paths.push({nodes:[...reverseNodes].reverse(),steps:[...reverseSteps].reverse()});
      stack.pop();reverseNodes.pop();reverseSteps.pop();
    }else{
      const parents=predecessors.get(frame.node)||[];
      if(frame.index>=parents.length){stack.pop();reverseNodes.pop();reverseSteps.pop();}
      else{
        const parent=parents[frame.index++];
        reverseSteps.push({from:parent.from,to:frame.node,members:parent.members});reverseNodes.push(parent.from);stack.push({node:parent.from,index:0});
      }
    }
    if(result.work%limits.batch===0)yield {work:result.work,visited:result.visited};
  }
  return result;
}

function networkMapPathContext() {
  const context=networkMapFocusContext(),state=networkMapPathState;
  return context&&state&&context.view===state.view&&context.project===state.project&&context.workspace===state.workspace&&context.view.summary.published_at===state.published?state:null;
}

function networkMapActivePath(view) {
  const state=networkMapPathContext();
  return state?.view===view&&state.result&&state.selected>=0?state.result.paths[state.selected]||null:null;
}

function invalidateNetworkMapPaths() {
  networkMapPathSequence++;
  const state=networkMapPathContext();
  if(state){state.running=false;state.result=null;state.selected=-1;state.status='idle';}
}

async function startNetworkMapPaths() {
  const state=networkMapPathContext();if(!state)return;
  invalidateNetworkMapPaths();
  const sequence=++networkMapPathSequence,options={from:state.from,to:state.to,hops:state.hops,direction:state.direction,evidence:state.evidence};
  state.running=true;state.status='running';renderNetworkMapGraph();
  const current=()=>networkMapPathSequence===sequence&&networkMapPathContext()===state;
  await new Promise(resolve=>setTimeout(resolve,0));
  const search=networkMapPathSearch(state.view,options);
  while(current()){
    const next=search.next();
    if(next.done){
      state.result=next.value;state.run=sequence;state.running=false;state.status=next.value.status;renderNetworkMapGraph();if(!$('#network-map-dialog')?.open)$('#map-path-status')?.focus({preventScroll:true});return;
    }
    await new Promise(resolve=>setTimeout(resolve,0));
  }
  search.return();
}

function networkMapPathNames(view) {
  const counts=new Map();
  for(const node of view.nodes)counts.set(node.name,(counts.get(node.name)||0)+1);
  return new Map(view.nodes.map(node=>[node.id,counts.get(node.name)>1?node.name+' · '+node.id.slice(0,12):node.name]));
}

function networkMapPathPickerHTML(state,end) {
  const node=state.view.nodes.find(node=>node.id===state[end]);
  return `<div class="scope-field map-path-field"><span id="map-path-${end}-label">${esc(t(end==='from'?'mapField_from':'mapField_to'))}</span><details class="scope-picker" id="map-path-${end}-picker"><summary aria-labelledby="map-path-${end}-label map-path-${end}-value"><span id="map-path-${end}-value" title="${esc([node?.resource,node?.ip,node?.scope,node?.id].filter(Boolean).join(' · '))}">${esc(node?networkMapPathNames(state.view).get(node.id)+' · '+t('mapKind_'+node.kind):t('mapPathChoose'))}</span></summary><div class="scope-picker-menu" tabindex="0" role="region" aria-label="${esc(t('mapPathChoose'))}"><div class="scope-search" role="search">${icon('search')}<input type="search" id="map-path-${end}-search" maxlength="200" placeholder="${esc(t('networkMapSearch'))}" aria-label="${esc(t('networkMapSearch'))}" autocomplete="off"></div><div id="map-path-${end}-choices"></div></div></details></div>`;
}

function renderNetworkMapPathChoices(end) {
  const state=networkMapPathContext();if(!state)return;
  const input=$(`#map-path-${end}-search`),target=$(`#map-path-${end}-choices`);
  if(!input||!target)return;
  const terms=String(input.value||'').normalize('NFKC').toLocaleLowerCase().trim().split(/\s+/).filter(Boolean);
  const matches=state.view.nodes.filter(node=>terms.every(term=>[node.name,node.resource,node.ip,node.scope,node.namespace,node.cluster,t('mapKind_'+node.kind)].some(value=>String(value||'').normalize('NFKC').toLocaleLowerCase().includes(term))));
  target.innerHTML=`<p class="map-path-choice-count" role="status">${esc(t('mapPathChoices').replace('{shown}',Math.min(100,matches.length)).replace('{count}',matches.length))}</p>${matches.slice(0,100).map(node=>`<button type="button" class="scope-choice map-path-choice" data-action="infra-map-path-pick" data-path-end="${end}" data-map-resource="${esc(node.id)}" data-path-scope="${state.scope}" aria-pressed="${state[end]===node.id}"><strong>${esc(node.name)}</strong><small>${esc([t('mapKind_'+node.kind),node.resource||node.ip,node.scope,node.namespace,node.id.slice(0,12)].filter(Boolean).join(' · '))}</small></button>`).join('')}`;
  const menu=target.closest?.('.scope-picker-menu');if(menu)menu.scrollTop=0;
}

function renderNetworkMapPaths(view) {
  const root=$('#map-paths'),context=networkMapFocusContext();if(!root||context?.view!==view)return;
  if(!networkMapPathContext()){
    networkMapPathSequence++;
    networkMapPathState={view,project:context.project,workspace:context.workspace,scope:++networkMapPathScope,published:view.summary.published_at,from:networkMapFocus?.node||'',to:'',hops:4,direction:'forward',evidence:'',running:false,status:'idle',result:null,selected:-1};
  }
  const state=networkMapPathState,open=$('#map-path-panel')?.open;
  const names=networkMapPathNames(view);
  const results=state.result?.paths||[];
  const output=state.status==='idle'?'':`<p class="map-path-status" id="map-path-status" tabindex="-1" role="status">${esc(t('mapPathStatus_'+state.status))}${state.result?' · '+state.result.work.toLocaleString(formatLocale())+' / '+networkMapPathLimits.work.toLocaleString(formatLocale())+' '+esc(t('mapPathWork')):''}</p>${state.result&&!results.length&&state.status!=='invalid'?`<p class="map-path-note">${esc(t('mapPathNone'))}</p>`:''}`;
  const paths=results.map((path,index)=>`<li><div class="map-path-result-heading"><strong>${esc(t('mapPathResult').replace('{number}',index+1).replace('{hops}',path.steps.length))}</strong><button type="button" class="button secondary small" data-action="infra-map-path-show" data-path-index="${index}" data-path-run="${state.run}" data-path-scope="${state.scope}" aria-pressed="${state.selected===index}">${esc(t('mapPathShow'))}</button></div><p class="map-path-sequence">${path.nodes.map(id=>esc(names.get(id)||id)).join(' — ')}</p><details class="map-path-hop-list"><summary>${esc(t('mapPathInspectHops'))}</summary><ol>${path.steps.map((step,hop)=>`<li><span>${esc(names.get(step.from))} — ${esc(names.get(step.to))}</span><button type="button" class="text-link" data-action="infra-map-path-hop" data-path-index="${index}" data-path-hop="${hop}" data-path-run="${state.run}" data-path-scope="${state.scope}">${esc(t('mapPathEvidence').replace('{count}',step.members.length))}</button></li>`).join('')}</ol></details></li>`).join('');
  root.innerHTML=`<details class="map-detail-section map-paths" id="map-path-panel" ${open||state.selected>=0?'open':''}><summary><span>${esc(t('mapPathTitle'))}</span><span class="map-coverage-stop">${results.length||''}</span>${icon('chevron')}</summary><div class="map-path-body"><div class="map-path-heading"><p>${esc(t('mapPathScope'))}</p><button type="button" class="button scanner-more-info small" data-action="infra-map-path-info">${icon('info')}${esc(t('scannerMoreInfo'))}</button></div><div class="map-path-endpoints">${networkMapPathPickerHTML(state,'from')}${networkMapPathPickerHTML(state,'to')}</div><div class="map-path-options"><label><span>${esc(t('mapPathHops'))}</span><select id="map-path-hops">${[1,2,3,4,5,6].map(hops=>`<option value="${hops}" ${state.hops===hops?'selected':''}>${hops}</option>`).join('')}</select></label><label><span>${esc(t('mapPathDirection'))}</span><select id="map-path-direction">${['forward','both'].map(direction=>`<option value="${direction}" ${state.direction===direction?'selected':''}>${esc(t('mapPathDirection_'+direction))}</option>`).join('')}</select></label><label><span>${esc(t('networkMapEvidence'))}</span><select id="map-path-evidence"><option value="">${esc(t('networkMapAllLinks'))}</option>${['observed','configured','inferred'].map(kind=>`<option value="${kind}" ${state.evidence===kind?'selected':''}>${esc(t('mapEvidence_'+kind))}</option>`).join('')}</select></label></div><div class="map-path-actions"><span>${esc(t('mapPathLimits'))}</span><div class="button-group">${state.selected>=0?`<button type="button" class="button secondary small" data-action="infra-map-path-exit">${esc(t('mapPathExit'))}</button>`:''}${state.running?`<button type="button" class="button secondary small" data-action="infra-map-path-cancel">${esc(t('cancel'))}</button>`:`<button type="button" class="button secondary small" data-action="infra-map-path-search" ${!state.from||!state.to||state.from===state.to?'disabled':''}>${icon('search')}${esc(t('mapPathSearch'))}</button>`}</div></div>${output}${paths?`<ol class="map-path-results">${paths}</ol>`:''}${state.selected>=0?`<p class="map-path-note">${esc(t('mapPathViewHint'))}</p>`:''}</div></details>`;
  for(const end of ['from','to']){
    const picker=$(`#map-path-${end}-picker`);
    picker.addEventListener('toggle',()=>{
      if(!picker.isConnected)return;
      if(picker.open){renderNetworkMapPathChoices(end);$(`#map-path-${end}-search`).focus({preventScroll:true});positionScopePicker(picker);}
      else $(`#map-path-${end}-search`).value='';
    });
    $(`#map-path-${end}-search`).addEventListener('input',()=>{renderNetworkMapPathChoices(end);positionScopePicker(picker);});
  }
  for(const key of ['hops','direction','evidence'])$(`#map-path-${key}`).addEventListener('change',event=>{
    invalidateNetworkMapPaths();state[key]=key==='hops'?Number(event.target.value):event.target.value;renderNetworkMapGraph();$(`#map-path-${key}`).focus();
  });
}

function handleNetworkMapPathAction(action,target) {
  const state=networkMapPathContext();if(!state)return;
  if(action==='info'){showNetworkMapDialog(t('mapPathTitle'),`<p class="map-dialog-note">${esc(t('mapPathHelp'))}</p><p class="map-dialog-note">${esc(t('mapPathScope'))}</p><p class="map-dialog-note">${esc(t('mapPathLimits'))}</p>`);return;}
  if(action==='search'){if(!target.disabled)void startNetworkMapPaths();return;}
  if(action==='cancel'){networkMapPathSequence++;state.running=false;state.status='cancelled';state.result=null;state.selected=-1;renderNetworkMapGraph();$('[data-action="infra-map-path-search"]')?.focus();return;}
  if(action==='exit'){const selected=state.selected;state.selected=-1;renderNetworkMapGraph();if($('#map-tools-panel')?.open)$('[data-action="infra-map-path-show"][data-path-index="'+selected+'"]')?.focus();else $('.map-canvas')?.focus();return;}
  if(target.dataset.pathScope!==String(state.scope))return;
  if(action==='pick'){
    const end=target.dataset.pathEnd,id=target.dataset.mapResource;
    if(!['from','to'].includes(end)||!state.view.nodes.some(node=>node.id===id))return;
    invalidateNetworkMapPaths();state[end]=id;
    if(state.from===state.to)state[end==='from'?'to':'from']='';
    renderNetworkMapGraph();$(`#map-path-${end}-picker > summary`)?.focus();return;
  }
  if(target.dataset.pathRun!==String(state.run))return;
  const index=Number(target.dataset.pathIndex),path=Number.isInteger(index)&&state.result?.paths[index];if(!path)return;
  if(action==='show'){state.selected=index;const panel=$('#map-tools-panel');if(panel)panel.open=false;renderNetworkMapGraph();$('.map-canvas')?.focus();return;}
  if(action==='hop'){
    const hop=Number(target.dataset.pathHop),step=Number.isInteger(hop)&&path.steps[hop];if(!step)return;
    openNetworkMapLink({members:step.members,from:step.from,to:step.to},state.view,{nodes:state.view.nodes.map(node=>({...node,label:node.name}))},t('mapPathHopEvidence'));
  }
}

function networkMapWorkspace() {
  return state?.data_directory || state?.storage_paths?.database || '';
}

function networkMapFocusContext() {
  const cache = networkMapCache;
  return cache && route()[0] === 'infrastructure' && route()[2] === 'map' && route()[1] === cache.project && cache.workspace === networkMapWorkspace() ? cache : null;
}

function focusNetworkMapResource(resource, project, published) {
  const cache = networkMapFocusContext();
  if (!cache || cache.project !== project || cache.view.summary.published_at !== published || !cache.view.nodes.some(node => node.id === resource)) return false;
  if(networkMapPathState)networkMapPathState.selected=-1;
  const before = networkMapFocus?.before || {...networkMapFilter};
  networkMapFocus = {node:resource, hops:1, project, workspace:cache.workspace, before};
  networkMapFilter = {...networkMapFilter, search:'', kind:''};
  return true;
}

function clearNetworkMapFocus() {
  if (networkMapFocus) networkMapFilter = {...networkMapFocus.before};
  networkMapFocus = null;
}

function networkMapLoadBalancingKind(kind) {
  return ['forwarding_rule','backend','proxy','url_map'].includes(kind);
}

function networkMapMatchesResource(node, filter) {
  const kindMatches = !filter.kind || node.kind===filter.kind || filter.kind==='load_balancing' && networkMapLoadBalancingKind(node.kind);
  const query = filter.search.trim().toLocaleLowerCase();
  const labels = [node.name,node.ip,node.scope,node.namespace,node.cluster,node.resource,node.kind,t('mapKind_'+node.kind)];
  if(networkMapLoadBalancingKind(node.kind))labels.push(t('mapKind_load_balancing'),'load balancer','load balancing');
  return kindMatches && (!query || labels.some(value=>String(value||'').toLocaleLowerCase().includes(query)));
}

function networkMapNeighborhood(view, filter, focus, securityMatch=()=>true) {
  const matches = node => networkMapMatchesResource(node,filter);
  const eligible = new Set(view.nodes.filter(node => node.id === focus.node || matches(node) && securityMatch(node)).map(node => node.id));
  const adjacency = new Map();
  const edges = view.edges.filter(edge => (!filter.evidence || edge.kind === filter.evidence) && eligible.has(edge.from) && eligible.has(edge.to));
  for (const edge of edges) {
    if (!adjacency.has(edge.from)) adjacency.set(edge.from,new Set());
    if (!adjacency.has(edge.to)) adjacency.set(edge.to,new Set());
    adjacency.get(edge.from).add(edge.to); adjacency.get(edge.to).add(edge.from);
  }
  const distance = new Map([[focus.node,0]]), queue = [focus.node], hops = focus.hops === 2 ? 2 : 1;
  for (let index=0; index<queue.length; index++) {
    const node = queue[index], depth = distance.get(node);
    if (depth >= hops) continue;
    for (const neighbor of adjacency.get(node) || []) if (!distance.has(neighbor)) { distance.set(neighbor,depth+1); queue.push(neighbor); }
  }
  return {distance,edges:edges.filter(edge => distance.has(edge.from) && distance.has(edge.to))};
}

function networkMapDisplay(view, filter=networkMapFilter, focus=networkMapFocus, security=networkMapSecurityForView(view)) {
  const findings = new Map();
  for (const entry of security?.findings || []) if (entry.node && (!networkMapSecurityFilter.severity || entry.finding.severity===networkMapSecurityFilter.severity)) {
    if (!findings.has(entry.node)) findings.set(entry.node,[]);
    findings.get(entry.node).push(entry);
  }
  const securityActive = !!security && (networkMapSecurityFilter.findingsOnly || !!networkMapSecurityFilter.severity);
  const securityMatch = node => !securityActive || findings.has(node.id);
  const all = new Map(view.nodes.map(node => [node.id,node]));
  const path = networkMapActivePath(view);
  const active = !path && focus && all.has(focus.node) ? focus : null;
  let included, edges, distance = new Map();
  if (path) {
    included=new Set(path.nodes);const ids=new Set(path.steps.flatMap(step=>step.members));edges=view.edges.filter(edge=>ids.has(edge.id));
  } else if (active) {
    const neighborhood = networkMapNeighborhood(view,filter,active,securityMatch);
    distance = neighborhood.distance; included = new Set(distance.keys()); edges = neighborhood.edges;
  } else {
    const matches = node => networkMapMatchesResource(node,filter);
    const selected = new Set(view.nodes.filter(node=>matches(node)&&securityMatch(node)).map(node => node.id));
    edges = view.edges.filter(edge => (!filter.evidence || edge.kind === filter.evidence) && (securityActive ? selected.has(edge.from) && selected.has(edge.to) : selected.has(edge.from) || selected.has(edge.to)));
    included = new Set(selected); for (const edge of edges) { included.add(edge.from); included.add(edge.to); }
  }
  const groups = new Map(), membership = new Map();
  const changes = new Map((view.changes?.status==='compared'?view.changes.nodes||[]:[]).filter(change=>change.after).map(change=>[change.id,change.status]));
  const grouped = filter.grouped && !active && !path;
  for (const node of view.nodes) {
    if (!included.has(node.id)) continue;
    const scope = [node.cluster || node.scope || '',node.namespace || ''].join(' · ');
    const id = grouped ? JSON.stringify([node.kind,scope]) : node.id;
    if (!groups.has(id)) groups.set(id,{...node,id,count:0,members:[],internal:0,label:grouped?t('mapKind_'+node.kind):node.name,focused:active?.node===node.id,distance:distance.get(node.id)});
    const group = groups.get(id);
    group.path=!!path;
    group.security ||= [];group.security.push(...(findings.get(node.id)||[]));
    const change = changes.get(node.id);
    if (change && (change==='changed' || !group.change)) group.change=change;
    group.count++; group.members.push(node.id); membership.set(node.id,id);
  }
  for (const node of groups.values()) if (node.count === 1) node.label = node.name;
  // Keep frontends ahead of their many backend and neighboring resources in
  // the bounded load-balancing view. No resource identities are combined.
  const rank = node => filter.kind==='load_balancing' ? ({forwarding_rule:0,proxy:1,url_map:2,backend:3}[node.kind]??4) : 0;
  const nodes = [...groups.values()].sort((a,b) => (active ? a.distance-b.distance : 0) || rank(a)-rank(b) || a.kind.localeCompare(b.kind) || a.label.localeCompare(b.label) || a.id.localeCompare(b.id));
  const visible = nodes.slice(0,80), visibleIDs = new Set(visible.map(node => node.id));
  const aggregated = new Map();
  for (const edge of edges) {
    const from = membership.get(edge.from), to = membership.get(edge.to);
    if (from === to) { const group=groups.get(from); if(group)group.internal++; continue; }
    if (!visibleIDs.has(from) || !visibleIDs.has(to)) continue;
    const key = JSON.stringify([from,to,edge.kind,edge.protocol,edge.port,edge.relation]);
    if (!aggregated.has(key)) aggregated.set(key,{...edge,from,to,records:0,bytes:0,links:0,members:[],bytes_known:true,first_seen:'',last_seen:''});
    const group = aggregated.get(key);
    group.members.push(edge.id);group.records+=Number(edge.records||0);group.bytes+=Number(edge.bytes||0);group.links++;
    group.bytes_known=group.bytes_known&&edge.bytes_known===true;
    if (Number.isFinite(Date.parse(edge.first_seen)) && (!group.first_seen || Date.parse(edge.first_seen)<Date.parse(group.first_seen))) group.first_seen=edge.first_seen;
    if (Number.isFinite(Date.parse(edge.last_seen)) && (!group.last_seen || Date.parse(edge.last_seen)>Date.parse(group.last_seen))) group.last_seen=edge.last_seen;
  }
  edges = [...aggregated.values()];
  if (path) edges.forEach(edge=>{edge.path=true;});
  if (active) edges.sort((a,b) => Number(b.from===active.node||b.to===active.node)-Number(a.from===active.node||a.to===active.node));
  return {nodes:visible,edges:edges.slice(0,180),truncated:nodes.length>80||edges.length>180,all,focus:active,path,neighborCount:active?Math.max(0,nodes.length-1):0};
}

function renderNetworkMapFocus(view, display) {
  const bar = $('#map-focus-bar'), toggle = $('#map-grouped');
  if (toggle) { toggle.disabled=!!display.focus||!!display.path; toggle.checked=display.focus||display.path?false:networkMapFilter.grouped; }
  for (const [selector,key] of [['#map-search','search'],['#map-kind','kind'],['#map-evidence','evidence']]) if ($(selector)) {$(selector).value=networkMapFilter[key];$(selector).disabled=!!display.path;}
  if (!bar) return;
  if(display.path){
    bar.hidden=false;
    bar.innerHTML=`<div class="map-focus-heading"><strong>${esc(t('mapToolsPathActive'))}</strong><button type="button" class="button secondary small" data-action="infra-map-path-exit">${esc(t('mapPathExit'))}</button></div>`;
    return;
  }
  bar.hidden = !display.focus;
  if (!display.focus) { bar.innerHTML=''; return; }
  const node = display.all.get(display.focus.node);
  bar.innerHTML = `<div class="map-focus-heading"><div class="map-focus-title"><span>${esc(t('mapFocusTitle'))}</span><strong>${esc(node.name)}</strong></div><div class="button-group"><div class="map-hop-controls" role="group" aria-label="${esc(t('mapFocusDistance'))}">${[1,2].map(hops => `<button type="button" class="button secondary small ${display.focus.hops===hops?'is-active':''}" data-action="infra-map-hop" data-hops="${hops}" aria-pressed="${display.focus.hops===hops}">${esc(t('mapFocusHop'+hops))}</button>`).join('')}</div><button type="button" class="button secondary small" data-action="infra-map-unfocus">${esc(t('mapFocusBack'))}</button></div></div><p>${esc(t('mapFocusCount').replace('{count}',Number(display.neighborCount).toLocaleString(formatLocale())))}</p><p>${esc(t('mapFocusHint'))}</p>`;
}

function networkMapChangeEntries(view) {
  if (view.changes?.version !== 1 || view.changes.status !== 'compared') return [];
  return [...(view.changes.nodes || []).map(change => ({...change,type:'node'})),...(view.changes.edges || []).map(change => ({...change,type:'edge'}))];
}

function networkMapChangeNames(view) {
  const names = new Map(view.nodes.map(node => [node.id,node.name]));
  for (const change of view.changes?.nodes || []) if (!names.has(change.id)) names.set(change.id,(change.before || change.after).name);
  return names;
}

function networkMapChangeName(entry, view, names) {
  const item = entry.after || entry.before;
  if (entry.type === 'node') return item.name;
  names ||= networkMapChangeNames(view);
  return `${names.get(item.from) || item.from} → ${names.get(item.to) || item.to}`;
}

function networkMapComparisonCoverageHTML(changes) {
  const snapshots = [['mapChangesBefore',changes.previous],['mapChangesAfter',changes.current]].map(([label,snapshot]) => {
    const coverage = snapshot.coverage;
    const period = validDate(snapshot.from) && validDate(snapshot.to) ? `${fmtDate(snapshot.from)} — ${fmtDate(snapshot.to)}` : t('mapCoverageUnavailable');
    const status = value => t(value==='complete'?'complete':value==='disabled'?'mapCoverageDisabled':'mapChangesLimited');
    const sources = Object.entries(coverage?.sources || {}).map(([source,count]) => `<li><span>${esc(t('mapCoverageSource_'+source))}</span><span>${esc(t('mapCoverageRead'))}: ${Number(count.read||0)} · ${esc(t('mapCoverageSkipped'))}: ${Number(count.skipped||0)}</span></li>`).join('');
    return `<section class="map-change-snapshot"><h3>${esc(t(label))}</h3><p>${esc(period)}</p><p>${esc(t('mapCoverageInventory'))}: ${esc(status(snapshot.inventory))}<br>${esc(t('mapCoverageLogs'))}: ${esc(status(snapshot.logs))}</p>${coverage?`<p>${esc(t('mapCoverageStop_'+coverage.stop))}</p><ul class="map-comparison-sources">${sources}</ul>`:''}</section>`;
  }).join('');
  return `<details class="map-comparison-coverage"><summary>${esc(t('mapChangesCoverageDetails'))}</summary><div class="map-change-snapshots">${snapshots}</div></details>`;
}

function renderNetworkMapChanges(view) {
  const root = $('#map-changes');
  if (!root) return;
  const open = $('#map-change-panel')?.open, c = view.changes;
  const heading = `<span>${esc(t('mapChangesTitle'))}</span>`;
  if (!c || c.version !== 1 || c.status !== 'compared') {
    const message = c?.status === 'settings_changed' ? 'mapChangesSettings' : 'mapChangesBaseline';
    root.innerHTML = `<details class="map-detail-section map-changes" id="map-change-panel" ${open?'open':''}><summary>${heading}<span class="map-coverage-stop">${esc(t('mapChangesBaselineShort'))}</span>${icon('chevron')}</summary><p class="map-changes-note">${esc(t(message))}</p></details>`;
    return;
  }
  const entries = networkMapChangeEntries(view), f = networkMapChangeFilter, names = networkMapChangeNames(view);
  const query = f.search.trim().toLocaleLowerCase();
  const filtered = entries.filter(entry => (!f.status || entry.status === f.status) && (!f.type || entry.type === f.type) && (!query || [networkMapChangeName(entry,view,names),...[entry.before,entry.after].flatMap(item=>item?[item.name,item.resource,item.ip,item.scope,item.protocol,item.port]:[])].some(value=>String(value??'').toLocaleLowerCase().includes(query))));
  const pages = Math.max(1,Math.ceil(filtered.length/50));
  networkMapChangePage = Math.min(networkMapChangePage,pages);
  const rows = filtered.slice((networkMapChangePage-1)*50,networkMapChangePage*50).map(entry => `<tr><td><button type="button" class="map-change-detail text-link" data-action="infra-map-change" data-map-resource="${esc(entry.id)}" data-map-kind="${entry.type}" data-map-published="${esc(c.current.published_at)}">${esc(networkMapChangeName(entry,view,names))}</button><small>${esc(entry.type==='node'?t('mapKind_'+(entry.after||entry.before).kind):t('networkMapLinks')+' · '+t('mapEvidence_'+(entry.after||entry.before).kind)+' · '+((entry.after||entry.before).protocol||'').toUpperCase()+((entry.after||entry.before).port?' : '+(entry.after||entry.before).port:''))}</small></td><td>${pill(t('mapChange_'+entry.status),entry.status==='changed'?'review':'')}</td><td>${esc(t(entry.comparable?'mapChangesComparable':'mapChangesLimited'))}</td></tr>`).join('');
  root.innerHTML = `<details class="map-detail-section map-changes" id="map-change-panel" ${open?'open':''}><summary>${heading}<span class="map-coverage-stop">${esc(String(entries.length))}</span>${icon('chevron')}</summary><div class="map-changes-body"><p class="map-changes-period">${esc(fmtDate(c.previous.published_at))} → ${esc(fmtDate(c.current.published_at))}</p><div class="map-changes-counts">${['first_observed','changed','not_observed'].map(status => `<span>${esc(t('mapChange_'+status))}<strong>${entries.filter(entry=>entry.status===status).length}</strong></span>`).join('')}</div><div class="map-coverage-states"><span>${esc(t('mapCoverageInventory'))}: ${esc(t(c.inventory_comparable?'mapChangesComparable':'mapChangesLimited'))}</span><span>${esc(t('mapCoverageLogs'))}: ${esc(t(c.logs_comparable?'mapChangesComparable':'mapChangesLimited'))}</span></div><p class="map-changes-note">${esc(t('mapChangesCaution'))}</p>${networkMapComparisonCoverageHTML(c)}<div class="map-change-filters"><label><span>${esc(t('mapChangesSearch'))}</span><input id="map-change-search" type="search" maxlength="200" value="${esc(f.search)}"></label><label><span>${esc(t('mapChangesStatus'))}</span><select id="map-change-status"><option value="">${esc(t('mapChangesAll'))}</option>${['first_observed','changed','not_observed'].map(status=>`<option value="${status}" ${f.status===status?'selected':''}>${esc(t('mapChange_'+status))}</option>`).join('')}</select></label><label><span>${esc(t('mapChangesType'))}</span><select id="map-change-type"><option value="">${esc(t('mapChangesAll'))}</option>${['node','edge'].map(type=>`<option value="${type}" ${f.type===type?'selected':''}>${esc(t(type==='node'?'networkMapResources':'networkMapLinks'))}</option>`).join('')}</select></label></div><div class="map-change-table" tabindex="0" role="region" aria-label="${esc(t('mapChangesTitle'))}"><table><thead><tr>${['mapChangesItem','mapChangesStatus','mapChangesCoverage'].map(key=>`<th scope="col">${esc(t(key))}</th>`).join('')}</tr></thead><tbody>${rows || `<tr><td colspan="3">${esc(t('mapChangesEmpty'))}</td></tr>`}</tbody></table></div><div class="map-change-pagination"><span>${esc(String(filtered.length))} · ${networkMapChangePage} / ${pages}</span><div class="button-group"><button type="button" class="button secondary small" data-action="infra-map-changes-prev" ${networkMapChangePage===1?'disabled':''}>${esc(t('previousPage'))}</button><button type="button" class="button secondary small" data-action="infra-map-changes-next" ${networkMapChangePage===pages?'disabled':''}>${esc(t('nextPage'))}</button></div></div></div></details>`;
  $('#map-change-search').addEventListener('input',event => {
    networkMapChangeFilter.search = event.target.value;
    clearTimeout(networkMapChangesTimer);
    networkMapChangesTimer = setTimeout(() => {
      if (networkMapFocusContext()?.view !== view) return;
      const start = event.target.selectionStart, end = event.target.selectionEnd;
      networkMapChangePage=1;renderNetworkMapChanges(view);
      $('#map-change-search').focus();$('#map-change-search').setSelectionRange(start,end);
    },150);
  });
  for (const key of ['status','type']) $('#map-change-'+key).addEventListener('change',event => {networkMapChangeFilter[key]=event.target.value;networkMapChangePage=1;renderNetworkMapChanges(view);$('#map-change-'+key).focus();});
}

function openNetworkMapChange(target) {
  const view = networkMapFocusContext()?.view;
  if (!view || view.changes?.current?.published_at !== target.dataset.mapPublished) return;
  const entry = networkMapChangeEntries(view).find(change=>change.id===target.dataset.mapResource && change.type===target.dataset.mapKind);
  if (!entry) return;
  const detail = (item,side) => {
    if (!item) return `<section class="map-change-snapshot"><h3>${esc(t(side))}</h3><p>${esc(t('mapChangesAbsent'))}</p></section>`;
    const fields = entry.type==='node' ? [['name','mapField_name'],['resource','mapField_resource'],['scope','mapField_scope'],['ip','mapField_ip'],['public','mapField_public'],['cluster','mapField_cluster'],['namespace','mapField_namespace'],['source','mapField_source']] : [['from','mapField_from'],['to','mapField_to'],['kind','mapField_kind'],['relation','mapField_relation'],['source','mapField_source'],['protocol','mapField_protocol'],['port','mapField_port'],['role','mapField_role'],['decision','mapField_decision']];
    const value = key => {
      const raw = item[key];
      if (typeof raw==='boolean') return t(raw?'mapChangesYes':'mapChangesNo');
      if (['from','to'].includes(key)) {
        const change = view.changes.nodes?.find(change=>change.id===raw);
        const name = side==='mapChangesBefore' ? change?.before?.name : change?.after?.name;
        return name || view.nodes.find(node=>node.id===raw)?.name || raw;
      }
      const prefix = {kind:'mapEvidence_',relation:'mapRelation_',source:'mapSource_',role:'mapRole_',decision:'mapDecision_'}[key];
      if (key==='source' && ['inventory','vpc_flow','firewall','http_lb'].includes(raw) && entry.type==='edge') return t('mapCoverageSource_'+raw);
      return prefix && raw ? t(prefix+raw) : raw;
    };
    return `<section class="map-change-snapshot"><h3>${esc(t(side))}</h3>${networkMapDetailRows(fields.map(([key,label])=>[label,value(key)]))}</section>`;
  };
  const action = entry.type==='node' && entry.after ? `<button type="button" class="button secondary small map-focus-resource" data-action="infra-map-focus" data-map-resource="${esc(entry.id)}" data-map-project="${esc(networkMapCache.project)}" data-map-published="${esc(view.summary.published_at)}">${icon('eye')}${esc(t('mapFocusAction'))}</button>` : '';
  const period = `${fmtDate(view.changes.previous.published_at)} → ${fmtDate(view.changes.current.published_at)}`;
  showNetworkMapDialog(networkMapChangeName(entry,view),`<div class="detail-tags">${pill(t('mapChange_'+entry.status))}${pill(t(entry.comparable?'mapChangesComparable':'mapChangesLimited'),entry.comparable?'':'review')}</div><p class="map-dialog-note">${esc(period)}</p><p class="map-dialog-note">${esc(t('mapChangesCaution'))}</p>${entry.fields?.length?`<p class="map-dialog-note">${esc(t('mapChangesFields'))}: ${entry.fields.map(field=>esc(t('mapField_'+field))).join(' · ')}</p>`:''}<div class="map-change-snapshots">${detail(entry.before,'mapChangesBefore')}${detail(entry.after,'mapChangesAfter')}</div>${action}`);
}

function networkMapSameLink(edge,ids) {
  const members=edge.members||[edge.id];
  return members.length===ids.length && members.every((id,index)=>id===ids[index]);
}

function clearNetworkMapLinkSelection() {
  networkMapLinkSelection=null;
  for(const link of document.querySelectorAll('[data-map-link]'))link.classList.remove('is-selected');
}

function networkMapLinkContext() {
  const context=networkMapFocusContext(), selection=networkMapLinkSelection;
  return context && selection && context.view===selection.view && context.project===selection.project && context.workspace===selection.workspace && context.view.summary.published_at===selection.published ? selection : null;
}

function networkMapLinkTime(value) {
  return Number.isFinite(Date.parse(value)) ? fmtDate(value) : '—';
}

function networkMapLinkItemHTML(edge,byID,open=false,endpoints=false) {
  const from=byID.get(edge.from),to=byID.get(edge.to);
  const protocol=edge.protocol?edge.protocol.toUpperCase()+(edge.port?' : '+Number(edge.port):''):'—';
  const source=['inventory','vpc_flow','firewall','http_lb'].includes(edge.source)?t('mapCoverageSource_'+edge.source):t('mapCoverageUnavailable');
  const decision=['observed','dropped','allowed','denied','unknown'].includes(edge.decision)?t('mapDecision_'+edge.decision):t('mapDecision_unknown');
  const role=['request','reply','unknown'].includes(edge.role)?t('mapRole_'+edge.role):t('mapRole_unknown');
  const buttons=endpoints?`<div class="map-link-endpoint-actions">${[['mapField_from',from],['mapField_to',to]].filter(([,node])=>node).map(([key,node])=>`<button type="button" class="button secondary small" data-action="infra-map-link-endpoint" data-map-resource="${esc(node.id)}" aria-label="${esc(t('mapLinkEndpoint')+' · '+t(key)+' · '+node.name)}"><span>${esc(t(key))}</span><strong>${esc(node.name)}</strong></button>`).join('')}</div>`:'';
  const rows=[['mapLinkFromIdentity',from?.resource||from?.ip||edge.from],['mapLinkToIdentity',to?.resource||to?.ip||edge.to],['networkMapEvidence',t('mapEvidence_'+edge.kind)],['mapLinkRelation',t('mapRelation_'+edge.relation)],['mapField_source',source],['mapField_protocol',protocol],['networkMapBackend',edge.relation==='http_frontend'?t('networkMapBackendUnknown'):''],['networkMapInitiation',role],['networkMapDecision',decision],['networkMapRecords',Number(edge.records||0).toLocaleString(formatLocale())],['networkMapReportedBytes',edge.bytes_known===true?(Number(edge.bytes||0)/1048576).toFixed(2)+' MiB':t('mapLinkBytesUnknown')],['mapLinkEvidenceTimes',networkMapLinkTime(edge.first_seen)+' — '+networkMapLinkTime(edge.last_seen)]];
  return `<details class="map-detail-item map-link-item" ${open?'open':''}><summary><span class="map-detail-name">${esc(from?.name||edge.from)} → ${esc(to?.name||edge.to)}</span><span class="map-detail-meta">${esc(t('mapEvidence_'+edge.kind))} · ${esc(t('mapRelation_'+edge.relation))}${edge.protocol?' · '+esc(protocol):''} · ${Number(edge.records||0).toLocaleString(formatLocale())} ${esc(t('networkMapRecords'))}</span></summary>${buttons}${networkMapDetailRows(rows)}</details>`;
}

function openNetworkMapLink(link,view,display,title='') {
  const context=networkMapFocusContext();
  if (!link || context?.view!==view) return;
  const ids=(link.members||[link.id]).filter(id=>typeof id==='string'), selected=new Set(ids);
  const edges=view.edges.filter(edge=>selected.has(edge.id));
  if (!edges.length || edges.length!==selected.size) return;
  const names=new Map(display.nodes.map(node=>[node.id,node.label]));
  networkMapLinkSelection={view,ids,project:context.project,workspace:context.workspace,published:view.summary.published_at,page:1,title:title||`${names.get(link.from)||t('mapField_from')} → ${names.get(link.to)||t('mapField_to')}`};
  const index=(display.edges||networkMapDisplay(view).edges).findIndex(edge=>networkMapSameLink(edge,ids));
  for(const line of document.querySelectorAll('[data-map-link]'))line.classList.toggle('is-selected',Number(line.dataset.mapLink)===index);
  renderNetworkMapLink();
}

function renderNetworkMapLink() {
  const selection=networkMapLinkContext();if(!selection)return;
  const ids=new Set(selection.ids), view=selection.view, byID=new Map(view.nodes.map(node=>[node.id,node]));
  const edges=view.edges.filter(edge=>ids.has(edge.id));
  const pages=Math.max(1,Math.ceil(edges.length/50));selection.page=Math.max(1,Math.min(selection.page,pages));
  const body=edges.slice((selection.page-1)*50,selection.page*50).map(edge=>networkMapLinkItemHTML(edge,byID,edges.length===1,true)).join('');
  showNetworkMapDialog(selection.title,`<div class="detail-tags">${pill(t('mapLinkDetails'))}${pill(edges.length.toLocaleString(formatLocale())+' '+t('networkMapLinks'))}</div><p class="map-dialog-note">${esc(t('mapLinkHint'))}</p><p class="map-dialog-note">${esc(t('mapLinkPublishedAt'))}: ${esc(networkMapLinkTime(selection.published))}</p><div class="map-detail-section map-link-evidence">${body}</div>${pages>1?`<div class="map-change-pagination"><span>${selection.page} / ${pages}</span><div class="button-group"><button type="button" class="button secondary small" data-action="infra-map-link-prev" ${selection.page===1?'disabled':''}>${esc(t('previousPage'))}</button><button type="button" class="button secondary small" data-action="infra-map-link-next" ${selection.page===pages?'disabled':''}>${esc(t('nextPage'))}</button></div></div>`:''}`,true);
}

function pageNetworkMapLink(offset) {
  const selection=networkMapLinkContext();if(!selection)return;
  selection.page+=offset;renderNetworkMapLink();
  $(`[data-action="infra-map-link-${offset>0?'next':'prev'}"]`)?.focus();
}

function openNetworkMapLinkEndpoint(id) {
  const selection=networkMapLinkContext();if(!selection)return;
  const edges=selection.view.edges.filter(edge=>selection.ids.includes(edge.id));
  if (!edges.some(edge=>edge.from===id||edge.to===id)) return;
  const node=selection.view.nodes.find(node=>node.id===id);
  if(node)openNetworkMapNode(node,selection.view);
}

$('#network-map-dialog').addEventListener('close',()=>{
  const selection=networkMapLinkContext();clearNetworkMapLinkSelection();
  if(!selection)return;
  requestAnimationFrame(()=>{
    const context=networkMapFocusContext();if(context?.view!==selection.view)return;
    const index=networkMapDisplay(context.view).edges.findIndex(edge=>networkMapSameLink(edge,selection.ids));
    const target=index>=0?$(`.map-link[data-map-link="${index}"]`):$('.map-canvas');
    target?.focus({preventScroll:true});
  });
});

function networkMapSVG(display) {
 const columns=[[],[],[],[],[]];
 const column=node=>['network','subnet'].includes(node.kind)?0:['router','forwarding_rule','backend','proxy','url_map'].includes(node.kind)?1:['cluster','namespace','workload','pod','service','instance'].includes(node.kind)?2:['database','cache'].includes(node.kind)?3:node.public?4:3;
 display.nodes.forEach(node=>columns[column(node)].push(node));
 const height=Math.max(460,...columns.map(nodes=>nodes.length*90+48)),positions=new Map();
 columns.forEach((nodes,c)=>nodes.forEach((node,r)=>positions.set(node.id,{x:20+c*234,y:28+r*90})));
 const names=new Map(display.nodes.map(node=>[node.id,node.label]));
 const lines=display.edges.map((edge,index)=>{
  const a=positions.get(edge.from),b=positions.get(edge.to);if(!a||!b)return '';
  const forward=b.x>a.x,x1=a.x+(forward?190:0),x2=b.x+(forward?0:190),y1=a.y+30,y2=b.y+30;
  const same=a.x===b.x;
  const start=same?a.x+190:x1,end=same?b.x+190:x2;
  const bend=same?22:Math.max(50,Math.abs(x2-x1)/2),c1=same?start+bend:x1+(forward?bend:-bend),c2=same?end+bend:x2+(forward?-bend:bend);
  const label=edge.relation==='http_frontend'?t('mapFrontendShort'):edge.protocol?edge.protocol.toUpperCase()+(edge.port?' : '+edge.port:''):t('mapRelation_'+edge.relation);
  const path=`M ${start} ${y1} C ${c1} ${y1} ${c2} ${y2} ${end} ${y2}`;
  const description=`${names.get(edge.from)} → ${names.get(edge.to)} · ${t('mapEvidence_'+edge.kind)} · ${label} · ${edge.links||1} ${t('networkMapLinks')}`;
  const selected=networkMapLinkSelection && networkMapLinkSelection.view===networkMapCache?.view && networkMapSameLink(edge,networkMapLinkSelection.ids);
  return `<g class="map-link ${esc(edge.kind)}${selected?' is-selected':''}${edge.path?' is-path':''}" role="button" tabindex="0" aria-haspopup="dialog" aria-controls="network-map-dialog" aria-label="${esc(t('mapLinkOpen')+' · '+description)}" data-map-link="${index}"><title>${esc(description)}</title><path class="map-link-hit" d="${path}" vector-effect="non-scaling-stroke"/><path class="map-link-line" d="${path}" marker-end="url(#map-arrow-${esc(edge.kind)})"/><text x="${same?start+24:(x1+x2)/2}" y="${(y1+y2)/2-6}" text-anchor="middle">${esc(label)}</text></g>`;

 }).join('');
 const cards=display.nodes.map((node,index)=>{
  const pos=positions.get(node.id),label=node.label.length>23?node.label.slice(0,21)+'…':node.label;
  const subtitle=node.count>1?`${node.count} ${t('networkMapResources')}`:t('mapKind_'+node.kind);
  const entries=node.security||[],level=networkMapSecurityLevel(entries);
  const badgeLabel=t('mapSecurityBadge').replace('{count}',entries.length).replace('{severity}',t(severityKey(level)));
  return `<g transform="translate(${pos.x},${pos.y})"><g class="map-node ${esc(node.kind)}${node.focused?' is-focus':''}" role="button" tabindex="0" aria-haspopup="dialog" aria-controls="network-map-dialog" data-map-node="${index}" aria-label="${esc(node.label+' · '+subtitle+(node.change?' · '+t('mapChange_'+node.change):''))}"><title>${esc(node.label+' · '+(node.namespace||node.scope||node.resource||''))}</title><rect width="190" height="64" rx="10"/><circle cx="16" cy="19" r="4"/>${node.change?`<g class="map-node-change"><title>${esc(t('mapChange_'+node.change))}</title><text x="176" y="20" text-anchor="middle">${node.change==='changed'?'~':'+'}</text></g>`:''}<text x="28" y="23" class="map-node-name">${esc(label)}</text><text x="14" y="44">${esc(subtitle)}${node.internal&&!entries.length?' · '+node.internal+' '+esc(t('networkMapInternal')):''}</text></g>${entries.length?`<g class="map-security-badge ${esc(severityKey(level))}" role="button" tabindex="0" aria-haspopup="dialog" aria-controls="network-map-dialog" aria-label="${esc(badgeLabel+' · '+node.label)}" data-map-security-node="${index}"><title>${esc(badgeLabel)}</title><rect x="135" y="40" width="45" height="17" rx="5"/><text x="157" y="52" text-anchor="middle">${entries.length}</text></g>`:''}</g>`;

 }).join('');
 return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 ${height}" width="${1200*networkMapZoom}" height="${height*networkMapZoom}" aria-label="${esc(t('networkMapTitle'))}"><defs>${['observed','configured','inferred'].map(kind=>`<marker id="map-arrow-${kind}" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="5" markerHeight="5" orient="auto-start-reverse"><path d="M 0 0 L 8 4 L 0 8 z" class="${kind}"/></marker>`).join('')}</defs>${lines}${cards}</svg>`;
}

function renderNetworkMapGraph() {
 const container=$('#network-map-content');if(!container||route()[2]!=='map')return;
 const view=networkMapCache?.view;
 const controls=$('.map-controls');if(controls)controls.hidden=!view?.nodes.length;
 if(!view){container.innerHTML=`<p class="map-empty" role="status">${esc(t('networkMapLoading'))}</p>`;return;}
 if(networkMapFocus && (!networkMapFocusContext() || networkMapFocus.project!==networkMapCache.project || networkMapFocus.workspace!==networkMapWorkspace() || !view.nodes.some(node=>node.id===networkMapFocus.node)))clearNetworkMapFocus();
 renderNetworkMapChanges(view);renderNetworkMapSecurity(view);renderNetworkMapPaths(view);
 const display=networkMapDisplay(view);
 renderNetworkMapFocus(view,display);updateNetworkMapTools();
 if(!display.nodes.length){const empty=!view.nodes.length,unpublished=!validDate(view.summary.published_at);container.innerHTML=`<div class="empty-state map-empty-state"><h3>${esc(t(empty?(unpublished?'networkMapNotPublished':'networkMapEmptyPublished'):'networkMapNoMatches'))}</h3><p>${esc(t(empty&&unpublished&&view.summary.can_resume?'networkMapResumeHint':empty?'networkMapEmptyHint':'networkMapFilterHint'))}</p></div>`;return;}
 container.innerHTML=`<div class="map-canvas" tabindex="0" role="region" aria-label="${esc(t('networkMapCanvas'))}">${networkMapSVG(display)}</div>${networkMapLegendHTML()}${display.truncated?`<p class="map-limited" role="status">${esc(t('networkMapLimited'))}</p>`:''}<p class="map-footer form-note">${esc(t('networkMapCanvasHint'))}</p>`;
 const chart=$('.map-canvas',container);
 if(display.focus)requestAnimationFrame(()=>{if(chart.isConnected)$('.map-node.is-focus',chart)?.scrollIntoView({block:'nearest',inline:'center'});});
 chart.addEventListener('click',event=>{const link=event.target.closest('[data-map-link]');if(link){openNetworkMapLink(display.edges[Number(link.dataset.mapLink)],view,display);return;}const badge=event.target.closest('[data-map-security-node]');if(badge){openNetworkMapSecurityList(display.nodes[Number(badge.dataset.mapSecurityNode)].members);return;}const node=event.target.closest('[data-map-node]');if(node)openNetworkMapNode(display.nodes[Number(node.dataset.mapNode)],view);});
 chart.addEventListener('keydown',event=>{if(['Enter',' '].includes(event.key)){const link=event.target.closest('[data-map-link]');if(link){event.preventDefault();openNetworkMapLink(display.edges[Number(link.dataset.mapLink)],view,display);return;}const badge=event.target.closest('[data-map-security-node]');if(badge){event.preventDefault();openNetworkMapSecurityList(display.nodes[Number(badge.dataset.mapSecurityNode)].members);return;}const node=event.target.closest('[data-map-node]');if(node){event.preventDefault();openNetworkMapNode(display.nodes[Number(node.dataset.mapNode)],view);}}});
 let drag=null;
 chart.addEventListener('pointerdown',event=>{if(event.button!==0||event.target.closest('[data-map-node],[data-map-security-node],[data-map-link]'))return;drag={x:event.clientX,y:event.clientY,left:chart.scrollLeft,top:chart.scrollTop};chart.setPointerCapture(event.pointerId);});
 chart.addEventListener('pointermove',event=>{if(drag){chart.scrollLeft=drag.left+drag.x-event.clientX;chart.scrollTop=drag.top+drag.y-event.clientY;}});
 chart.addEventListener('pointerup',()=>{drag=null;});chart.addEventListener('pointercancel',()=>{drag=null;});
}

function showNetworkMapDialog(title, body, keepLinkSelection=false) {
  if (!keepLinkSelection) clearNetworkMapLinkSelection();
  const dialog = $('#network-map-dialog');
  $('#network-map-dialog-title').textContent = title;
  $('#network-map-dialog-title').setAttribute('title', title);
  $('#network-map-dialog-body').innerHTML = body;
  $('#network-map-dialog .close-dialog').setAttribute('aria-label', t('close'));
  localize(dialog);
  showDialog(dialog);
}

function networkMapDetailRows(rows) {
  return `<dl class="exposure-source-details map-detail-fields">${rows.filter(([,value]) => value !== undefined && value !== '').map(([key,value]) => `<div><dt>${esc(t(key))}</dt><dd>${esc(value)}</dd></div>`).join('')}</dl>`;
}

function openNetworkMapNode(node, view) {
  if (!node) return;
  const members = new Set(node.members || [node.id]), byID = new Map(view.nodes.map(item => [item.id,item]));
  const resources = view.nodes.filter(item => members.has(item.id));
  const edges = view.edges.filter(edge => members.has(edge.from) || members.has(edge.to));
  const context = networkMapFocusContext();
  const focusButton = item => context?.view === view ? `<button type="button" class="button secondary small map-focus-resource" data-action="infra-map-focus" data-map-resource="${esc(item.id)}" data-map-project="${esc(context.project)}" data-map-published="${esc(view.summary.published_at)}">${icon('eye')}${esc(t('mapFocusAction'))}</button>` : '';
  const resourceList = resources.slice(0,100).map(item => `<details class="map-detail-item" ${resources.length === 1 ? 'open' : ''}><summary><span class="map-detail-name">${esc(item.name)}</span><span class="map-detail-meta">${esc(t('mapKind_' + item.kind))} · ${esc(t('mapSource_' + item.source))}</span></summary>${networkMapDetailRows([['networkMapIdentifier',item.resource || item.ip],['networkMapScope',item.scope],['networkMapSnapshot',fmtDate(item.as_of)]])}${focusButton(item)}</details>`).join('');
  const linkList = edges.slice(0,100).map(edge=>networkMapLinkItemHTML(edge,byID)).join('');

  const section = (key, count, body, open) => `<details class="map-detail-section" ${open ? 'open' : ''}><summary><span>${esc(t(key))}</span>${pill(Number(count).toLocaleString(formatLocale()))}${icon('chevron')}</summary><div class="map-detail-list">${body || `<p class="map-detail-empty">${esc(t('networkMapNoLinks'))}</p>`}</div></details>`;

  const security=networkMapSecurityForView(view);
  const findingsButton=security?.findings.some(entry=>members.has(entry.node))?`<button type="button" class="button secondary small map-focus-resource" data-action="infra-map-security-list" data-map-members="${esc([...members].join(','))}">${icon('vulnerabilities')}${esc(t('mapSecurityViewFindings'))}</button>`:'';
  showNetworkMapDialog(node.label || node.name, `${findingsButton}<p class="map-dialog-note">${esc(t('networkMapNodeHint'))}</p>${section('networkMapResources',resources.length,resourceList,resources.length <= 5)}${section('networkMapLinks',edges.length,linkList,false)}${resources.length > 100 || edges.length > 100 ? `<p class="form-note">${esc(t('networkMapDetailLimited'))}</p>` : ''}`);
}

function openNetworkMapInfo() {
  const sections = ['Inventory','Evidence','Coverage','Privacy','Recovery'].map((section, index) => `<details class="map-help-section" ${index === 0 ? 'open' : ''}><summary><span>${esc(t('networkMapHelp' + section + 'Title'))}</span>${icon('chevron')}</summary><div><p>${esc(t('networkMapHelp' + section))}</p>${section === 'Inventory' ? `<p>${esc(t('networkMapLoadBalancingHint'))}</p><a href="https://console.cloud.google.com/apis/library/cloudasset.googleapis.com" target="_blank" rel="noreferrer">${esc(t('networkMapAssetAPI'))} ↗</a>` : ''}</div></details>`).join('');
  showNetworkMapDialog(t('networkMapTitle'), sections);
}

async function handleNetworkMapAction(action,id,target) {
 if(action==='info'){openNetworkMapInfo();return;}
 if(action==='tool'){toggleNetworkMapTool(target.dataset.mapTool);return;}
 if(action.startsWith('path-')){handleNetworkMapPathAction(action.slice(5),target);return;}
 if(action==='link-prev'||action==='link-next'){if(!target.disabled)pageNetworkMapLink(action==='link-next'?1:-1);return;}
 if(action==='link-endpoint'){openNetworkMapLinkEndpoint(target.dataset.mapResource);return;}

 if(action==='security-retry'){const project=infrastructureState.projects.find(item=>item.id===networkMapCache?.project);if(project)void loadNetworkMapSecurity(project,true);return;}
 if(action==='security-gaps'){openNetworkMapSecurityList(null,'gaps');return;}
 if(action==='security-list'){openNetworkMapSecurityList(target.dataset.mapMembers?.split(',')||[]);return;}
 if(action==='security-finding'){openNetworkMapSecurityFinding(target);return;}
 if(action==='security-prev'||action==='security-next'){pageNetworkMapSecurityList(action==='security-next'?1:-1);return;}

 if(action==='change'){openNetworkMapChange(target);return;}
 if(action==='changes-prev'||action==='changes-next'){
  const view=networkMapFocusContext()?.view;
  if(view&&!target.disabled){networkMapChangePage=Math.max(1,networkMapChangePage+(action==='changes-next'?1:-1));renderNetworkMapChanges(view);$('[data-action="infra-map-'+action+'"]')?.focus();}
  return;
 }
 if(action==='focus'){
  if(focusNetworkMapResource(target.dataset.mapResource,target.dataset.mapProject,target.dataset.mapPublished)){
   if($('#network-map-dialog').open)$('#network-map-dialog').close();
   renderNetworkMapGraph();
   $('[data-action="infra-map-unfocus"]')?.focus();
  }
  return;
 }
 if(action==='unfocus'){clearNetworkMapFocus();renderNetworkMapGraph();$('.map-canvas')?.focus();return;}
 if(action==='hop'){
  if(networkMapFocus && networkMapFocusContext() && ['1','2'].includes(target.dataset.hops)){networkMapFocus.hops=Number(target.dataset.hops);renderNetworkMapGraph();$('[data-action="infra-map-hop"][data-hops="'+networkMapFocus.hops+'"]')?.focus();}
  return;
 }
 if(action.startsWith('zoom-')||action==='reset'){
  networkMapZoom=action==='reset'?.85:Math.max(.4,Math.min(2,networkMapZoom+(action==='zoom-in'?.15:-.15)));renderNetworkMapGraph();return;
 }
 if(!['cancel','refresh','resume'].includes(action)||target.disabled)return;target.disabled=true;
 try {
  if(action==='cancel')await invoke('CancelNetworkMap',id);
  else await invoke('RefreshNetworkMap',id,action==='resume');
  networkMapRequest++;networkMapCache=null;await pollInfrastructure(true);
 }catch(error){toast(formatError(error),true);}finally{target.disabled=false;}
}

boot();
