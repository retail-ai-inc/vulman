import { databaseLabel, databaseWaitNotice } from './configuration/databases.js';
import { scannerJobHTML, scannerLabel, scannerRunSummary } from './configuration/scanners.js';
import { formatResultNumber, scanLocations } from './findings/index.js';
import { invoke } from './shared/bridge.js';
import { findingSeverities } from './shared/constants.js';
import { $, $$, esc, icon, route } from './shared/dom.js';
import { fmtDate, formatLocale, localize, messageText, severityKey, t, validDate } from './shared/i18n.js';
import { refresh } from './shared/lifecycle.js';
import { scopeSearchHTML } from './shared/scope-picker.js';
import { projectUI, session } from './shared/state.js';
import { button, confirmAction, pill, showDialog, toast } from './shared/view.js';

const syncSelection = {};

const syncModeSelection = {};

const syncSeveritySelection = {};

const componentSyncSeveritySelection = new Map();

const allRuns = () => session.workspace.projects.flatMap(p=>(p.runs||[]).map(r=>({...r,project_id:p.id,project_name:p.name}))).sort((a,b)=>b.started_at.localeCompare(a.started_at));

const expandedRuns=new Set();

const expandedNoticeGroups=new Set();

const dismissedRuns=new Set();

function canDismissWorkflow(run){return !!run&&['complete','partial','failed','interrupted','stopped'].includes(run.status);}

function stepLabel(step){return ({nvd:'NIST NVD',osv:'OSV.dev',cve:'CVE Program',scanner:t('codeScanners'),save:t('saveResults')}[step.kind]||step.kind)+(step.component?' · '+step.component:'');}

function messageHasCode(message, code, depth=0) {
  return depth < 8 && !!message && (message.code === code || (Array.isArray(message.causes) && message.causes.some(cause => messageHasCode(cause, code, depth + 1))));
}

function osvSetupNeeded(run, step) {
  if (step.kind !== 'osv' || step.status !== 'failed') return false;
  return messageHasCode(step.failure, 'osv_skipped_ecosystem_is_required') ||
    (run.logs || []).some(entry => entry.step_id === step.id && entry.event === 'failed' && messageHasCode(entry.message, 'osv_skipped_ecosystem_is_required'));
}

function onlyOSVSetupIncomplete(run) {
  const failures = (run?.steps || []).filter(step => ['failed','interrupted'].includes(step.status));
  return run?.status === 'partial' && failures.length > 0 && failures.every(step => osvSetupNeeded(run, step));
}

function databaseUpdateNeeded(run, step) {
  const code = {nvd:'local_nvd_data_is_stale_update_the_nvd_database',osv:'local_osv_data_is_stale_update_the_osv_database',cve:'local_cve_data_is_stale_update_the_cve_database'}[step.kind];
  if (!code || step.status !== 'failed') return false;
  const failure = step.failure || (run.logs || []).slice().reverse().find(entry => entry.step_id === step.id && entry.event === 'failed')?.message;
  return failure?.code === code;
}

function onlyCoverageSetupIncomplete(run) {
  const failures = (run?.steps || []).filter(step => ['failed','interrupted'].includes(step.status));
  return run?.status === 'partial' && failures.length > 0 && failures.every(step => osvSetupNeeded(run, step) || databaseUpdateNeeded(run, step));
}

function workflowStepStatus(run, step) {
  return osvSetupNeeded(run, step) ? pill(t('osvSetupNeeded'), 'review') : databaseUpdateNeeded(run, step) ? pill(t('databaseUpdateNeeded'), 'review') : pill(t(step.status), step.status);
}

function workflowStepMarker(project, run, step, index) {
  if (['failed','interrupted'].includes(step.status)) {
    const label = t(osvSetupNeeded(run, step) || databaseUpdateNeeded(run, step) ? 'showStepSetup' : 'showStepFailure').replace('{step}', () => stepLabel(step));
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
  const project = session.workspace?.projects.find(project => project.id === projectID);
  const run = project?.runs?.find(run => run.id === runID);
  const step = run?.steps?.[stepIndex];
  if (!step || !['failed','interrupted'].includes(step.status)) return false;

  const dialog = $('#workflow-failure-dialog');
  const setupNeeded = osvSetupNeeded(run, step);
  const updateNeeded = databaseUpdateNeeded(run, step);
  $('#workflow-failure-status').innerHTML = workflowStepStatus(run, step);
  $('#workflow-failure-step').textContent = stepLabel(step);
  $('#workflow-failure-context').textContent = [project.name, validDate(step.finished_at) ? fmtDate(step.finished_at) : ''].filter(Boolean).join(' · ');
  $('#workflow-failure-progress').textContent = stepProgress(step);
  $('#workflow-failure-reason').textContent = workflowStepFailure(run, step);
  $('#workflow-failure-guidance').textContent = setupNeeded ? t('osvSetupGuidance') : updateNeeded ? t('databaseUpdateGuidance') : '';
  $('#workflow-failure-guidance').hidden = !setupNeeded && !updateNeeded;
  const edit = $('#workflow-failure-edit');
  edit.hidden = !setupNeeded;
  edit.dataset.id = projectID;
  edit.disabled = !!project.syncing;
  $('#workflow-failure-settings').hidden = !updateNeeded;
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
  const summary = run.status === 'interrupted' ? interruptionMessage(run) : onlyOSVSetupIncomplete(run) ? t('assessmentOSVSetup') : onlyCoverageSetupIncomplete(run) ? t('assessmentCoverageSetup') : statusMessage && t(statusMessage);
  const codeScan = run.mode === 'code';
  const scope = [runSelectionLabel(run), syncSeverityLabel(run.severity), codeScan ? '' : t('mode_' + (run.mode || 'auto'))].filter(Boolean).join(' · ');
  const progress=t('stepsFinished').replace('{done}',done).replace('{total}',steps.length);
  return `<div class="workflow-heading"><div><h3>${t(codeScan ? 'codeScanWorkflow' : 'workflow')} · ${esc(project.name)}</h3><p>${esc(scope)} · ${t('elapsed')} ${workflowElapsed(run)}</p>${validDate(run.data_checked_at)?`<p title="${t('sourceDataHint')}">${t('sourceDataChecked')}: ${fmtDate(run.data_checked_at)}</p>`:''}</div><div class="workflow-actions">${pill(t(run.status),run.status)}${workflowControls(project,run)}<button type="button" class="button secondary small" data-toggle-workflow="${esc(run.id)}" aria-expanded="${expanded}" aria-controls="${esc(detailsID)}">${t(expanded?'showLess':'showMore')}</button>${dismissible&&canDismissWorkflow(run)?`<button type="button" class="icon-button workflow-close" data-dismiss-workflow="${esc(run.id)}" data-project-id="${esc(project.id)}" aria-label="${t('closeWorkflow')}" title="${t('closeWorkflow')}">×</button>`:''}</div></div><div class="workflow-progress"><progress max="${Math.max(1,steps.length)}" value="${done}" aria-label="${esc(progress)}"></progress><span>${esc(progress)}</span></div><div class="workflow-current" role="status">${summary?esc(summary):current?`${esc(stepLabel(current))}<span>${esc(stepProgress(current)||t('phase_queued'))}</span>`:esc(t(run.status==='running'?'finishing':run.status))}</div>${databaseWaitNotice(run)}${includeScannerNotices ? scannerRunSummary(run) : ''}${codeScanSeverityBreakdown(project, run)}<div class="workflow-details" id="${esc(detailsID)}" ${expanded?'':'hidden'}>${expanded?`<ol class="workflow-stepper">${steps.map((step,index)=>`<li class="workflow-step ${esc(step.status)}">${workflowStepMarker(project,run,step,index)}<div><strong>${esc(stepLabel(step))}</strong><p>${esc(stepProgress(step))}</p></div>${workflowStepStatus(run,step)}</li>`).join('')}</ol>${run.scanner_jobs?.length ? `<div class="workflow-log-heading"><h3>${t('scannerRunPlan')}</h3><small>${t('scannerJobsOrderHint')}</small></div>${scannerJobHTML(run.scanner_jobs, run.logs)}` : ''}<div class="workflow-log-heading"><h3>${t('workflowLogs')}</h3><small>${t('workflowLogsHint')}</small></div><ol class="workflow-logs" tabindex="0" aria-label="${esc(t('workflowLogs'))}">${workflowLogs(run, steps)}</ol>`:''}</div>`;
}

function workflowRun(project,run,dismissible=false,includeScannerNotices=true){if(dismissible&&canDismissWorkflow(run)&&dismissedRuns.has(run.id))return '';return run?.steps?.length?`<section class="sync-workflow ${esc(run.status)}" data-sync-project-id="${esc(project.id)}" data-sync-run="${esc(run.id)}" data-sync-scope="${scopedAssessment(run) ? 'scoped' : 'full'}" data-workflow-dismissible="${dismissible}" data-workflow-notices="${includeScannerNotices}">${workflowBody(project,run,dismissible,includeScannerNotices)}</section>`:'';}

function mountActiveSyncs(){if(['project','settings','activity'].includes(route()[0]))return;const html=session.workspace.projects.filter(p=>p.syncing).map(p=>workflowRun(p,p.runs?.[0])).join('');$('.page-heading')?.insertAdjacentHTML('afterend','<div id="active-syncs">'+html+'</div>');}

function updateSyncPanels(runID, changedRuns){
  for (const el of $$('[data-sync-run]')) {
    if (runID && el.dataset.syncRun !== runID) continue;
    const project = session.workspace.projects.find(p => p.id === el.dataset.syncProjectId);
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

function dismissWorkflow(projectID,runID){const project=session.workspace.projects.find(p=>p.id===projectID),run=project?.runs?.find(r=>r.id===runID);if(!canDismissWorkflow(run))return false;dismissedRuns.add(runID);$$('[data-sync-run]').forEach(el=>{if(el.dataset.workflowDismissible==='true'&&el.dataset.syncProjectId===projectID&&el.dataset.syncRun===runID)el.remove();});return true;}

function toggleWorkflow(id) {
  if (expandedRuns.has(id)) expandedRuns.delete(id);
  else expandedRuns.add(id);
  updateSyncPanels(id);
}

function scopedAssessment(run){return Boolean(run.selection || run.asset_id || run.severity || run.mode === 'code');}

function latestFullRun(p){return p.runs?.find(r=>!scopedAssessment(r));}

function projectNeedsAssessment(project) {
  return (project.assets || []).some(asset => asset.needs_assessment);
}

function projectStatus(p){const full=latestFullRun(p);if(p.syncing){const status=p.runs?.[0]?.status;return ['pausing','paused','stopping','queued','waiting_databases'].includes(status)?pill(t(status),status):pill(t(p.runs?.[0]?.mode==='code'?'scanningCode':'syncing'),'running pulse');}if(projectNeedsAssessment(p))return pill(t(p.runs?.length||p.findings?.length?'stale':'fullAssessmentNeeded'),'review');if(full&&full.status!=='complete')return pill(t(full.status),full.status);if(p.revision!==p.assessed_revision&&p.assessed_revision)return pill(t('stale'),'review');if(!validDate(p.last_sync))return pill(t('fullAssessmentNeeded'));return pill(t('complete'));}

function syncSeverityLabel(severity){return severity?t(severityKey(severity)):t('anySeverity');}

function severityOptions(selected=''){return `<option value="">${t('anySeverity')}</option>`+findingSeverities.map(value=>`<option value="${value}" ${selected===value?'selected':''}>${syncSeverityLabel(value)}</option>`).join('');}

function syncAllControls(primary=false){return `<div class="sync-all-controls"><label class="sync-scope sync-severity"><span>${t('syncSeverity')}</span><select id="sync-all-severity" data-sync-all-severity aria-label="${t('syncSeverity')}" title="${t('severitySyncHint')}">${severityOptions(projectUI.syncAllSeverity)}</select></label>${button('syncAll','sync-all',primary,'search')}</div>`;}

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
  const project = session.workspace?.projects?.find(project => project.id === projectID);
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
  const project = session.workspace?.projects?.find(project => project.id === input.dataset.syncProject);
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

export { allRuns, assessmentOptions, canDismissWorkflow, changeAssessmentSelection, componentSyncSeveritySelection, controlWorkflow, databaseUpdateNeeded, dismissWorkflow, dismissedRuns, expandedNoticeGroups, expandedRuns, interruptionMessage, latestFullRun, mountActiveSyncs, onlyCoverageSetupIncomplete, osvSetupNeeded, projectNeedsAssessment, projectStatus, queuedWorkflow, runSelectionLabel, scanTargetLabel, scopedAssessment, severityCountList, severityOptions, showWorkflowStepFailure, syncAllControls, syncControls, syncModeSelection, syncSelection, syncSeverityLabel, syncSeveritySelection, toggleWorkflow, updateAssessmentAction, updateSyncPanels, workflowRun };
