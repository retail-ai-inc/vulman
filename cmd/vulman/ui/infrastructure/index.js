import { cancelCloudSetup, cloudConnectionInput, cloudConnectionsHTML, cloudEditorLocked, mountCloudConnection, releaseCloudEditor } from '../authentication.js';
import { cvssProvenanceHTML, epssPlaceholderHTML, loadEPSSForFinding, priorityPreviewPlaceholderHTML, projectContextFieldsHTML, projectContextLabel, riskContextHTML } from '../findings/risk.js';
import { infrastructureArtifactDetailsHTML, infrastructureArtifactProgressHTML, infrastructureCategoryOptions, infrastructureExecProgressHTML, infrastructureExposureProgressHTML, infrastructureFindingCategory, infrastructurePriorityHTML, infrastructurePriorityText, infrastructureResultsHTML, infrastructureRuleGuidanceHTML, infrastructureRuntimeProgressHTML, infrastructureStatus, infrastructureTCPPrefetchHTML, infrastructureTrafficProgressHTML, infrastructureVerificationHTML, infrastructureVerificationProgressHTML, infrastructureWindowProgressHTML, openInfrastructureRuleCatalog } from './findings.js';
import { cancelNetworkLogging, checkNetworkLogging, networkLoggingErrors, networkLoggingFeedback, networkLoggingOperations, networkLoggingPanelHTML, openNetworkLoggingHelp, renderNetworkLoggingPanel } from './network-logging.js';
import { handlePublicInventoryAction, handleTCPScanAction, openPublicExposureInfo, publicExposureTabs, renderPublicExposurePage, renderPublicInventory } from './public-exposure.js';
import { bindInfrastructureWindowRules, infrastructureAnalysisSettingsHTML, infrastructureExposureRulesHTML, infrastructureKubernetesRulesHTML, infrastructureTrafficInput, infrastructureTrafficRulesHTML, infrastructureWindowRuleDefaults, infrastructureWindowRulesHTML, openInfrastructureRuleHelp, revealInfrastructureSetting } from './rules.js';
import { handleNetworkMapAction, loadNetworkMap, renderNetworkMapHeader, renderNetworkMapPage } from '../network-map/index.js';
import { updateOverviewProjectMetric } from '../overview.js';
import { invoke } from '../shared/bridge.js';
import { findingSeverities } from '../shared/constants.js';
import { $, $$, esc, icon, route } from '../shared/dom.js';
import { fmtDate, formatError, formatLocale, messageText, severityKey, t } from '../shared/i18n.js';
import { pollInfrastructure } from '../shared/lifecycle.js';
import { cloudUI, exposureUI, findingUI, infrastructureUI, mapUI, session } from '../shared/state.js';
import { heading, pill, showDialog, toast } from '../shared/view.js';

function synchronizeInfrastructureWorkspace() {
  const workspace = session.workspace?.data_directory || session.workspace?.storage_paths?.database || '';
  if (workspace !== infrastructureUI.workspace) {
    infrastructureUI.request++;
    exposureUI.inventoryCache = null; exposureUI.inventoryRequest++;
    mapUI.cache=null;mapUI.request++;mapUI.focus=null;mapUI.tool='coverage';mapUI.pathState=null;mapUI.pathSequence++;mapUI.linkSelection=null;mapUI.security=null;mapUI.securityRequest++;mapUI.securityPending='';mapUI.securityError='';mapUI.securitySelection=null;mapUI.securityFilter={severity:'',findingsOnly:false};mapUI.changeFilter={search:'',status:'',type:''};mapUI.changePage=1;
    exposureUI.scanCache=null;exposureUI.scanRequest++;exposureUI.scanDraft=null;
    infrastructureRunSections.clear();
    networkLoggingOperations.clear();networkLoggingErrors.clear();networkLoggingFeedback.clear();
    infrastructureUI.snapshot = {projects:[], findings:[], version:''};
    infrastructureUI.loaded = false;
    infrastructureUI.workspace = workspace;
    infrastructureUI.selected = '';
  }
}

function infrastructureSelection() {
  const [page, id, view] = route();
  return page === 'infrastructure' && id && id !== 'new' && (!view || view === 'exposure' || view === 'map') ? id : '';
}

async function pollInfrastructureState(force = false) {
  if (!session.workspace || session.changingDataDirectory || infrastructureUI.pending || (!force && (document.hidden || $('dialog[open]')))) return;
  const [page, id, view] = route();
  if (!force && !['overview','infrastructure'].includes(page || 'overview')) return;
  const workspace = session.workspace.data_directory || session.workspace.storage_paths?.database || '';
  if (infrastructureUI.workspace !== workspace) {
    exposureUI.inventoryCache = null; exposureUI.inventoryRequest++;
    mapUI.cache=null;mapUI.request++;mapUI.focus=null;mapUI.tool='coverage';mapUI.pathState=null;mapUI.pathSequence++;mapUI.linkSelection=null;mapUI.security=null;mapUI.securityRequest++;mapUI.securityPending='';mapUI.securityError='';mapUI.securitySelection=null;mapUI.securityFilter={severity:'',findingsOnly:false};mapUI.changeFilter={search:'',status:'',type:''};mapUI.changePage=1;
    exposureUI.scanCache=null;exposureUI.scanRequest++;exposureUI.scanDraft=null;
    infrastructureRunSections.clear();
    networkLoggingOperations.clear();networkLoggingErrors.clear();networkLoggingFeedback.clear();
    infrastructureUI.snapshot = {projects:[], findings:[], version:''};
    infrastructureUI.loaded = false;
    infrastructureUI.workspace = workspace;
    infrastructureUI.selected = '';
  }
  const selected = infrastructureSelection(), hash = location.hash;
  const version = !force && selected === infrastructureUI.selected ? infrastructureUI.snapshot.version : '';
  const request = ++infrastructureUI.request;
  infrastructureUI.pending = true;
  try {
    // Inventory pages poll summaries only; finding records have their own view.
    const next = await invoke('InfrastructureState', version, ['exposure','map'].includes(view) ? '' : selected);
    if (request !== infrastructureUI.request || hash !== location.hash || session.changingDataDirectory ||
        workspace !== (session.workspace.data_directory || session.workspace.storage_paths?.database || '')) return;
    if (next.projects !== undefined) {
      const findingsChanged = next.findings !== undefined || selected !== infrastructureUI.selected;
      if (selected !== infrastructureUI.selected) infrastructureUI.imagePage = 1;
      infrastructureUI.snapshot = {...next, rule_catalog:next.rule_catalog ?? infrastructureUI.snapshot.rule_catalog, findings:next.findings ?? (selected === infrastructureUI.selected ? infrastructureUI.snapshot.findings : []), images:next.images ?? (selected === infrastructureUI.selected ? infrastructureUI.snapshot.images : [])};
      infrastructureUI.selected = selected;
      infrastructureUI.loaded = true;
      if (page === 'infrastructure' && view === 'edit') {
        renderNetworkLoggingPanel(infrastructureUI.snapshot.projects.find(project => project.id === id));
      }
      if (page === 'infrastructure' && id !== 'new' && ($('#infra-load-status') || (view !== 'edit' && view !== 'delete'))) {
        if(id && view==='map' && $('#network-map-panel')){const project=infrastructureUI.snapshot.projects.find(project=>project.id===id);if(project){renderNetworkMapHeader(project);void loadNetworkMap(project);}else renderInfrastructure();}
        else if (id && view === 'exposure' && $('#infra-inventory')) {
          const project = infrastructureUI.snapshot.projects.find(project => project.id === id);
          if (project) renderPublicInventory(project); else renderInfrastructure();
        } else if (id && $('#infra-run')) {
          const project = infrastructureUI.snapshot.projects.find(project => project.id === id);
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
    infrastructureUI.pending = false;
  }
}

function infrastructureWidgetHTML() {
  synchronizeInfrastructureWorkspace();
  const projects = infrastructureUI.snapshot.projects || [];
  const count = severity => projects.reduce((sum, project) => sum + (project.severity_counts?.[severity] || 0), 0);
  const confirmed = severity => projects.reduce((sum, project) => sum + (project.confirmed_severity_counts?.[severity] || 0), 0);
  return `<div class="panel infra-widget"><div class="panel-head"><h2>${esc(t('infrastructure'))}</h2>${icon('infrastructure')}</div><div class="infra-widget-body"><p>${esc(t(infrastructureUI.loaded ? 'infraWidgetHint' : 'infraLoading'))}</p><div class="detail-tags">${pill(t('critical') + ': ' + count('CRITICAL'),'critical')}${pill(t('high') + ': ' + count('HIGH'),'high')}</div><p class="infra-confirmed-counts">${esc(t('infraConfirmedAtLastCheck'))}: ${esc(t('critical'))} ${confirmed('CRITICAL')} · ${esc(t('high'))} ${confirmed('HIGH')}</p><a class="text-link" href="#infrastructure">${esc(t('infraOpen'))} ↗</a></div></div>`;
}

function renderInfrastructure() {
  synchronizeInfrastructureWorkspace();
  const [, id, view] = route();
  if (id === 'new') {renderInfrastructureEditor(); return;}
  if (!infrastructureUI.loaded || (infrastructureSelection() && infrastructureSelection() !== infrastructureUI.selected)) {
    $('#main').innerHTML = heading(t('infrastructure')) + `<p id="infra-load-status" role="status">${esc(t('infraLoading'))}</p>`;
    if (!infrastructureUI.pending) void pollInfrastructure(true);
    return;
  }
  if (id) {
    const project = infrastructureUI.snapshot.projects.find(project => project.id === id);
    if (!project) {$('#main').innerHTML = heading(t('infrastructure')) + `<p>${esc(t('error_infra_not_found'))}</p>`; return;}
    if (view === 'edit') {renderInfrastructureEditor(project); return;}
    if (view === 'delete') {renderInfrastructureDeletion(project); return;}
    if (view === 'exposure') { renderPublicExposurePage(project); return; }
    if(view==='map'){renderNetworkMapPage(project);return;}
    const actions = `<a class="button secondary" href="#infrastructure/${esc(id)}/edit">${icon('edit')}${esc(t('editProject'))}</a><button type="button" class="button secondary" data-action="infra-rule-catalog">${icon('info')}${esc(t('infraRuleCatalog'))}</button>`;
    $('#main').innerHTML = heading(project.name, project.description, actions) +
      `<div class="detail-tags">${pill('GCP · ' + project.cloud_project)}${project.environment ? pill(projectContextLabel('environment',project.environment)) : ''}${project.criticality ? pill(t('projectCriticality') + ': ' + projectContextLabel('criticality',project.criticality)) : ''}</div>${publicExposureTabs(project,false)}<p class="form-note">${esc(t('infraCoverageHint'))}</p><div id="infra-run">${infrastructureRunHTML(project)}</div><div class="infra-filters form-grid"><label><span>${esc(t('infraSearchLabel'))}</span><input type="search" id="infra-search" value="${esc(infrastructureUI.filter.search)}" placeholder="${esc(t('infraSearch'))}"></label><label><span>${esc(t('severity'))}</span><select id="infra-severity"><option value="">${esc(t('anySeverity'))}</option>${findingSeverities.map(severity => `<option value="${severity}" ${severity === infrastructureUI.filter.severity ? 'selected' : ''}>${esc(t(severityKey(severity)))}</option>`).join('')}</select></label><label><span>${esc(t('infraCategory'))}</span><select id="infra-category-filter">${infrastructureCategoryOptions(infrastructureUI.filter.category)}</select></label><label><span>${esc(t('infraEvidenceVerification'))}</span><select id="infra-verification-filter"><option value="">${esc(t('infraAllVerification'))}</option>${['confirmed','not_present','conditional','unknown','not_checked','digest_matched'].map(value=>`<option value="${value}" ${infrastructureUI.filter.verification === value ? 'selected' : ''}>${esc(t('infraVerification_' + value))}</option>`).join('')}</select></label></div><div id="infra-results">${infrastructureResultsHTML()}</div>`;
    $('#infra-search').addEventListener('input', event => {
      infrastructureUI.filter.search = event.target.value;
      infrastructureUI.page = 1;
      $('#infra-results').innerHTML = infrastructureResultsHTML();
    });
    $('#infra-severity').addEventListener('change', event => {
      infrastructureUI.filter.severity = event.target.value;
      infrastructureUI.page = 1;
      $('#infra-results').innerHTML = infrastructureResultsHTML();
    });
    $('#infra-category-filter').addEventListener('change', event => {
      infrastructureUI.filter.category = event.target.value;
      infrastructureUI.page = 1;
      $('#infra-results').innerHTML = infrastructureResultsHTML();
    });
    $('#infra-verification-filter').addEventListener('change', event => {
      infrastructureUI.filter.verification = event.target.value;
      infrastructureUI.page = 1;
      $('#infra-results').innerHTML = infrastructureResultsHTML();
    });
    return;
  }
  const rows = infrastructureUI.snapshot.projects.map(project => `<div class="infra-project-row"><a class="project-link" href="#infrastructure/${esc(project.id)}"><strong>${esc(project.name)}</strong><small>GCP · ${esc(project.cloud_project)}${project.environment ? ' · ' + esc(projectContextLabel('environment',project.environment)) : ''}</small></a><div class="detail-tags">${pill(t('critical') + ': ' + (project.severity_counts?.CRITICAL || 0),'critical')}${pill(t('high') + ': ' + (project.severity_counts?.HIGH || 0),'high')}${infrastructureStatus(project)}</div><a class="button secondary small" href="#infrastructure/${esc(project.id)}/edit">${icon('edit')}${esc(t('editProject'))}</a></div>`).join('');
  $('#main').innerHTML = heading(t('infrastructure'), t('infraSubtitle'), `<a class="button primary" href="#infrastructure/new">${icon('plus')}${esc(t('infraAdd'))}</a>`) + `<div class="panel"><div class="panel-head"><h2>${esc(t('infraProjects'))}</h2></div>${rows || `<div class="empty-state"><h3>${esc(t('infraEmpty'))}</h3><p>${esc(t('infraEmptyHint'))}</p><a class="button primary" href="#infrastructure/new">${esc(t('infraAdd'))}</a></div>`}</div>`;
}

const infrastructureRunSections = new Set();

function infrastructureRunDetails(project,section,title,body,badge='') {
  const key=JSON.stringify([infrastructureUI.workspace,project.id,project.run?.id||'',section]);
  return `<details class="infra-run-details" data-infra-run-section="${esc(key)}" ${infrastructureRunSections.has(key)?'open':''}><summary><span>${esc(t(title))}</span><span class="infra-run-detail-badge">${badge}</span>${icon('chevron')}</summary><div class="infra-run-details-body" tabindex="0" role="region" aria-label="${esc(t(title))}">${body}</div></details>`;
}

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
  const sameEditor = existing?.dataset?.projectId === (project?.id || '') && cloudUI.scope === (session.workspace?.data_directory || '') + ':' + (project?.id || '');
  const draft = sameEditor ? infrastructureFormInput(existing) : null;
  const pending = sameEditor ? cloudConnectionInput() : null;
  if (!sameEditor) releaseCloudEditor();
  const p = draft || project || {lookback_days:3,sources:['audit','application'],max_events:10000,max_mib:64,max_minutes:10,max_verifications:200};
  const input = (name,key,options='')=>`<label><span>${esc(t(key))}</span><input name="${name}" value="${esc(p[name] || (name === 'max_verifications' ? 200 : ''))}" ${options}></label>`;
  const remove = project ? `<a class="button danger" href="#infrastructure/${esc(project.id)}/delete">${esc(t('infraDelete'))}</a>` : '';
  $('#main').innerHTML = heading(t(project ? 'infraEdit' : 'infraAdd'),'',remove) + `<div class="panel project-editor"><form id="infra-project-form" data-project-id="${esc(project?.id || '')}" data-revision="${draft?.revision ?? project?.revision ?? 0}"><div class="project-form-body"><div class="form-grid">${input('name','projectName','required maxlength="120"')}${projectContextFieldsHTML(p)}<label class="span-2"><span>${esc(t('description'))}</span><textarea name="description" rows="2" maxlength="4000">${esc(p.description || '')}</textarea></label></div>${cloudConnectionsHTML(p,pending)}${project ? `<p class="form-note">${esc(t('infraScopeChangeWarning'))}</p>` : ''}${infrastructureAnalysisSettingsHTML(p)}${project ? networkLoggingPanelHTML(project, true) : ''}${infrastructureWindowRulesHTML(p)}${infrastructureKubernetesRulesHTML(p)}${infrastructureExposureRulesHTML(p)}${infrastructureTrafficRulesHTML(p)}<details class="infra-advanced"><summary>${esc(t('advancedSettings'))}</summary><div class="form-grid">${input('max_events','infraMaxEvents','type="number" min="100" max="100000" step="1" required')}${input('max_mib','infraMaxMiB','type="number" min="1" max="1024" step="1" required')}${input('max_minutes','infraMaxMinutes','type="number" min="1" max="120" step="1" required')}${input('max_verifications','infraMaxVerifications','type="number" min="1" max="1000" step="1" required')}</div><p class="form-note">${esc(t('infraLimitsHint'))}</p><p class="form-note">${esc(t('infraCoverageHint'))}</p><p class="form-note">${esc(t('infraNoRawLogs'))}</p></details></div><div class="project-form-actions"><p class="form-error" id="infra-form-error" role="alert"></p><a class="button secondary" href="#infrastructure${project ? '/' + esc(project.id) : ''}">${esc(t('cancel'))}</a><button type="submit" class="button primary" ${!cloudUI.connection?.draft_id || cloudEditorLocked() ? 'disabled' : ''}>${esc(t('saveProject'))}</button></div></form></div>`;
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
  const workspace = session.workspace?.data_directory, hash = location.hash;
  const isCurrent = () => session.workspace?.data_directory === workspace && location.hash === hash && $('#infra-project-form') === form && form.isConnected !== false;
  submit.disabled = true;
  try {
    if (cloudUI.busy?.action === 'signin') {
      if (!(await cancelCloudSetup()) || !isCurrent()) return;
      submit.disabled = true;
    }
    const project = await invoke('SaveInfrastructureProjectWithConnection',form.dataset.projectId,infrastructureFormInput(form),cloudConnectionInput());
    if (session.workspace?.data_directory !== workspace) return;
    infrastructureUI.loaded = false;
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
      infrastructureUI.loaded = false;
      location.hash = 'infrastructure';
    } catch (error) {$('#infra-delete-error').textContent = formatError(error);}
    finally {button.disabled = false;}
  });
}

async function handleInfrastructureClick(event) {
  const target = event.target.closest('[data-action^="infra-"]');
  if (!target || session.changingDataDirectory) return;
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
      const finding = infrastructureUI.snapshot.findings.find(finding => finding.id === id);
      if (!finding) return;
      findingUI.current = null;
      $('#detail-body').innerHTML = `<div class="detail-tags">${pill(t(severityKey(finding.severity)),severityKey(finding.severity))}${pill(t('infraConfidence_' + finding.confidence))}${pill(t('infraRisk') + ': ' + infrastructurePriorityText(finding))}${pill(t('infraCategory_' + infrastructureFindingCategory(finding)))}</div><h2 class="detail-title">${esc(t('infraRule_' + finding.rule))}</h2>${infrastructureVerificationHTML(finding, true)}${infrastructureRuleGuidanceHTML(finding)}${riskContextHTML(infrastructureUI.snapshot.projects?.find(project=>project.id === infrastructureUI.selected),finding,true)}${finding.rule === 'deployment_vulnerability' ? priorityPreviewPlaceholderHTML('deployment_image',infrastructureUI.selected,finding)+cvssProvenanceHTML(finding.cvss)+epssPlaceholderHTML(finding) : ''}${infrastructurePriorityHTML(finding)}<dl class="storage-paths"><div><dt>${esc(t('infraResource'))}</dt><dd>${esc(finding.resource)}</dd></div><div><dt>${esc(t('infraLastSeen'))}</dt><dd>${esc(fmtDate(finding.last_seen))}</dd></div><div><dt>${esc(t(finding.threshold ? 'infraThresholdBursts' : 'infraOccurrences'))}</dt><dd>${esc(finding.occurrences)}</dd></div></dl><p>${esc(t('infraNoRawLogs'))}</p>`;
      showDialog($('#detail-dialog'),'infraFindingDetail');
      if(finding.rule==='deployment_vulnerability')void loadEPSSForFinding(finding);
      return;
    }
    if (action === 'image-previous' || action === 'image-next') {
      infrastructureUI.imagePage = Math.max(1, infrastructureUI.imagePage + (action === 'image-next' ? 1 : -1));
      $('#infra-results').innerHTML = infrastructureResultsHTML();
      return;
    }
    if (action === 'image') {
      const image = (infrastructureUI.snapshot.images || []).find(item => item.id === id);
      if (!image) return;
      findingUI.current = null;
      $('#detail-body').innerHTML = `<h2>${esc(t('infraDeploymentImages'))}</h2><p>${esc(t('infraImageEvidenceHint'))}</p>${infrastructureArtifactDetailsHTML(image)}<p>${esc(t('infraImageReason_' + (image.reason || image.status)))}</p>${image.reason === 'provider_metadata_unavailable' ? `<p><a class="text-link" href="https://docs.cloud.google.com/kubernetes-engine/security-bulletins" target="_blank" rel="noreferrer">${esc(t('infraGKESecurityBulletins'))} ↗</a></p>` : ''}<p>${esc(t('infraCheckedAt'))}: ${esc(fmtDate(image.checked_at))}</p><p>${esc(t('infraImageScanAt'))}: ${esc(fmtDate(image.scan_at))}</p><p class="form-note">${esc(t('infraArtifactCoverage'))}</p>`;
      showDialog($('#detail-dialog'),'infraFindingDetail');
      return;
    }
    if (action === 'previous' || action === 'next') {
      infrastructureUI.page = Math.max(1, infrastructureUI.page + (action === 'next' ? 1 : -1));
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

export { handleInfrastructureClick, infrastructureRunSections, infrastructureWidgetHTML, pollInfrastructureState, renderInfrastructure, synchronizeInfrastructureWorkspace };
