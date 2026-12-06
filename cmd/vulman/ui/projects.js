import { renderNav } from './application.js';
import { githubScannerProfile, localRepositoryProfileFor, projectAssessmentNotices, projectNeedsCodeScan, projectScannerProfileHTML, readProjectScannerProfile, repositoryProfileFor } from './configuration/scanners.js';
import { bindFilters, filtersHTML, findingsTable, formatResultNumber, scanLocations } from './findings/index.js';
import { projectContextOptions } from './findings/risk.js';
import { invoke } from './shared/bridge.js';
import { findingSeverities, githubTokenSettingsHash, newProjectHash } from './shared/constants.js';
import { $, $$, esc, icon } from './shared/dom.js';
import { fmtDate, formatError, formatLocale, localize, runWarnings, severityKey, t, validDate } from './shared/i18n.js';
import { refresh, render } from './shared/lifecycle.js';
import { projectRepositories, projectRepositoryLinks, stackKey } from './shared/project-data.js';
import { projectUI, session } from './shared/state.js';
import { button, confirmAction, empty, heading, pill, showDialog, toast } from './shared/view.js';
import { allRuns, assessmentOptions, componentSyncSeveritySelection, dismissedRuns, expandedRuns, interruptionMessage, latestFullRun, onlyCoverageSetupIncomplete, osvSetupNeeded, projectNeedsAssessment, projectStatus, queuedWorkflow, runSelectionLabel, severityOptions, syncControls, syncSeverityLabel, workflowRun } from './workflows.js';

function projectList(projects = session.workspace.projects, showEdit = false) {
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

function sourcesPanel(){return `<div class="panel sources-panel"><div class="panel-head"><div><h2>${t('dataSources')}</h2><p>${t('sourcesSub')}</p></div>${icon('stack')}</div>${[['nvd','NVD','discovery'],['cve','CVE','enrichment'],['osv','OSV','packageMatching']].map(([id,name,note])=>`<div class="source-item"><span class="source-symbol">${name}</span><div><strong>${name==='NVD'?'NIST NVD':name==='CVE'?'CVE Program':'OSV.dev'}</strong><small>${t(note)} · ${t(session.workspace.settings.sources[id]?'enabled':'disabled')}</small></div><span class="status-dot ${session.workspace.settings.sources[id]?'':'off'}"></span></div>`).join('')}<p class="source-note">${t('sourceNote')}</p></div>`;}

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

async function deleteActivity(projectID,runID){const p=session.workspace.projects.find(p=>p.id===projectID),run=p?.runs?.find(r=>r.id===runID);if(!canDeleteActivity(run))return false;if(!(await confirmAction(t('confirmDeleteActivity')+'\n\n'+p.name+' · '+fmtDate(run.started_at))))return false;await invoke('DeleteRun',projectID,runID);expandedRuns.delete(runID);dismissedRuns.delete(runID);await refresh();toast(t('activityDeleted'));return true;}

function activityList(runs=allRuns(),compact=false){if(!runs.length)return empty('noActivity','noActivitySub','activity');return runs.map(r=>`<div class="activity-item"><span class="activity-symbol">${r.status==='complete'?'✓':r.status==='running'?'↻':['pausing','paused'].includes(r.status)?'Ⅱ':['stopping','stopped'].includes(r.status)?'■':'!'}</span><div class="activity-content"><strong><a href="#project/${r.project_id}">${esc(r.project_name)}</a> · ${t(r.mode==='code'?'codeScan':'assessment')}</strong><p>${t(r.trigger==='schedule'?'scheduled':'manual')} · ${runSelectionLabel(r)?esc(runSelectionLabel(r))+' · ':''} ${syncSeverityLabel(r.severity)} · ${t(r.status)} · ${r.count} ${t('findings')}</p>${workflowRun({id:r.project_id,name:r.project_name},r)}${r.warnings?.length?`<details><summary>${t('warnings')} (${r.warnings.length})</summary><ul>${runWarnings(r).map(w=>`<li>${esc(w)}</li>`).join('')}</ul></details>`:''}</div><div class="activity-actions"><span class="activity-time">${fmtDate(r.started_at)}</span>${canDeleteActivity(r)?`<button type="button" class="button danger small" data-action="delete-activity" data-id="${esc(r.project_id)}" data-run="${esc(r.id)}">${t('deleteActivity')}</button>`:''}</div></div>`).join('');}

function componentSyncControls(project,asset){const selected=componentSyncSeveritySelection.get(stackKey(project.id,asset.id))||'';return `<div class="stack-sync-controls"><label class="sync-scope stack-sync-severity"><span>${t('syncSeverity')}</span><select data-sync-component-severity data-project-id="${esc(project.id)}" data-asset-id="${esc(asset.id)}" title="${t('severitySyncHint')}" ${project.syncing?'disabled':''}>${severityOptions(selected)}</select></label><button class="button secondary small stack-sync" title="${esc(t('componentMatchHint'))}" data-action="sync-asset" data-id="${esc(project.id)}" data-asset="${esc(asset.id)}" ${project.syncing?'disabled':''}>${icon('search')}${t('matchVDBs')}</button></div>`;}

function componentCriticalCount(project, asset) {
  if (asset.needs_assessment) {
    const run = latestFullRun(project);
    const setupNeeded = !asset.ecosystem && onlyCoverageSetupIncomplete(run) && run.steps.some(step => step.id === 'osv:' + asset.id && osvSetupNeeded(run, step));
    return `<div class="stack-critical-count"><span>${t(setupNeeded ? 'coverage' : 'critical')}</span><span class="pill review" title="${esc(t(setupNeeded ? 'osvSetupGuidance' : 'componentResyncHint'))}">${t(setupNeeded ? 'osvSetupNeeded' : 'componentSyncNeeded')}</span></div>`;
  }

  const count = (project.findings || []).filter(finding => finding.asset_id === asset.id && finding.severity === 'CRITICAL').length;
  return `<div class="stack-critical-count"><span>${t('critical')}</span>${pill(count.toLocaleString(formatLocale()), count ? 'critical' : '')}</div>`;
}

function renderProject(id){const p=session.workspace.projects.find(p=>p.id===id);if(!p){location.hash='projects';return;}
  const latestRun = p.runs?.[0];
  const fullRun = latestFullRun(p);
  const workflow = workflowRun(p, latestRun, true, false);
  let statusBadge = workflow && latestRun?.status === 'paused' ? '' : projectStatus(p);
  if (!p.syncing && fullRun?.status === 'interrupted') {
    statusBadge = pill(interruptionMessage(fullRun, true), 'interrupted full-sync-interruption');
  }
  $('#main').innerHTML=heading(p.name,p.description||t('projectPanelSub'),`<button class="button secondary" data-action="edit-project" data-id="${p.id}" ${p.syncing?'disabled':''}>${icon('edit')}${t('editProject')}</button><button type="button" class="button secondary" data-action="scan-code" data-id="${esc(p.id)}" ${p.syncing?'disabled':''}>${icon('scanCode')}${t('runCodeScan')}</button>${syncControls(p)}`)+`<div class="project-meta">${statusBadge}${pill(t(p.schedule))}${validDate(p.last_sync)?pill(t('lastSync')+' · '+fmtDate(p.last_sync)):''}${validDate(p.data_checked_at)?pill(t('sourceDataChecked')+' · '+fmtDate(p.data_checked_at)):''}${validDate(p.next_run)?pill(t('nextRun')+' · '+fmtDate(p.next_run)):''}${projectRepositoryLinks(p)}</div>${projectAssessmentNotices(p)}${workflow}<div class="tabs">${['vulnerabilities','techStack','activity'].map(tab=>`<button class="tab ${projectUI.tab===tab?'active':''}" data-tab="${tab}">${t(tab)}${tab==='vulnerabilities'?' ('+(p.findings?.length||0)+')':''}</button>`).join('')}</div><div id="project-tab-content"></div>`;const content=$('#project-tab-content');if(projectUI.tab==='vulnerabilities'){content.innerHTML=filtersHTML(false,id)+`<div class="panel" id="finding-results">${findingsTable(id)}</div>`;bindFilters(id);}else if(projectUI.tab==='techStack'){content.innerHTML=`<div class="stack-toolbar"><button type="button" class="button primary" data-action="add-component" data-id="${esc(p.id)}" ${p.syncing?'disabled':''}>${t('addComponent')}</button></div>`+(p.assets.length?`<div class="stack-grid">${p.assets.map(a=>`<div class="stack-card"><div class="eyebrow">${t(a.kind)}</div><strong>${esc(a.name)}</strong><p>${esc(a.version)}${a.ecosystem?' · '+esc(a.ecosystem):''}</p>${a.cpe?`<code>${esc(a.cpe)}</code>`:''}${componentCriticalCount(p,a)}${componentSyncControls(p,a)}</div>`).join('')}</div>`:empty('noStack','noStackSub','stack'));}else content.innerHTML=`<div class="panel">${activityList(allRuns().filter(r=>r.project_id===id))}</div>`;}

function componentFields(a = {}, removable = true) {
  const el = document.createElement('div');
  const osvEnabled = Boolean(session.workspace?.settings?.sources?.osv);
  const ecosystems = ['Go','npm','PyPI','Maven','Packagist','crates.io','RubyGems','NuGet','Hex','Pub','Debian','Alpine','GIT'];
  if (a.ecosystem && !ecosystems.includes(a.ecosystem)) ecosystems.unshift(a.ecosystem);
  el.className = 'asset-field';
  el.dataset.id = a.id || '';
  el.dataset.osvEnabled = String(osvEnabled);
  el.innerHTML = `<div class="asset-top">
    <label><span>${t('category')}</span><select data-field="kind">${['language','database','container','docker','webserver','ai','library','other'].map(k => `<option value="${k}" ${(a.kind || 'library') === k ? 'selected' : ''}>${t(k)}</option>`).join('')}</select></label>
    <label><span>${t('name')}</span><input data-field="name" value="${esc(a.name)}" required placeholder="org.apache.logging.log4j:log4j-core" maxlength="300"></label>
    <label><span>${t('version')}</span><input data-field="version" value="${esc(a.version)}" required placeholder="2.14.1" maxlength="100"></label>
  </div><div class="asset-bottom">
    ${osvEnabled ? `<label><span>${t('ecosystem')}</span><select data-field="ecosystem"><option value="">—</option>${ecosystems.map(e => `<option value="${esc(e)}" ${a.ecosystem === e ? 'selected' : ''}>${esc(e)}</option>`).join('')}</select></label>` : `<input type="hidden" data-field="ecosystem" value="${esc(a.ecosystem)}">`}
    <label><span>${t('cpeLabel')}</span><input data-field="cpe" value="${esc(a.cpe)}" placeholder="cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"></label>
  </div>${removable ? `<button type="button" class="icon-button asset-remove" aria-label="${t('removeComponent')}">×</button>` : ''}`;
  return el;
}

function openComponent(id){const p=session.workspace.projects.find(p=>p.id===id);if(!p||p.syncing)return false;projectUI.componentDraft={...p,assets:p.assets.map(a=>({...a}))};$('#component-form').reset();$('#component-error').textContent='';$('#component-project').textContent=t('componentProject').replace('{project}',p.name);const fields=$('#component-fields');fields.innerHTML='';const el=componentFields({},false);fields.append(el);localize($('#component-dialog'));showDialog($('#component-dialog'));el.querySelector('[data-field="name"]').focus();return true;}

async function saveComponent(e){e.preventDefault();if(!projectUI.componentDraft)return;const submit=$('#save-component');submit.disabled=true;const p=projectUI.componentDraft,asset={};$$('[data-field]',$('#component-fields')).forEach(input=>asset[input.dataset.field]=input.value.trim());const body={};for(const key of ['name','description','repository','repository_urls','local_path','schedule','scan_code','revision'])body[key]=p[key];body.assets=[...p.assets,asset];try{await invoke('UpdateProject',p.id,body);$('#component-dialog').close();projectUI.componentDraft=null;await refresh(false);projectUI.tab='techStack';render();toast(t('saved'));}catch(err){$('#component-error').textContent=formatError(err);}finally{submit.disabled=false;}}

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
  form.dataset.language = session.language;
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
  projectUI.newProjectReturnHash = location.hash || '#overview';
  location.hash = newProjectHash;
}

function renderProjectEditor(id) {
  const project = id ? session.workspace.projects.find(project => project.id === id) : undefined;
  if (id && !project) {
    location.hash = 'projects';
    return;
  }
  const previous = $('#project-editor form');
  const sameForm = previous?.dataset && previous.dataset.projectId === id;
  if (sameForm && (previous.dataset.language === session.language || $('button[type="submit"]', previous).disabled)) return;

  const returningDraft = projectUI.deleteDraft && projectUI.deleteDraft.id === id ? projectUI.deleteDraft :
    projectUI.tokenSetup?.returnHash === location.hash ? projectUI.tokenSetup.draft : null;
  const draft = sameForm
    ? {...project, ...projectFormValues(previous), revision: previous.dataset.revision}
    : returningDraft ?? project;
  const remove = project
    ? `<button type="button" class="button danger delete-project-button" data-action="delete-project" data-id="${esc(id)}">${t('deleteProject')}</button>`
    : '';
  $('#main').innerHTML = heading(t(project ? 'editProject' : 'newProject'), '', remove) + '<div id="project-editor" class="panel project-editor"></div>';
  mountProjectForm($('#project-editor'), draft);
  projectUI.deleteDraft = null;
}

function openProjectDeletion(id) {
  if (!session.workspace.projects.some(project => project.id === id)) return;
  const editor = $('#project-editor form');
  if (editor?.dataset?.projectId === id) {
    if ($('button[type="submit"]', editor).disabled) return;
    projectUI.deleteDraft = {...projectFormValues(editor), id, revision:editor.dataset.revision};
  }
  location.hash = 'project/' + id + '/delete';
}

function updateProjectDeletionForm(form, project) {
  $('[data-delete-project-busy]', form).hidden = !project.syncing;
  $('[data-delete-project-submit]', form).disabled = project.syncing || form.dataset.pending === 'true' ||
    !form.elements.confirmation.value || form.elements.confirmation.value !== project.name;
}

function renderProjectDeletion(id) {
  const project = session.workspace.projects.find(project => project.id === id);
  if (!project) {
    location.hash = 'projects';
    return;
  }
  const previous = $('#delete-project-form');
  if (previous?.dataset?.projectId === id && previous.dataset.projectName === project.name &&
      previous.dataset.language === session.language) {
    updateProjectDeletionForm(previous, project);
    return;
  }

  $('#main').innerHTML = heading(t('deleteProject')) + `<form id="delete-project-form" class="panel project-delete-form" data-project-id="${esc(id)}" data-project-name="${esc(project.name)}" data-language="${esc(session.language)}">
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
    updateProjectDeletionForm(form, session.workspace.projects.find(p => p.id === id) ?? project);
  });
  form.addEventListener('submit', deleteProject);
  updateProjectDeletionForm(form, project);
  input.focus({preventScroll:true});
}

async function deleteProject(event) {
  event.preventDefault();
  const form = event.target, id = form.dataset.projectId, hash = location.hash;
  const directory = session.workspace.data_directory;
  const project = session.workspace.projects.find(project => project.id === id);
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
    updateProjectDeletionForm(form, session.workspace.projects.find(p => p.id === id) ?? project);
    return;
  }

  if (session.workspace.data_directory === directory) {
    if (projectUI.deleteDraft?.id === id) projectUI.deleteDraft = null;
    session.workspace = {...session.workspace, projects:session.workspace.projects.filter(project => project.id !== id)};
    if (location.hash === hash) location.hash = 'projects';
    else renderNav();
  }
  toast(t('deleted'));
}

function configureGitHubToken(form) {
  if ($('button[type="submit"]', form).disabled) return;
  const {projectId, revision} = form.dataset;
  projectUI.tokenSetup = {
    returnHash: location.hash,
    draft: {...projectFormValues(form), id: projectId, revision},
  };
  location.hash = githubTokenSettingsHash;
}

function cancelProject(form) {
  const {projectId} = form.dataset;
  location.hash = projectId ? 'project/' + projectId : projectUI.newProjectReturnHash || 'projects';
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
      projectUI.tab = 'techStack';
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

async function scanProjectCode(id) {
  const project = session.workspace.projects.find(project => project.id === id);
  if (!project?.scan_code || (!project.local_path && !projectRepositories(project).length)) {
    throw new Error(t('codeScanProjectSetup'));
  }
  if (!Object.values(session.workspace.settings.scanners || {}).some(Boolean)) {
    throw new Error(t('codeScanConfigurationSetup'));
  }
  await invoke('ScanCode', id);
  await refresh();
  toast(t('codeScanStarted'));
}

async function syncProject(id, selection = '', mode = 'auto', severity = '') {
  const project = session.workspace?.projects?.find(project => project.id === id);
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

  const run = session.workspace?.projects?.find(project => project.id === id)?.runs?.[0];
  toast(t(run && queuedWorkflow(run) ? 'syncQueued' : repositories && !components ? 'codeScanStarted' : 'syncStarted'));
}

async function sample(){const p=await invoke('CreateProject',{name:'Sample · Java service',description:t('sampleDescription'),repository:'',local_path:'',scan_code:false,schedule:'off',assets:[{id:'',kind:'library',name:'org.apache.logging.log4j:log4j-core',version:'2.14.1',ecosystem:'Maven',cpe:'cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*'}]});await refresh(false);location.hash='project/'+p.id;projectUI.tab='techStack';render();toast(t('sampleAdded'));}

export { activityList, breakdown, cancelProject, componentFields, configureGitHubToken, deleteActivity, openComponent, openNewProject, openProjectDeletion, projectList, renderProject, renderProjectDeletion, renderProjectEditor, repositoryField, sample, saveComponent, scanProjectCode, sourcesPanel, syncProject };
