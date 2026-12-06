import { providerOptions } from '../configuration/index.js';
import { cvssProvenanceHTML, epssPlaceholderHTML, loadEPSSForFinding, priorityPreviewPlaceholderHTML, riskContextHTML } from './risk.js';
import { invoke } from '../shared/bridge.js';
import { findingSeverities } from '../shared/constants.js';
import { $, $$, esc, icon, route, safeURL } from '../shared/dom.js';
import { formatError, formatLocale, messageText, severityKey, t } from '../shared/i18n.js';
import { findingVersionLabel, scanLocationKey, stackKey } from '../shared/project-data.js';
import { filterScopeChoices, scopeSearchHTML } from '../shared/scope-picker.js';
import { findingUI, session } from '../shared/state.js';
import { empty, pill, showDialog } from '../shared/view.js';
import { severityCountList, severityOptions } from '../workflows.js';

const findingsPerPage = 100;

const findingIndexes = new WeakMap();

const emptyFindings = [];

function scanLocations(project) {
  const repositories = session.workspace?.scan_repositories?.[project.id] || [];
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
  const scope = projectID || findingUI.filter.project;
  return session.workspace.projects.filter(project => !scope || project.id === scope).flatMap(project => {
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
  if (Array.isArray(findingUI.filter.stack)) return [...new Set(findingUI.filter.stack)];
  return findingUI.filter.stack ? [findingUI.filter.stack] : null;
}

function pruneTechStackFilter(options) {
  const selected = techStackFilterSelection();
  if (selected === null) return;
  const available = new Set(options.map(option => option.key));
  const retained = selected.filter(key => available.has(key));
  findingUI.filter.stack = selected.length && !retained.length ? '' : retained;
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
  if (input.matches('[data-stack-filter-all]')) findingUI.filter.stack = input.checked ? '' : [];
  else {
    const keys = new Set(techStackFilterSelection() || []);
    if (input.checked) keys.add(input.value);
    else keys.delete(input.value);
    findingUI.filter.stack = [...keys];
  }
  updateTechStackFilter(projectID);
  findingUI.page = 1;
  $('#finding-results').innerHTML = findingsTable(projectID);
}

function techStackFilterLabel(projectID) {
  const scope = projectID || findingUI.filter.project;
  const repositories = session.workspace.projects.some(project => (!scope || project.id === scope) && scanLocations(project).length);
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
  const projects = new Map(session.workspace.projects.map(project => [project.id, project]));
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

function filtersHTML(showProject,projectID){return `<div class="filters"><div class="search-wrap">${icon('search')}<input id="finding-search" aria-label="${t('search')}" placeholder="${t('search')}" value="${esc(findingUI.filter.search)}"></div><select id="severity-filter" aria-label="${t('severity')}">${severityOptions(findingUI.filter.severity)}</select>${showProject?`<select id="project-filter" aria-label="${t('project')}"><option value="">${t('anyProject')}</option>${session.workspace.projects.map(p=>`<option value="${p.id}" ${findingUI.filter.project===p.id?'selected':''}>${esc(p.name)}</option>`).join('')}</select>`:''}${techStackFilterHTML(projectID)}<select id="match-filter" aria-label="${t('match')}"><option value="">${t('anyMatch')}</option>${['review','package','cpe','scanner'].map(m=>`<option value="${m}" ${findingUI.filter.match===m?'selected':''}>${t(m)}</option>`).join('')}</select></div>`;}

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
  const pageLabel = t('findingPage').replace('{page}', formatResultNumber(findingUI.page)).replace('{pages}', formatResultNumber(pages));
  return `<nav class="findings-pagination" aria-label="${t('findingPages')}"><button type="button" class="button secondary small" data-finding-page="previous" ${findingUI.page === 1 ? 'disabled' : ''}>${t('previousPage')}</button><span>${esc(pageLabel)}</span><button type="button" class="button secondary small" data-finding-page="next" ${findingUI.page === pages ? 'disabled' : ''}>${t('nextPage')}</button></nav>`;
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
  const snapshots = session.workspace.projects.map(project => project.findings || emptyFindings);
  const key = JSON.stringify([
    session.workspace.data_directory, session.workspace.storage_paths?.database,
    session.workspace.version?.includes(':') ? session.workspace.version.split(':', 1)[0] : '',
    projectID, findingUI.filter.search.toLowerCase(), findingUI.filter.severity, findingUI.filter.project, findingUI.filter.match, findingUI.filter.stack,
    session.workspace.projects.map(project => [project.id, project.name, project.local_path]), session.workspace.scan_repositories,
  ]);
  if (findingUI.queryCache?.key === key && snapshots.length === findingUI.queryCache.snapshots.length &&
      snapshots.every((snapshot, index) => snapshot === findingUI.queryCache.snapshots[index] && snapshot.length === findingUI.queryCache.lengths[index])) {
    return findingUI.queryCache.result;
  }

  const search = findingUI.filter.search.toLowerCase();
  const scopes = techStackFilterScopes();
  const items = [];
  let total = 0;
  const selectedSeverityCounts = scopes === null ? null : {};
  const projects = [];
  for (let index = 0; index < session.workspace.projects.length; index++) {
    const project = session.workspace.projects[index];
    if (projectID && projectID !== project.id) continue;
    const findings = snapshots[index];
    total += findings.length;
    if (!projectID && findingUI.filter.project && findingUI.filter.project !== project.id) continue;
    const scope = scopes?.get(project.id);
    if (scopes && !scope) continue;
    projects.push({project:{id:project.id, name:project.name}, buckets:findingIndex(findings), scope});
  }
  // Severity buckets preserve the original project/finding order within each
  // severity without sorting the complete result set on every query or page.
  for (let rank = 0; rank < findingSeverities.length; rank++) {
    const severity = findingSeverities[rank];
    if (!selectedSeverityCounts && findingUI.filter.severity && findingUI.filter.severity !== severity) continue;
    for (const {project, buckets, scope} of projects) {
      for (const entry of buckets[rank]) {
        const finding = entry.finding;
        if (scope && !findingMatchesStackScope(finding, scope)) continue;
        if (findingUI.filter.match && findingUI.filter.match !== finding.match) continue;
        if (search) {
          entry.search ??= [finding.id, finding.title, finding.component].join(' ').toLowerCase();
          if (!entry.search.includes(search)) continue;
        }
        if (selectedSeverityCounts) selectedSeverityCounts[severity] = (selectedSeverityCounts[severity] || 0) + 1;
        if (!findingUI.filter.severity || findingUI.filter.severity === severity) items.push({finding, project});
      }
    }
  }
  const result = {items, total, selectedSeverityCounts, scoped:scopes !== null};
  findingUI.queryCache = {key, snapshots, lengths:snapshots.map(snapshot => snapshot.length), result};
  return result;
}

function findingsTable(projectID) {
  const {items, total, selectedSeverityCounts, scoped} = queryFindings(projectID);
  const pages = Math.max(1, Math.ceil(items.length / findingsPerPage));
  findingUI.page = Math.max(1, Math.min(findingUI.page, pages));
  const start = (findingUI.page - 1) * findingsPerPage;
  const filtered = findingUI.filter.search || findingUI.filter.severity || scoped || findingUI.filter.match || (!projectID && findingUI.filter.project);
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
  clearTimeout(findingUI.pendingSearch);
  findingUI.pendingSearch = 0;
}

function bindFilters(projectID) {
  cancelFindingSearch();
  const updateResults = () => {
    cancelFindingSearch();
    findingUI.page = 1;
    $('#finding-results').innerHTML = findingsTable(projectID);
  };
  const input = $('#finding-search');
  let composing = false;
  const schedule = () => {
    cancelFindingSearch();
    if (!findingUI.filter.search) {updateResults(); return;}
    const hash = location.hash, results = $('#finding-results');
    findingUI.pendingSearch = setTimeout(() => {
      findingUI.pendingSearch = 0;
      if (location.hash === hash && input === $('#finding-search') && results === $('#finding-results') && input.isConnected !== false) updateResults();
    }, 120);
  };
  input?.addEventListener('input', e => {
    findingUI.filter.search = e.target.value;
    if (composing || e.isComposing) cancelFindingSearch();
    else schedule();
  });
  input?.addEventListener('compositionstart', () => {
    composing = true;
    cancelFindingSearch();
  });
  input?.addEventListener('compositionend', e => {
    composing = false;
    findingUI.filter.search = e.target.value;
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
      findingUI.filter[key] = e.target.value;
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
  findingUI.page += direction === 'next' ? 1 : -1;
  results.innerHTML = findingsTable(page === 'project' ? projectID : undefined);
  const button = results.querySelector(`[data-finding-page="${direction}"]:not(:disabled)`) ||
    results.querySelector('[data-finding-page]:not(:disabled)');
  button?.focus({preventScroll:true});
}

function showFinding(id,asset,project){
  const p = session.workspace.projects.find(p => p.id === project);
  const finding = p?.findings?.find(f => f.id === id && f.asset_id === asset);
  if (!finding) return;
  const f = {...finding, project_id:p.id, project_name:p.name};
  findingUI.current=f;$('#detail-body').innerHTML=`<div class="detail-tags">${pill(t(severityKey(f.severity)),severityKey(f.severity))}${pill(f.id)}${pill(t(f.match),f.match==='review'?'review':'')}</div><h2 class="detail-title">${esc(f.title||f.id)}</h2><p class="subtitle">${esc(f.component)} ${esc(findingVersionLabel(f))} · ${esc(f.project_name)} · ${esc(f.sources.join(' + '))}</p>${f.generated_lockfile?`<div class="notice">${esc(t('scannerGeneratedLockfileWarning'))}</div>`:''}${f.match==='review'?`<div class="notice">${t('reviewWarning')}</div>`:f.match==='cpe'?`<div class="notice info">${t('cpeWarning')}</div>`:''}<p class="detail-description">${esc(f.description)}</p>${riskContextHTML(p,f)}${priorityPreviewPlaceholderHTML('software',p.id,f)}${cvssProvenanceHTML(f.cvss,f.score)}${epssPlaceholderHTML(f)}<div class="detail-section"><h3>${t('remediation')}</h3><div class="advice-actions"><select id="advice-provider" aria-label="${t('defaultProvider')}">${providerOptions(session.workspace.settings.ai_provider)}</select><button class="button primary small" data-action="advice">${t('getAdvice')}</button></div><div id="advice-setup-warning" class="notice advice-setup-warning" role="alert" hidden></div><p class="form-note">${t('aiDisclosure')}</p><div id="advice-result"></div></div><div class="detail-section"><h3>${t('references')}</h3><ul class="reference-list">${f.references?.length?f.references.map(u=>safeURL(u)?`<li><a href="${safeURL(u)}" target="_blank" rel="noreferrer">${esc(u)} ↗</a></li>`:'').join(''):`<li class="muted">${t('noReferences')}</li>`}</ul></div>`;updateAdviceSetupWarning(session.workspace.settings.ai_provider);showDialog($('#detail-dialog'));getAdvice('public');void loadEPSSForFinding(f);}

function adviceProviderIssue(provider) {
  if (!['openai','claude'].includes(provider)) return null;
  if (!session.workspace?.token_status?.[provider]) return {field:'key', message:t('adviceMissingAPIKey').replace('{provider}', () => t(provider))};
  if (!session.workspace?.settings?.[provider + '_model']?.trim()) return {field:'model', message:t('adviceMissingModel').replace('{provider}', () => t(provider))};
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
  const f = findingUI.current, container = $('#advice-result');
  if (!f || !container) return;
  if (provider !== 'public' && updateAdviceSetupWarning(provider)) {
    $('#advice-setup-warning')?.scrollIntoView({block:'nearest'});
    return;
  }

  const request = ++findingUI.adviceRequestSequence, btn = $('[data-action="advice"]');
  container.innerHTML = `<div class="advice-box"><p>${t('generating')}</p></div>`;
  if (btn) btn.disabled = true;
  try {
    const a = await invoke('Advice', f.project_id, {finding_id:f.id, asset_id:f.asset_id, provider});
    if (findingUI.current !== f || request !== findingUI.adviceRequestSequence) return;
    const warning = a.warning_message || a.warning;
    const code = a.warning_message?.code;
    const setup = ['advice_missing_api_key','advice_missing_model','advice_missing_credentials'].includes(code);
    const field = code === 'advice_missing_model' ? 'model' : 'key';
    container.innerHTML = `<div class="advice-box">${warning ? `<div class="advice-response-warning" role="alert"><p>${esc(messageText(warning))}</p>${setup ? adviceConfigurationButton(provider, field) : ''}</div>` : ''}<h3>${esc(t(a.provider))}</h3><p>${esc(a.text)}</p>${a.provider !== 'public' ? `<p class="form-note">${t('aiReview')}</p>` : ''}</div>`;
  } catch (err) {
    if (findingUI.current === f && request === findingUI.adviceRequestSequence) container.innerHTML = `<p class="form-error" role="alert">${esc(formatError(err))}</p>`;
  } finally {
    if (findingUI.current === f && request === findingUI.adviceRequestSequence && btn) btn.disabled = false;
  }
}

export { bindFilters, cancelFindingSearch, configureAdviceProvider, filtersHTML, findingsTable, formatResultNumber, getAdvice, scanLocations, showFinding, turnFindingPage, updateAdviceSetupWarning };
