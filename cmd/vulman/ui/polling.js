// Merge revision deltas without replacing findings for progress-only updates.
import { updateCVEDatabaseStatus, updateCacheMetrics, updateDatabaseFreshnessWarning, updateEPSSDatabaseStatus, updateNVDDatabaseStatus, updateOSVDatabaseStatus } from './configuration/databases.js';
import { renderProjectDeletion } from './projects.js';
import { invoke } from './shared/bridge.js';
import { newProjectHash } from './shared/constants.js';
import { $, route } from './shared/dom.js';
import { localize, supportedLanguage, t } from './shared/i18n.js';
import { render } from './shared/lifecycle.js';
import { session } from './shared/state.js';
import { toast } from './shared/view.js';
import { updateSyncPanels } from './workflows.js';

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
  if (next.epss_database) {session.workspace.epss_database=next.epss_database;if(page==='settings')updateEPSSDatabaseStatus(next.epss_database);}
  if (next.osv_database) {
    session.workspace.osv_database = next.osv_database;
    if (page === 'settings') updateOSVDatabaseStatus(next.osv_database);
  }

  if (next.nvd_database) {
    session.workspace.nvd_database = next.nvd_database;
    if (page === 'settings') updateNVDDatabaseStatus(next.nvd_database);
  }
  if (next.cve_database) {
    session.workspace.cve_database = next.cve_database;
    if (page === 'settings') updateCVEDatabaseStatus(next.cve_database);
  }
  if (next.cache_stats !== undefined) {
    session.workspace.cache_stats = next.cache_stats;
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
  if (!session.workspace || next.base_version !== session.workspace.version || typeof next.version !== 'string' || !next.version ||
      !next.delta || typeof next.delta !== 'object' || Array.isArray(next.delta)) return false;
  const delta = next.delta, [page, id, view] = route();
  if ((delta.projects != null && !Array.isArray(delta.projects)) ||
      (delta.project_order !== undefined && delta.project_order !== null && !Array.isArray(delta.project_order)) ||
      (delta.settings !== undefined && (!delta.settings || typeof delta.settings !== 'object' || Array.isArray(delta.settings)))) return false;
  const projects = new Map(session.workspace.projects.map(project => [project.id, project]));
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
  const order = delta.project_order === undefined ? session.workspace.projects.map(project => project.id) : delta.project_order || [];
  if (new Set(order).size !== order.length || order.some(id => typeof id !== 'string' || !projects.has(id)) ||
      [...seen].some(id => !order.includes(id))) return false;
  const updated = {...session.workspace, projects:order.map(id => projects.get(id)), version:next.version};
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
  session.workspace = updated;
  updatePollingMetrics(next);
  if (page === 'settings' || (page === 'project' && view === 'edit') || location.hash === newProjectHash) return true;
  if (page === 'project' && view === 'delete') {renderProjectDeletion(id); return true;}
  session.language = supportedLanguage(session.workspace.settings.language);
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
    session.workspace = {...next, settings:session.workspace.settings};
    updateCacheMetrics(next.cache_stats);
    return;
  }
  if ((page === 'infrastructure' && (id === 'new' || view === 'edit')) || (page === 'project' && view === 'edit') || location.hash === newProjectHash) {
    session.workspace = next;
    return;
  }
  if (page === 'project' && view === 'delete') {
    session.workspace = next;
    renderProjectDeletion(id);
    return;
  }
  const findingsUnchanged = reuseFindingSnapshots(next, session.workspace);
  const progressOnly = findingsUnchanged && progressSnapshot(next) === progressSnapshot(session.workspace);
  session.workspace = next;
  session.language = supportedLanguage(session.workspace.settings.language);
  if (progressOnly) {
    updateSyncPanels();
    updateDatabaseFreshnessWarning();
  }
  else {
    localize();
    render();
  }
}

async function pollState() {
  if (!session.workspace || session.changingDataDirectory || session.pollPending || session.pendingPageRender || document.hidden || $('dialog[open]')) return;
  session.pollPending = true;
  const current = session.workspace;
  try {
    const next = await invoke('StateSince', current.version);
    if (!session.changingDataDirectory && session.workspace === current && applyPollingState(next) === false) {
      const full = await invoke('State');
      if (!session.changingDataDirectory && session.workspace === current) applyPollingState(full);
    }
  } catch {
    toast(t('connectionLost'), true, 'connection-lost');
  } finally {
    session.pollPending = false;
  }
}

export { applyPollingState, pollState, sameSnapshotValue };
