// Bind shared DOM handlers once, after all feature modules are initialized.
import { renderNavigation } from './application.js';
import { cloudSetupClosed, handleCloudClick } from './authentication.js';
import { clearCredential, handleCredentialKeydown, setCredentialVisibility, toggleCredential } from './configuration/credentials.js';
import { dismissDatabaseFreshnessWarning, openDatabaseInfo, suggestedOSVEcosystems, updateOSVEcosystemSelectionSummary } from './configuration/databases.js';
import { browseFolder, changeDataDirectory, clearAPIResponseCache } from './configuration/index.js';
import { applyLockfileOptions, changeProjectScannerMode, changeProjectScannerTool, checkScanner, openLockfileOptions, openPackagistConfiguration, openScannerInfo, updateComposerPlatformOption, updateRepositoryProfileVisibility } from './configuration/scanners.js';
import { configureAdviceProvider, getAdvice, showFinding, turnFindingPage, updateAdviceSetupWarning } from './findings/index.js';
import { calculatePriorityPreview, changePriorityExposure, loadPriorityExposureOptions } from './findings/risk.js';
import { handleInfrastructureClick, infrastructureRunSections } from './infrastructure/index.js';
import { submitTCPScan } from './infrastructure/public-exposure.js';
import { clearNetworkMapLinkSelection, networkMapDisplay, networkMapFocusContext, networkMapLinkContext, networkMapSameLink } from './network-map/graph.js';
import { applyPollingState } from './polling.js';
import { cancelProject, componentFields, configureGitHubToken, deleteActivity, openComponent, openNewProject, openProjectDeletion, repositoryField, sample, saveComponent, scanProjectCode, syncProject } from './projects.js';
import { invoke } from './shared/bridge.js';
import { githubTokenSettingsHash, newProjectHash } from './shared/constants.js';
import { $, $$, route } from './shared/dom.js';
import { formatError, t } from './shared/i18n.js';
import { refresh, render } from './shared/lifecycle.js';
import { stackKey } from './shared/project-data.js';
import { clearScopeSearch, closeAssessmentPicker, filterScopeChoices, positionOpenScopePickers, scopePickerToggled } from './shared/scope-picker.js';
import { credentialUI, exposureUI, findingUI, infrastructureUI, projectUI, session } from './shared/state.js';
import { confirmAction, showDialog, toast } from './shared/view.js';
import { changeAssessmentSelection, componentSyncSeveritySelection, controlWorkflow, dismissWorkflow, expandedNoticeGroups, expandedRuns, queuedWorkflow, showWorkflowStepFailure, syncModeSelection, syncSelection, syncSeveritySelection, toggleWorkflow, updateAssessmentAction } from './workflows.js';

function deselectCredentialPreview(event) {
  event.target.closest('.credential-field')?.classList.remove('credential-preview-selected');
}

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

function bindUIEvents() {
  document.addEventListener('click',async e=>{if(session.changingDataDirectory)return;const pageButton=e.target.closest('[data-finding-page]');if(pageButton){if(!pageButton.disabled)turnFindingPage(pageButton.dataset.findingPage);return;}const close=e.target.closest('.close-dialog');if(close){close.closest('dialog').close();return;}if(e.target.closest('.asset-remove')){e.target.closest('.asset-field').remove();return;}const clear=e.target.closest('[data-clear-token]');if(clear){clearCredential(clear);return;}const dismiss=e.target.closest('[data-dismiss-workflow]');if(dismiss){dismissWorkflow(dismiss.dataset.projectId,dismiss.dataset.dismissWorkflow);return;}const toggle=e.target.closest('[data-toggle-workflow]');if(toggle){toggleWorkflow(toggle.dataset.toggleWorkflow);return;}const stepFailure=e.target.closest('[data-step-failure]');if(stepFailure){showWorkflowStepFailure(stepFailure.dataset.projectId,stepFailure.dataset.runId,Number(stepFailure.dataset.stepIndex));return;}const tab=e.target.closest('[data-tab]');if(tab){if(projectUI.tab!==tab.dataset.tab){expandedRuns.clear();expandedNoticeGroups.clear();}projectUI.tab=tab.dataset.tab;render();return;}const row=e.target.closest('[data-finding]');if(row){showFinding(row.dataset.finding,row.dataset.asset,row.dataset.project);return;}const target=e.target.closest('[data-action]');if(!target)return;if(target.dataset.action.startsWith('cloud-')){await handleCloudClick(e);return;}if(target.dataset.action.startsWith('infra-')){await handleInfrastructureClick(e);return;}try{switch(target.dataset.action){case'lockfile-options':openLockfileOptions(target.closest('[data-repository-profile]'));break;case'configure-packagist':openPackagistConfiguration();break;case'dismiss-database-warning':dismissDatabaseFreshnessWarning();break;case'clear-scope-search':clearScopeSearch(target);break;case'new-project':openNewProject();break;case'workflow-settings':target.closest('dialog')?.close();location.hash='settings';break;case'edit-project':target.closest('dialog')?.close();location.hash='project/'+target.dataset.id+'/edit';break;case'cancel-project':cancelProject(target.closest('form'));break;case'add-project-asset':{const asset=componentFields();$('[data-project-assets]',target.closest('form')).append(asset);$('[data-field="name"]',asset).focus();break;}case'add-component':openComponent(target.dataset.id);break;case'scan-code':target.disabled=true;await scanProjectCode(target.dataset.id);break;case'sync':target.disabled=true;await syncProject(target.dataset.id,syncSelection[target.dataset.id]||'', $('#sync-mode')?.value||'auto',$('#sync-severity')?.value||'');break;case'sync-asset':target.disabled=true;await syncProject(target.dataset.id,target.dataset.asset,'auto',componentSyncSeveritySelection.get(stackKey(target.dataset.id,target.dataset.asset))||'');break;case'sync-all':{const severity=projectUI.syncAllSeverity;target.disabled=true;for(const p of session.workspace.projects)if(!p.syncing)await invoke('Sync',p.id,severity?{severity}:{});await refresh();toast(t(session.workspace.projects.some(p=>p.runs?.[0]&&queuedWorkflow(p.runs[0]))?'syncRequestsSubmitted':'syncStarted'));break;}case'sample':target.disabled=true;await sample();break;case'delete-project':openProjectDeletion(target.dataset.id);break;
  case'cancel-project-deletion':location.hash='project/'+target.closest('form').dataset.projectId+'/edit';break;
  case'control-sync':target.disabled=true;try{await controlWorkflow(target.dataset.id,target.dataset.run,target.dataset.control);}finally{target.disabled=false;}break;case'delete-activity':target.disabled=true;try{await deleteActivity(target.dataset.id,target.dataset.run);}finally{target.disabled=false;}break;case'browse-data-directory':await browseFolder($('#data-directory'),'chooseDataDirectory',session.workspace.data_directory);break;case'add-repository': {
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
  case'return-to-project-form':if(projectUI.tokenSetup)location.hash=projectUI.tokenSetup.returnHash;break;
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
      try {await invoke({'update-epss-database':'UpdateEPSSDatabase','stop-epss-database':'StopEPSSDatabaseUpdate','rebuild-epss-database':'RebuildEPSSDatabase'}[action]);applyPollingState(await invoke('StateSince',session.workspace.version||''));}
      finally {target.disabled=Boolean(session.workspace.epss_database?.running)&&action!=='stop-epss-database';}
      break;
    }
  case'update-osv-database':case'stop-osv-database':case'rebuild-osv-database': {
      const action = target.dataset.action;
      if (action !== 'stop-osv-database') {
        const saved = session.workspace.settings.osv_ecosystems ?? suggestedOSVEcosystems();
        const selected = $$('[data-osv-ecosystem]:checked').map(input => input.value);
        if (JSON.stringify([...saved].sort()) !== JSON.stringify([...selected].sort())) throw new Error(t('osvDBSaveFirst'));
      }
      if (action === 'rebuild-osv-database' && !(await confirmAction(t('osvDBRebuildConfirm')))) break;
      target.disabled = true;
      try {
        await invoke({'update-osv-database':'UpdateOSVDatabase','stop-osv-database':'StopOSVDatabaseUpdate','rebuild-osv-database':'RebuildOSVDatabase'}[action]);
        applyPollingState(await invoke('StateSince', session.workspace.version || ''));
      } finally {
        target.disabled = Boolean(session.workspace.osv_database?.running) && action !== 'stop-osv-database';
      }
      break;
    }
  case'update-nvd-database':case'stop-nvd-database':case'rebuild-nvd-database':{
    const action=target.dataset.action;
    if(action==='rebuild-nvd-database'&&!(await confirmAction(t('nvdDBRebuildConfirm'))))break;
    target.disabled=true;
    try{
      await invoke({'update-nvd-database':'UpdateNVDDatabase','stop-nvd-database':'StopNVDDatabaseUpdate','rebuild-nvd-database':'RebuildNVDDatabase'}[action]);
      const next=await invoke('StateSince',session.workspace.version||'');applyPollingState(next);
    }finally{target.disabled=Boolean(session.workspace.nvd_database?.running)&&action!=='stop-nvd-database';}
    break;
  }
  case'update-cve-database':case'stop-cve-database':case'rebuild-cve-database':{
    const action=target.dataset.action;
    if(action==='rebuild-cve-database'&&!(await confirmAction(t('cveDBRebuildConfirm'))))break;
    target.disabled=true;
    try{
      await invoke({'update-cve-database':'UpdateCVEDatabase','stop-cve-database':'StopCVEDatabaseUpdate','rebuild-cve-database':'RebuildCVEDatabase'}[action]);
      const next=await invoke('StateSince',session.workspace.version||'');applyPollingState(next);
    }finally{target.disabled=Boolean(session.workspace.cve_database?.running)&&action!=='stop-cve-database';}
    break;
  }
  case'browse-local-repository':await browseFolder(target.closest('form').elements.local_path,'chooseRepositoryFolder');break;case'use-data-directory':{const input=$('#data-directory');if(!input.value.trim()){input.focus();return;}await changeDataDirectory(input.value);break;}case'reset-data-directory':await changeDataDirectory('');break;case'check-scanner':{const input=$('[data-scanner-check="'+target.dataset.scanner+'"]');if(input)await checkScanner(input);break;}case'advice':await getAdvice($('#advice-provider').value);break;}}catch(err){toast(formatError(err),true);target.disabled=false;}});
  document.addEventListener('change',e=>{if(e.target.matches('[data-osv-ecosystem]'))updateOSVEcosystemSelectionSummary();if(e.target.matches('[data-project-scanner-mode]'))changeProjectScannerMode(e.target);if(e.target.matches('[data-project-scanner-tool]'))changeProjectScannerTool(e.target);if(e.target.matches('[data-scanner-check]'))checkScanner(e.target);if(e.target.matches('[data-sync-project]')){changeAssessmentSelection(e.target);}if(e.target.matches('[data-sync-mode-project]')){syncModeSelection[e.target.dataset.syncModeProject]=e.target.value;updateAssessmentAction(e.target.dataset.syncModeProject);}if(e.target.matches('[data-sync-severity-project]'))syncSeveritySelection[e.target.dataset.syncSeverityProject]=e.target.value;if(e.target.matches('[data-sync-all-severity]'))projectUI.syncAllSeverity=e.target.value;if(e.target.matches('[data-sync-component-severity]'))componentSyncSeveritySelection.set(stackKey(e.target.dataset.projectId,e.target.dataset.assetId),e.target.value);});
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
    if (input.value.trim() && credentialUI.clearing.delete(remove.dataset.clearToken)) remove.textContent = t('clear');
    if (input.type === 'text' && input.value) return;
    if ($('[data-credential-toggle]', field).getAttribute('aria-pressed') === 'true') setCredentialVisibility(field, false);
  });
  document.addEventListener('focusout', deselectCredentialPreview);
  document.addEventListener('pointerdown', deselectCredentialPreview);
  document.addEventListener('keydown',e=>{if(handleCredentialKeydown(e))return;if(e.key==='Enter'&&e.target.id==='data-directory'){e.preventDefault();$('[data-action="use-data-directory"]')?.click();return;}if((e.key==='Enter'||e.key===' ')&&e.target.matches('[data-finding]')){e.preventDefault();e.target.click();}});
  window.addEventListener('vulman-select-all', () => {
    const shortcut = new KeyboardEvent('keydown', {key:'a', metaKey:true, bubbles:true, cancelable:true});
    if (document.activeElement?.dispatchEvent(shortcut)) document.execCommand('selectAll');
  });
  $('#component-form').addEventListener('submit',saveComponent);
  $('#help-button').addEventListener('click',()=>showDialog($('#about-dialog')));
  $('#detail-dialog').addEventListener('change', event => {
    if (event.target.id === 'advice-provider') updateAdviceSetupWarning(event.target.value);
  });
  $('#detail-dialog').addEventListener('close', () => {findingUI.adviceRequestSequence++;});
  $('#cloud-service-account-dialog').addEventListener('close', () => cloudSetupClosed('imported'));
  $('#cloud-oauth-dialog').addEventListener('close', () => cloudSetupClosed('browser'));
  $('#language-select').addEventListener('change',async e=>{const select=e.target;if(!session.workspace||session.changingDataDirectory||select.value===session.language)return;select.disabled=true;try{await invoke('SaveSettings',{...session.workspace.settings,language:select.value});await refresh();}catch(err){select.value=session.language;toast(formatError(err),true);}finally{select.disabled=false;}});
  $('#confirm-action').addEventListener('click', () => $('#confirm-dialog').close('confirm'));
  $('#lockfile-options-form').addEventListener('submit', applyLockfileOptions);
  $('#lockfile-options-enabled').addEventListener('change', updateComposerPlatformOption);
  $('#lockfile-options-dialog').addEventListener('close', () => {
    if (!$('#lockfile-options-dialog').open) projectUI.lockfileOptionsContext = null;
  });
  document.addEventListener('click', followExternalLink, true);
  document.addEventListener('auxclick', followExternalLink, true);
  // Dropped links and files must not navigate the privileged WebView.
  document.addEventListener('drop', event => event.preventDefault(), true);
  history.scrollRestoration = 'manual';
  window.addEventListener('hashchange', () => {
    const scannerInfo = $('#scanner-info-dialog');
    if (scannerInfo.open) scannerInfo.close();
    const databaseInfo = $('#database-info-dialog');
    if (databaseInfo.open) databaseInfo.close();
    expandedRuns.clear();
    expandedNoticeGroups.clear();
    findingUI.filter = {search:'', severity:'', project:'', match:'', stack:''};
    const [page, id, view] = route();
    const editor = $('#project-editor form');
    if (page !== 'project' || (view !== 'edit' && editor?.dataset?.projectId !== id)) projectUI.tab = 'vulnerabilities';
    findingUI.page = 1;
    infrastructureUI.filter = {search:'', severity:'', verification:'', category:''};
    infrastructureUI.page = 1;
    const returning = projectUI.tokenSetup?.returnHash === location.hash ? projectUI.tokenSetup.draft : null;
    if (location.hash !== newProjectHash &&
        (location.hash !== githubTokenSettingsHash || projectUI.tokenSetup?.returnHash !== newProjectHash)) {
      projectUI.newProjectReturnHash = '';
    }
    if (page !== 'project' || (view !== 'edit' && view !== 'delete') || projectUI.deleteDraft?.id !== id) projectUI.deleteDraft = null;
    if (session.workspace) renderNavigation();
    if (location.hash !== githubTokenSettingsHash) projectUI.tokenSetup = null;
    if (returning) {
      const container = $('#project-editor');
      if (container) $('[data-action="configure-github-token"]', container)?.focus();
    }
  });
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
  document.addEventListener('click', closeAssessmentPicker, true);
  document.addEventListener('keydown', closeAssessmentPicker, true);
  document.addEventListener('toggle',event=>{
    const details=event.target;
    if(!details?.matches?.('[data-infra-run-section]')||details.isConnected===false)return;
    const key=details.dataset.infraRunSection;
    if(details.open)infrastructureRunSections.add(key);else infrastructureRunSections.delete(key);
  },true);
  $('#tcp-scan-form').addEventListener('submit',submitTCPScan);
  $('#tcp-scan-dialog').addEventListener('close',()=>{exposureUI.scanDraft=null;});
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
}

export { bindUIEvents };
