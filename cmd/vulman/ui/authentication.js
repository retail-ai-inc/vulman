// Per-project connection drafts and setup flows; credential persistence uses the bridge.
import { renderNetworkLoggingPanel } from './infrastructure/network-logging.js';
import { invoke } from './shared/bridge.js';
import { $, esc, icon } from './shared/dom.js';
import { fmtDate, formatError, t } from './shared/i18n.js';
import { cloudUI, infrastructureUI, session } from './shared/state.js';
import { confirmAction, pill, showDialog } from './shared/view.js';

function cloudEditorScope() {
  return (session.workspace?.data_directory || '') + ':' + ($('#infra-project-form')?.dataset?.projectId || '');
}

function releaseCloudEditor() {
  const draftID = cloudUI.connection?.draft_id;
  clearTimeout(cloudUI.busy?.timer);
  cloudUI.request++;
  cloudUI.connection = null;cloudUI.accessReport = null;cloudUI.busy = null;cloudUI.scope = '';
  cloudUI.oauthSetup = null;
  cloudUI.serviceAccountSetup = null;
  const setup = $('#cloud-oauth-dialog');
  if (setup?.open) setup.close();
  const serviceSetup = $('#cloud-service-account-dialog');
  if (serviceSetup?.open) serviceSetup.close();
  if (draftID) void invoke('DiscardCloudConnection',draftID).catch(()=>{});
}

function cloudConnectionsHTML(project = {}, pending) {
  const draft = pending || {...cloudUI.connection,project:project.cloud_project || cloudUI.connection?.project || ''};
  return `<section id="cloud-connections"><div class="section-heading"><div><h3>${esc(t('infraConnection'))}</h3><p>${esc(t('cloudConnectionsHint'))}</p></div><button type="button" class="button scanner-more-info small" data-action="cloud-help">${icon('info')}${esc(t('scannerMoreInfo'))}</button></div><div id="cloud-connection-body">${cloudConnectionBodyHTML(draft)}</div></section>`;
}

function cloudConnectionInput() {
  const value = key => $('[data-cloud-field="' + key + '"]')?.value?.trim() || '';
  return {provider:'gcp',project_id:$('#infra-project-form')?.dataset?.projectId || '',draft_id:cloudUI.connection?.draft_id || '',mode:value('mode'),project:value('project'),quota_project:cloudUI.connection?.quota_project || '',impersonate:cloudUI.connection?.impersonate || '',version:cloudUI.connection?.version || ''};
}

function cloudStorageHintHTML() {
  const actions = {save:t('saveProject'),cancel:t('cancel')};
  return esc(t('cloudStorageHint')).replace(/\{(save|cancel)\}/g,(_,key)=>`<strong>${esc(actions[key])}</strong>`);
}

function cloudConfiguredMode(connection = cloudUI.connection) {
  return connection?.configured || connection?.custom_oauth_configured ? connection.mode : '';
}

function cloudEditorLocked() {
  return !!cloudUI.busy && (cloudUI.busy.action !== 'signin' || !!cloudUI.busy.cancelling);
}

function cloudOperationCurrent(operation) {
  return cloudUI.busy === operation && session.workspace?.data_directory === operation.workspace && cloudUI.connection?.draft_id === operation.draftID && location.hash === operation.hash && !session.changingDataDirectory;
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
        if (stopped && !cloudUI.busy && session.workspace?.data_directory === operation.workspace && cloudUI.connection?.draft_id === operation.draftID && location.hash === operation.hash) $('#cloud-error').textContent = t('error_cloud_login_timeout');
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
  const operation = cloudUI.busy;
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
      if (next?.draft_id === operation.draftID) cloudUI.connection = next;
      cloudUI.busy = null;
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
  const context = mode === 'imported' ? cloudUI.serviceAccountSetup : cloudUI.oauthSetup;
  if (mode === 'imported') cloudUI.serviceAccountSetup = null;
  else cloudUI.oauthSetup = null;
  if (!context || cloudUI.busy || session.changingDataDirectory || context.draftID !== cloudUI.connection?.draft_id || context.workspace !== session.workspace?.data_directory || context.hash !== location.hash || cloudConnectionInput().mode !== mode) return;
  renderCloudConnection({...cloudConnectionInput(),mode:cloudConfiguredMode()});
}

function cloudConnectionBodyHTML(draft = cloudUI.connection || {}) {
  const saved = cloudUI.connection || {}, mode = ['imported','browser'].includes(draft.mode) ? draft.mode : '', busy = !!cloudUI.busy, signingIn = cloudUI.busy?.action === 'signin' && !cloudUI.busy.cancelling, locked = cloudEditorLocked(), unavailable = locked || !saved.draft_id;
  const field = (key, label, placeholder = '') => `<label><span>${esc(t(label))}</span><input ${key === 'project' ? 'name="cloud_project" required minlength="6" pattern="[a-z][a-z0-9-]{4,28}[a-z0-9]"' : ''} data-cloud-field="${key}" value="${esc(draft[key] || '')}" maxlength="30" placeholder="${esc(placeholder)}" ${locked ? 'disabled' : ''}></label>`;
  const action = (name,label,disabled = false,style = 'secondary') => `<button type="button" class="button ${style} small" data-action="cloud-${name}" ${unavailable || disabled ? 'disabled' : ''}>${esc(t(label))}</button>`;
  const principal = saved.principal;
  const kind = saved.credential_kind;
  const connected = mode === 'browser' && saved.mode === 'browser' && saved.configured && saved.credential_kind === 'authorized_user';
  const auth = !mode ? '' : mode === 'imported' ? `${action('service-setup','cloudMode_imported',false,'primary')}${!saved.configured ? `<span class="form-note">${esc(t('cloudServiceAccountHint'))}</span>` : ''}`
    : `${action('signin',connected || signingIn ? 'cloudSignInAgain' : 'cloudSignIn',false,'primary')}${connected ? `<span class="cloud-login-status" role="status">${icon('check')}${esc(t('cloudGoogleConnected'))}</span>` : `<span class="form-note">${esc(t('cloudBrowserHint'))}</span>`}${saved.oauth_configured ? action('oauth','cloudCustomOAuth') : ''}`;
  const controls = `${mode ? action('check','cloudCheckAccess',!draft.project) + action('clear','cloudRemoveStored',!saved.configured && !saved.custom_oauth_configured,'danger') : ''}${saved.legacy_available ? action('legacy','cloudUsePrevious') : ''}${busy ? `<button type="button" class="button secondary small" data-action="cloud-cancel" ${cloudUI.busy.cancelling ? 'disabled' : ''}>${esc(t(signingIn ? 'cloudCancelSignIn' : 'cancel'))}</button><span role="status" data-cloud-signin-status>${esc(cloudUI.busy.cancelling ? t('cloudCancelling') : signingIn ? cloudSignInStatus(cloudUI.busy) : t('cloudWorking'))}</span>` : ''}`;
  return `<div class="cloud-connection-card"><div class="form-grid">${field('project','infraGCPProject','my-production-project')}<label><span>${esc(t('cloudAuthMethod'))}</span><select data-cloud-field="mode" ${unavailable ? 'disabled' : ''}>${['','imported','browser'].map(value=>`<option value="${value}" ${mode === value ? 'selected' : ''}>${esc(t(value ? 'cloudMode_' + value : 'cloudChooseMethod'))}</option>`).join('')}</select></label></div>${mode ? `<div class="cloud-actions cloud-auth-controls">${auth}${kind && mode !== 'browser' ? `<span class="form-note">${esc(t('cloudKind_' + kind))}${principal ? ' · ' + esc(principal) : ''}</span>` : ''}</div>` : ''}${controls ? `<div class="cloud-actions">${controls}</div>` : ''}${signingIn ? `<p class="form-note">${esc(t('cloudSignInWaitHint'))}</p>` : ''}<p class="form-note">${cloudStorageHintHTML()}</p><p class="form-error" id="cloud-error" role="alert"></p><div id="cloud-access-report">${cloudAccessReportHTML(cloudUI.accessReport)}</div></div>`;
}

function renderCloudConnection(draft) {
  const body = $('#cloud-connection-body');
  if (!body) return;
  body.innerHTML = cloudConnectionBodyHTML(draft);
  const save = $('#infra-project-form button[type="submit"]');
  if (save) save.disabled = cloudEditorLocked() || !cloudUI.connection?.draft_id;
  const project = infrastructureUI.snapshot.projects?.find(project=>project.id === $('#infra-project-form')?.dataset?.projectId);
  renderNetworkLoggingPanel(project);
  $('[data-cloud-field="mode"]')?.addEventListener('change',changeCloudAuthentication);
  $('[data-cloud-field="project"]')?.addEventListener('input',()=>{
    cloudUI.accessReport = null;
    const report = $('#cloud-access-report');if(report) report.innerHTML = '';
    const button = $('[data-action="cloud-check"]');
    if (button) button.disabled = cloudEditorLocked() || !cloudUI.connection?.draft_id || !cloudConnectionInput().mode || !$('[data-cloud-field="project"]').value.trim();
  });
}

async function changeCloudAuthentication() {
  if (!cloudUI.connection?.draft_id || session.changingDataDirectory) return;
  const input = cloudConnectionInput();
  if (cloudUI.busy?.action === 'signin' && !cloudUI.busy.cancelling && input.mode !== 'browser') {
    if (!(await cancelCloudSetup(false))) return;
  } else if (cloudUI.busy) return;
  cloudUI.accessReport = null;
  renderCloudConnection(input);
  if (input.mode === 'browser') await performCloudAction('signin');
  else if (input.mode === 'imported') showCloudServiceAccountSetup();
}

function showCloudOAuthSetup() {
  cloudUI.oauthSetup = {draftID:cloudUI.connection?.draft_id,workspace:session.workspace?.data_directory,hash:location.hash};
  $('#cloud-oauth-title').textContent = t('cloudOAuthSetupTitle');
  $('#cloud-oauth-body').innerHTML = `<p>${esc(t('cloudOAuthSetupHint'))}</p><ol><li>${esc(t('cloudOAuthSetupCreate'))} <a class="text-link" href="https://console.cloud.google.com/auth/clients" target="_blank" rel="noreferrer">${esc(t('cloudOAuthConsole'))} ↗</a></li><li>${esc(t('cloudOAuthSetupConsent'))}</li><li>${esc(t('cloudOAuthSetupImport'))}</li></ol><p class="form-note cloud-permissions-note">${esc(t('cloudOAuthSetupMaintainer'))}</p>`;
  const dialog = $('#cloud-oauth-dialog');
  if (!dialog.open) showDialog(dialog);
}

function showCloudServiceAccountSetup() {
  if (cloudUI.busy || !cloudUI.connection?.draft_id || session.changingDataDirectory || cloudConnectionInput().mode !== 'imported') return;
  cloudUI.serviceAccountSetup = {draftID:cloudUI.connection.draft_id,workspace:session.workspace?.data_directory,hash:location.hash};
  const project = cloudConnectionInput().project;
  const query = project ? '?project=' + encodeURIComponent(project) : '';
  $('#cloud-service-account-title').textContent = t('cloudServiceAccountSetupTitle');
  $('#cloud-service-account-body').innerHTML = `<p>${esc(t('cloudServiceAccountSetupHint'))}</p><ol><li>${esc(t('cloudServiceAccountSetupCreate'))} <a class="text-link" href="https://console.cloud.google.com/iam-admin/serviceaccounts${esc(query)}" target="_blank" rel="noreferrer">${esc(t('cloudServiceAccountsConsole'))} ↗</a></li><li>${esc(t('cloudServiceAccountSetupPermissions'))} <a class="text-link" href="https://console.cloud.google.com/iam-admin/iam${esc(query)}" target="_blank" rel="noreferrer">${esc(t('cloudOpenIAM'))} ↗</a></li><li>${esc(t('cloudServiceAccountSetupKey'))}</li><li>${esc(t('cloudServiceAccountSetupImport'))}</li></ol><details><summary>${esc(t('cloudNeededPermissions'))}</summary>${cloudRequiredPermissionsHTML()}</details><p class="form-note">${esc(t('cloudServiceAccountKeyBlocked'))}</p><p class="form-note cloud-permissions-note">${esc(t('cloudServiceAccountSetupNotice'))}</p>`;
  const dialog = $('#cloud-service-account-dialog');
  if (!dialog.open) showDialog(dialog);
}

async function mountCloudConnection(pending) {
  const scope = cloudEditorScope(), hash = location.hash;
  if (scope === cloudUI.scope && cloudUI.connection?.draft_id) {renderCloudConnection(pending || cloudConnectionInput());return;}
  releaseCloudEditor();cloudUI.scope = scope;
  const request = ++cloudUI.request;
  const projectID = $('#infra-project-form')?.dataset?.projectId || '';
  try {
    const next = await invoke('BeginCloudConnection',projectID);
    if (request !== cloudUI.request || cloudEditorScope() !== scope || location.hash !== hash || session.changingDataDirectory) {
      if(next?.draft_id) void invoke('DiscardCloudConnection',next.draft_id).catch(()=>{});
      return;
    }
    const project = $('[data-cloud-field="project"]')?.value || '';
    cloudUI.connection = next;
    const mode = cloudConfiguredMode(next);
    renderCloudConnection({...next,...pending,mode,project:project || next.project || ''});
  } catch (error) {
    if (request === cloudUI.request && location.hash === hash) $('#cloud-error').textContent = formatError(error);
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
  if (!button || session.changingDataDirectory) return;
  const action = button.dataset.action.slice(6);
  if (action === 'help') {
    $('#database-info-title').textContent = t('cloudSetupGuide');
    $('#database-info-body').innerHTML = cloudSetupHelpHTML();
    showDialog($('#database-info-dialog'));return;
  }
  if (action === 'cancel') {await cancelCloudSetup();return;}
  if (cloudUI.busy?.action === 'signin' && !(await cancelCloudSetup(false))) return;
  if (action === 'service-setup') {showCloudServiceAccountSetup();return;}
  if (action === 'import' && button.closest?.('#cloud-service-account-dialog')) {
    const setup = $('#cloud-service-account-dialog');
    const context = cloudUI.serviceAccountSetup;
    if (!setup?.open || !context || context.draftID !== cloudUI.connection?.draft_id || context.workspace !== session.workspace?.data_directory || context.hash !== location.hash || cloudConnectionInput().mode !== 'imported') {
      cloudUI.serviceAccountSetup = null;
      if (setup?.open) setup.close();
      return;
    }
    cloudUI.serviceAccountSetup = null;
    setup.close();
  }
  if (action === 'oauth') {
    const setup = $('#cloud-oauth-dialog');
    if (button.closest?.('#cloud-oauth-dialog') && (!cloudUI.oauthSetup || cloudUI.oauthSetup.draftID !== cloudUI.connection?.draft_id || cloudUI.oauthSetup.workspace !== session.workspace?.data_directory || cloudUI.oauthSetup.hash !== location.hash)) {
      cloudUI.oauthSetup = null;
      if (setup?.open) setup.close();
      return;
    }
    cloudUI.oauthSetup = null;
    if (setup?.open) setup.close();
  }
  await performCloudAction(action);
}

async function performCloudAction(action) {
  if (cloudUI.busy || !cloudUI.connection?.draft_id || session.changingDataDirectory) return;
  const input = cloudConnectionInput(), hash = location.hash;
  if ((action === 'import' && input.mode !== 'imported') || (['signin','oauth'].includes(action) && input.mode !== 'browser') || (action === 'check' && !input.mode)) return;
  if (action === 'signin' && !cloudUI.connection.oauth_configured) {showCloudOAuthSetup();return;}
  if (action === 'clear' && !(await confirmAction(t('cloudRemoveConfirm')))) return;
  if (cloudUI.connection?.draft_id !== input.draft_id || location.hash !== hash || session.changingDataDirectory) return;
  const operation = {action,workspace:session.workspace?.data_directory,draftID:input.draft_id,hash};
  const isCurrent = () => cloudOperationCurrent(operation) && !operation.cancelling;
  let keepDraft = ['oauth','check'].includes(action);
  let renderDraft = input;
  cloudUI.busy = operation;renderCloudConnection(input);
  try {
    let next;
    if (action === 'check') {
      const report = await invoke('CheckCloudAccess',input);
      if (!isCurrent()) return;
      cloudUI.accessReport = report;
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
        cloudUI.connection = next;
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
      if (next) cloudUI.connection = next;
      if (operation.action === 'signin') {
        keepDraft = true;
        renderDraft = {...cloudConnectionInput(),mode:next.mode};
      }
      cloudUI.accessReport = null;
    }
    if (cloudUI.busy === operation) {
      cloudUI.busy = null;
      renderCloudConnection(keepDraft ? renderDraft : undefined);
    }
  } catch (error) {
    if (isCurrent()) {
      const current = operation.action === 'signin' ? {...cloudConnectionInput(),mode:cloudConfiguredMode()} : input;
      cloudUI.busy = null;renderCloudConnection(current);
      const output = $('#cloud-error');if(output) output.textContent = formatError(error);
    }
  } finally {
    clearTimeout(operation.timer);
    if (cloudUI.busy === operation && !operation.cancelling) {const current=isCurrent();cloudUI.busy=null;if(current)renderCloudConnection(input);}
  }
}

export { cancelCloudSetup, cloudConnectionInput, cloudConnectionsHTML, cloudEditorLocked, cloudSetupClosed, handleCloudClick, mountCloudConnection, releaseCloudEditor };
