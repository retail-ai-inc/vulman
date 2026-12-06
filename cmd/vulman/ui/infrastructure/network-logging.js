import { cloudConnectionInput } from '../authentication.js';
import { sameSnapshotValue } from '../polling.js';
import { invoke } from '../shared/bridge.js';
import { $, esc, icon, route } from '../shared/dom.js';
import { fmtDate, formatError, formatLocale, t, validDate } from '../shared/i18n.js';
import { cloudUI, infrastructureUI, session } from '../shared/state.js';
import { pill, showDialog, toast } from '../shared/view.js';

const networkLoggingOperations = new Map();

const networkLoggingErrors = new Map();

const networkLoggingFeedback = new Map();

function networkLoggingKey(id) {
  return (session.workspace?.data_directory || session.workspace?.storage_paths?.database || '') + ':' + (id || '');
}

function networkLoggingEditorReady(project) {
  if (!$('#infra-project-form')) return !!project?.id;
  if (!project?.id || !cloudUI.connection?.configured || cloudUI.busy || !cloudUI.connection.version?.endsWith(':1')) return false;
  const input = cloudConnectionInput();
  const lookback = Number($('#infra-project-form').elements?.namedItem?.('lookback_days')?.value || project.lookback_days);
  return input.project === project.cloud_project && input.mode === cloudUI.connection.mode && lookback === project.lookback_days;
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
  if (id) project = infrastructureUI.snapshot.projects?.find(project=>project.id === id) || project;
  panel.outerHTML = networkLoggingPanelHTML(project,!!$('#infra-project-form'));
}

function networkLoggingHelpHTML(project) {
  const query = project?.cloud_project ? '?project=' + encodeURIComponent(project.cloud_project) : '';
  const link = (href,label) => `<a class="text-link" href="${href}" target="_blank" rel="noreferrer">${esc(t(label))} ↗</a>`;
  return `<p>${esc(t('networkLoggingHelpIntro'))}</p><p>${link('https://console.cloud.google.com/home/dashboard' + query,'cloudOpenConsole')}</p><h3>${esc(t('infraSource_vpc_flow'))}</h3><ol>${['networkLoggingFlowStep1','networkLoggingFlowStep2','networkLoggingFlowStep3'].map(key=>`<li>${esc(t(key))}</li>`).join('')}</ol><p>${link('https://docs.cloud.google.com/vpc/docs/using-flow-logs','networkLoggingGuide')}</p><details><summary>${esc(t('networkTCPTitle'))}</summary>${networkTCPHelpHTML(project)}</details><h3>${esc(t('infraSource_firewall'))}</h3><ol>${['networkLoggingFirewallStep1','networkLoggingFirewallStep2','networkLoggingFirewallStep3'].map(key=>`<li>${esc(t(key))}</li>`).join('')}</ol><p>${link('https://docs.cloud.google.com/firewall/docs/manage-vpc-firewall-rules-logging','networkLoggingGuide')}</p><h3>${esc(t('networkLoggingTroubleshootTitle'))}</h3><p>${esc(t('networkLoggingTroubleshoot'))}</p><p>${esc(t('networkLoggingPermissions'))}</p><p class="form-note">${esc(t('networkLoggingScope'))}</p><p class="form-note cloud-permissions-note">${esc(t('networkLoggingReadOnly'))}</p>`;
}

function openNetworkLoggingHelp(id, tcp = false) {
  const project = infrastructureUI.snapshot.projects?.find(project=>project.id === id) || {cloud_project:$('#infra-project-form') ? cloudConnectionInput().project : ''};
  $('#database-info-title').textContent = t(tcp ? 'networkTCPTitle' : 'networkLoggingTitle');
  $('#database-info-body').innerHTML = tcp ? networkTCPHelpHTML(project) : networkLoggingHelpHTML(project);
  showDialog($('#database-info-dialog'));
}

async function checkNetworkLogging(id) {
  const key = networkLoggingKey(id), workspace = infrastructureUI.workspace || session.workspace?.data_directory;
  const project = infrastructureUI.snapshot.projects?.find(project=>project.id === id);
  if (!id || networkLoggingOperations.has(key) || session.changingDataDirectory) return;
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
    if (networkLoggingOperations.get(key) !== operation || operation.cancelling || key !== networkLoggingKey(id) || session.changingDataDirectory) return;
    const current = infrastructureUI.snapshot.projects?.find(project=>project.id === id);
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
    if (key === networkLoggingKey(id)) renderNetworkLoggingPanel(infrastructureUI.snapshot.projects?.find(project=>project.id === id));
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

export { cancelNetworkLogging, checkNetworkLogging, networkLoggingErrors, networkLoggingFeedback, networkLoggingOperations, networkLoggingPanelHTML, networkTCPHelpButtonHTML, openNetworkLoggingHelp, renderNetworkLoggingPanel };
