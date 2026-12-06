import { networkTCPHelpButtonHTML } from './network-logging.js';
import { $, esc } from '../shared/dom.js';
import { fmtDate, messageText, severityKey, t, validDate } from '../shared/i18n.js';
import { infrastructureUI } from '../shared/state.js';
import { pill, showDialog } from '../shared/view.js';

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

function infrastructureExposureProgressHTML(run) {
  if (!['infra-12','infra-13','infra-14','infra-15','infra-16'].includes(run?.rules) || run.verification_only || run.exposure_rules && !Object.values(run.exposure_rules).some(Boolean)) return '';
  return `<p class="form-note">${esc(t('infraExposureProgress').replace('{checked}',run.exposure_checked || 0).replace('{skipped}',run.exposure_skipped || 0).replace('{tls}',run.tls_unassessed || 0))}</p>`;
}

function infrastructureExposureEvidenceHTML(evidence) {
  return `<section class="infra-audit-evidence"><h3>${esc(t('infraExposureEvidence'))}</h3><p>${esc(t('infraExposureSource_' + evidence.source))} · ${esc(t('infraExposureProtocol_' + evidence.protocol))} · ${esc(t('infraExposureService_' + evidence.service))}</p><p>${esc(t('infraExposureReach_' + evidence.reachability))}</p><p>${esc(t(evidence.endpoint_public ? 'infraExposurePublicEndpoint' : 'infraExposureEndpointUnknown'))} · ${esc(t('infraExposureTLS_' + evidence.tls))}</p><p class="form-note">${esc(t('infraExposureHistorical'))}</p></section>`;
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
  return (infrastructureUI.snapshot.rule_catalog?.rules || []).find(rule => rule.id === finding.rule && rule.version === finding.rule_version);
}

function infrastructureFindingCategory(finding) {
  // Resolve old presentation categories without rewriting encrypted records.
  const rule = infrastructureCatalogRule(finding) || (infrastructureUI.snapshot.rule_catalog?.rules || []).find(rule => rule.id === finding.rule && rule.current);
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
  return (infrastructureUI.snapshot.rule_catalog?.rules || []).filter(rule =>
    (historical || rule.current) && (!category || category === rule.category) &&
    (!query || [rule.id,t('infraRule_' + rule.id),t('infraCategory_' + rule.category),t(rule.evidence_key),t(rule.rationale_key),t(rule.remediation_key)].join(' ').toLocaleLowerCase().includes(query))
  ).map(rule => `<details class="infra-catalog-rule"><summary><span><strong>${esc(t('infraRule_' + rule.id))}</strong><small><code>${esc(rule.id)}</code> · v${esc(rule.version)} · ${esc(t(rule.current ? 'infraRuleCurrent' : 'infraRuleHistorical'))}</small></span>${pill(t('infraCategory_' + rule.category))}${rule.severity === 'SOURCE' ? pill(t('infraRuleSourceSeverity')) : pill(t(severityKey(rule.severity)),severityKey(rule.severity))}</summary><div class="infra-catalog-body">${infrastructureRuleDocumentationHTML(rule)}<details class="infra-catalog-tests"><summary>${esc(t('infraRuleTests'))}</summary><ul>${(rule.tests || []).map(test => `<li><code>${esc(test)}</code></li>`).join('')}</ul></details></div></details>`).join('') || `<p class="form-note" role="status">${esc(t('infraRuleCatalogEmpty'))}</p>`;
}

function openInfrastructureRuleCatalog() {
  $('#database-info-title').textContent = t('infraRuleCatalog');
  $('#database-info-body').innerHTML = `<p class="form-note">${esc(t('infraRuleCatalogHint'))} <code>${esc(infrastructureUI.snapshot.rule_catalog?.version || '')}</code></p><div class="infra-catalog-filters"><label><span>${esc(t('search'))}</span><input type="search" id="infra-catalog-search" placeholder="${esc(t('infraRuleCatalogSearch'))}"></label><label><span>${esc(t('infraCategory'))}</span><select id="infra-catalog-category">${infrastructureCategoryOptions()}</select></label></div><label class="check-row infra-catalog-history"><input type="checkbox" id="infra-catalog-historical"><span>${esc(t('infraRuleIncludeHistorical'))}</span></label><div id="infra-catalog-results">${infrastructureCatalogResultsHTML()}</div>`;
  const update = () => {$('#infra-catalog-results').innerHTML = infrastructureCatalogResultsHTML($('#infra-catalog-search').value,$('#infra-catalog-category').value,$('#infra-catalog-historical').checked);};
  $('#infra-catalog-search').addEventListener('input',update);
  $('#infra-catalog-category').addEventListener('change',update);
  $('#infra-catalog-historical').addEventListener('change',update);
  showDialog($('#database-info-dialog'),'infraRuleCatalog');
}

function infrastructureResultsHTML() {
  const search = infrastructureUI.filter.search.toLocaleLowerCase();
  const findings = (infrastructureUI.snapshot.findings || []).filter(finding =>
    (!infrastructureUI.filter.category || infrastructureUI.filter.category === infrastructureFindingCategory(finding)) &&
    (!infrastructureUI.filter.severity || infrastructureUI.filter.severity === finding.severity) &&
    (!infrastructureUI.filter.verification || infrastructureUI.filter.verification === infrastructureVerificationStatus(finding)) &&
    (!search || [t('infraRule_' + finding.rule), t('infraCategory_' + infrastructureFindingCategory(finding)), finding.resource, finding.artifact?.advisory, finding.artifact?.package, finding.artifact?.digest].join(' ').toLocaleLowerCase().includes(search)));
  const pages = Math.max(1, Math.ceil(findings.length / 100));
  infrastructureUI.page = Math.min(infrastructureUI.page, pages);
  const rows = findings.slice((infrastructureUI.page - 1) * 100, infrastructureUI.page * 100).map(finding => `<tr><td><button type="button" class="text-link" data-action="infra-finding" data-id="${esc(finding.id)}">${esc(finding.artifact?.advisory || t('infraRule_' + finding.rule))}</button>${finding.artifact?.package ? `<small>${esc(finding.artifact.package)} ${esc(finding.artifact.version || '')}</small>` : ''}<small class="infra-finding-category">${esc(t('infraCategory_' + infrastructureFindingCategory(finding)))}</small><small>${esc(t('infraResource'))}: ${esc(finding.resource)}</small></td><td>${pill(t(severityKey(finding.severity)),severityKey(finding.severity))}</td><td>${infrastructurePriorityText(finding)}<small>${esc(t('infraConfidence_' + finding.confidence))}</small></td><td>${infrastructureVerificationHTML(finding)}</td><td>${esc(finding.occurrences)}${finding.threshold ? `<small>${esc(t('infraThresholdBursts'))}</small>` : ''}</td><td>${esc(fmtDate(finding.last_seen))}</td></tr>`).join('');
  return infrastructureImagesHTML() + `<div class="panel infra-findings"><div class="panel-head"><h2>${esc(t('infraFindings'))} (${findings.length})</h2><span class="muted">${esc(t('infraInitialRules'))}</span></div>${rows ? `<div class="infra-table-scroll"><table><thead><tr>${['infraFindings','severity','infraRisk','infraEvidenceVerification','infraOccurrences','infraLastSeen'].map(key => `<th>${esc(t(key))}</th>`).join('')}</tr></thead><tbody>${rows}</tbody></table></div>` : `<div class="empty-state"><p>${esc(t('infraNoFindings'))}</p></div>`}<div class="infra-pagination"><button type="button" class="button secondary small" data-action="infra-previous" ${infrastructureUI.page <= 1 ? 'disabled' : ''}>←</button><span>${infrastructureUI.page} / ${pages}</span><button type="button" class="button secondary small" data-action="infra-next" ${infrastructureUI.page >= pages ? 'disabled' : ''}>→</button></div></div>`;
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
  const images = infrastructureUI.snapshot.images || [];
  if (!images.length) return '';
  const pages = Math.max(1,Math.ceil(images.length / 100));
  infrastructureUI.imagePage = Math.min(infrastructureUI.imagePage,pages);
  const rows = images.slice((infrastructureUI.imagePage - 1) * 100, infrastructureUI.imagePage * 100).map(image => `<tr><td><button type="button" class="text-link" data-action="infra-image" data-id="${esc(image.id)}">${esc(image.digest || t('infraImageNoDigest'))}</button><small>${esc(t('infraResource'))}: ${esc(image.resource)}</small></td><td>${pill(t('infraImageStatus_' + image.status),image.status === 'unknown' ? 'review' : '')}<small>${esc(t('infraImageReason_' + (image.reason || image.status)))}</small></td><td>${Number(image.findings || 0)}</td><td>${esc(fmtDate(image.checked_at))}</td></tr>`).join('');
  return `<section class="panel infra-findings infra-images"><div class="panel-head"><h2>${esc(t('infraDeploymentImages'))} (${images.length})</h2></div><p class="form-note">${esc(t('infraArtifactCoverage'))}</p><div class="infra-table-scroll"><table><thead><tr>${['infraImageDigest','infraImageStatus','infraImageFindings','infraCheckedAt'].map(key => `<th>${esc(t(key))}</th>`).join('')}</tr></thead><tbody>${rows}</tbody></table></div>${pages > 1 ? `<div class="infra-pagination"><button type="button" class="button secondary small" data-action="infra-image-previous" ${infrastructureUI.imagePage <= 1 ? 'disabled' : ''}>←</button><span>${infrastructureUI.imagePage} / ${pages}</span><button type="button" class="button secondary small" data-action="infra-image-next" ${infrastructureUI.imagePage >= pages ? 'disabled' : ''}>→</button></div>` : ''}</section>`;
}

export { infrastructureArtifactDetailsHTML, infrastructureArtifactProgressHTML, infrastructureCategoryOptions, infrastructureExecProgressHTML, infrastructureExposureProgressHTML, infrastructureFindingCategory, infrastructurePriorityHTML, infrastructurePriorityText, infrastructureResultsHTML, infrastructureRuleGuidanceHTML, infrastructureRuntimeProgressHTML, infrastructureStatus, infrastructureTCPPrefetchHTML, infrastructureTrafficProgressHTML, infrastructureVerificationHTML, infrastructureVerificationProgressHTML, infrastructureWindowProgressHTML, openInfrastructureRuleCatalog };
