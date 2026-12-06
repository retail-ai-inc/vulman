import { epssStale } from '../configuration/databases.js';
import { invoke } from '../shared/bridge.js';
import { $, esc } from '../shared/dom.js';
import { fmtDate, formatError, formatLocale, severityKey, t, validDate } from '../shared/i18n.js';
import { findingUI, session } from '../shared/state.js';
import { pill } from '../shared/view.js';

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
  const request = ++findingUI.priorityPreviewRequest;
  const workspace = session.workspace?.data_directory, hash = location.hash;
  const current = () => request === findingUI.priorityPreviewRequest && workspace === session.workspace?.data_directory && hash === location.hash && panel.isConnected !== false && $('#detail-dialog')?.open !== false;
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
  const sequence=++findingUI.priorityPreviewRequest, workspace=session.workspace?.data_directory, hash=location.hash;
  button.disabled=true;
  return {panel,current:()=>sequence===findingUI.priorityPreviewRequest && workspace===session.workspace?.data_directory && hash===location.hash && panel.isConnected!==false && $('#detail-dialog')?.open!==false};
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
  const ids=epssFindingIDs(finding),request=++findingUI.epssDetailRequest;
  if(!ids.length)return;
  const workspace=session.workspace?.data_directory||'',hash=location.hash;
  const current=()=>request===findingUI.epssDetailRequest&&workspace===(session.workspace?.data_directory||'')&&hash===location.hash&&$('#detail-dialog')?.open!==false&&$('#epss-finding');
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

export { calculatePriorityPreview, changePriorityExposure, cvssProvenanceHTML, epssPlaceholderHTML, loadEPSSForFinding, loadPriorityExposureOptions, priorityPreviewPlaceholderHTML, projectContextFieldsHTML, projectContextLabel, projectContextOptions, riskContextHTML };
