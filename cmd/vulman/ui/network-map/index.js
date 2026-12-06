import { cvssProvenanceHTML } from '../findings/risk.js';
import { infrastructureFindingCategory, infrastructurePriorityHTML, infrastructureRuleGuidanceHTML, infrastructureVerificationHTML } from '../infrastructure/findings.js';
import { clearNetworkMapFocus, focusNetworkMapResource, networkMapDetailRows, networkMapFocusContext, openNetworkMapChange, openNetworkMapLinkEndpoint, pageNetworkMapLink, renderNetworkMapChanges, renderNetworkMapGraph, showNetworkMapDialog } from './graph.js';
import { handleNetworkMapPathAction, networkMapActivePath } from './paths.js';
import { invoke } from '../shared/bridge.js';
import { $, $$, esc, icon, route } from '../shared/dom.js';
import { fmtDate, formatError, formatLocale, severityKey, t, validDate } from '../shared/i18n.js';
import { pollInfrastructure } from '../shared/lifecycle.js';
import { infrastructureUI, mapUI, session } from '../shared/state.js';
import { heading, pill, toast } from '../shared/view.js';

function networkMapTabs(project,active) {
 const tabs=[['','vulnerabilities','vulnerabilities'],['exposure','infraPublicExposure','globe'],['map','networkMapTitle','globe']];
 return `<nav class="tabs infra-inventory-tabs" aria-label="${esc(t('infrastructure'))}">${tabs.map(([path,label,glyph])=>`<a class="${active===path?'active':''}" ${active===path?'aria-current="page"':''} href="#infrastructure/${esc(project.id)}${path?'/'+path:''}">${icon(glyph)}<span>${esc(t(label))}</span></a>`).join('')}</nav>`;
}

function renderNetworkMapPage(project) {
 if(mapUI.cache?.project!==project.id){mapUI.cache=null;mapUI.request++;mapUI.focus=null;mapUI.tool='coverage';mapUI.pathState=null;mapUI.pathSequence++;mapUI.linkSelection=null;mapUI.security=null;mapUI.securityRequest++;mapUI.securityPending='';mapUI.securityError='';mapUI.securitySelection=null;mapUI.securityFilter={severity:'',findingsOnly:false};mapUI.changeFilter={search:'',status:'',type:''};mapUI.changePage=1;mapUI.filter={search:'',kind:'',evidence:'',grouped:true};mapUI.zoom=.85;}
 $('#main').innerHTML=heading(project.name,project.description,`<a class="button secondary" href="#infrastructure/${esc(project.id)}/edit">${icon('edit')}${esc(t('editProject'))}</a>`)+networkMapTabs(project,'map')+`<section class="panel network-map" id="network-map-panel"><div id="network-map-header"></div><div class="map-controls" hidden><div class="map-filters"><label><span>${esc(t('networkMapSearchLabel'))}</span><input type="search" id="map-search" maxlength="200" value="${esc(mapUI.filter.search)}" placeholder="${esc(t('networkMapSearch'))}"></label><label><span>${esc(t('networkMapResources'))}</span><select id="map-kind"><option value="">${esc(t('networkMapAllResources'))}</option>${['load_balancing','network','subnet','instance','cluster','namespace','workload','pod','service','database','cache','forwarding_rule','backend','proxy','url_map','router','address','endpoint'].map(kind=>`<option value="${kind}" ${mapUI.filter.kind===kind?'selected':''}>${esc(t('mapKind_'+kind))}</option>`).join('')}</select></label><label><span>${esc(t('networkMapEvidence'))}</span><select id="map-evidence"><option value="">${esc(t('networkMapAllLinks'))}</option>${['observed','configured','inferred'].map(kind=>`<option value="${kind}" ${mapUI.filter.evidence===kind?'selected':''}>${esc(t('mapEvidence_'+kind))}</option>`).join('')}</select></label></div><div class="map-toolbar"><label class="check-row infra-rule-toggle map-group-toggle"><span>${esc(t('networkMapGroup'))}</span><input type="checkbox" role="switch" id="map-grouped" ${mapUI.filter.grouped?'checked':''}></label><div class="button-group"><button type="button" class="button secondary small" data-action="infra-map-zoom-out" aria-label="${esc(t('networkMapZoomOut'))}">−</button><button type="button" class="button secondary small" data-action="infra-map-reset">${esc(t('networkMapReset'))}</button><button type="button" class="button secondary small" data-action="infra-map-zoom-in" aria-label="${esc(t('networkMapZoomIn'))}">+</button></div></div></div><div class="map-focus-bar" id="map-focus-bar" hidden></div><div id="network-map-content" aria-live="polite"></div><details class="map-tools-panel" id="map-tools-panel"><summary><span>${esc(t('mapToolsTitle'))}</span><span id="map-tools-active-label">${esc(t('mapCoverageTitle'))}</span>${icon('chevron')}</summary><div class="map-tools-body">${networkMapToolsButtonsHTML(false)}<section id="map-tool-coverage" aria-label="${esc(t('mapCoverageTitle'))}"><div id="map-coverage-details"></div></section><section id="map-tool-changes" aria-label="${esc(t('mapChangesTitle'))}" hidden><div id="map-changes"></div></section><section id="map-tool-security" aria-label="${esc(t('mapSecurityTitle'))}" hidden><div id="map-security" aria-live="polite"></div></section><section id="map-tool-paths" aria-label="${esc(t('mapPathTitle'))}" hidden><div id="map-paths"></div></section></div></details></section>`;
 $('#map-tools-panel').addEventListener('toggle',()=>updateNetworkMapTools());
 $('#map-search').addEventListener('input',event=>{mapUI.filter.search=event.target.value;clearTimeout(mapUI.timer);mapUI.timer=setTimeout(()=>renderNetworkMapGraph(),150);});
 for(const [selector,key] of [['#map-kind','kind'],['#map-evidence','evidence']])$(selector).addEventListener('change',event=>{mapUI.filter[key]=event.target.value;renderNetworkMapGraph();});
 $('#map-grouped').addEventListener('change',event=>{mapUI.filter.grouped=event.target.checked;renderNetworkMapGraph();});
 renderNetworkMapHeader(project);void loadNetworkMap(project);
}

function networkMapCoverageHTML(current) {
  if (current.status === 'not_checked') return '';
  const c = current.coverage, progress = current.progress || {};
  const number = value => Number(value || 0).toLocaleString(formatLocale());
  const mib = value => (Number(value || 0) / 1048576).toFixed(2) + ' MiB';
  const heading = `<span>${esc(t('mapCoverageTitle'))}</span>`;
  if (!c || c.version !== 1) return `<details class="map-detail-section map-coverage" id="map-coverage"><summary>${heading}<span class="map-coverage-stop">${esc(t('mapCoverageLegacyShort'))}</span>${icon('chevron')}</summary><div class="map-coverage-body"><p>${esc(t('mapCoverageLegacy'))}</p></div></details>`;

  const stateLabel = value => {
    if (value === 'pending') return t('mapCoveragePending');
    if (value === 'disabled') return t('mapCoverageDisabled');
    if (value === 'limit') return t('mapCoverageStateLimited');
    const key = ['complete','partial','running','interrupted','not_checked'].includes(value) ? 'infraInventoryStatus_' + value : 'infraInventoryReason_' + value;
    return t(key) === key ? t('mapCoverageUnavailable') : t(key);
  };
  const limits = c.limits || {};
  const budget = [['mapCoverageEvents',number(progress.records) + ' / ' + number(limits.events)],['mapCoverageDownload',mib(progress.bytes) + ' / ' + mib(limits.bytes)],['networkMapResources',number(progress.nodes) + ' / ' + number(limits.nodes)],['networkMapLinks',number(progress.edges) + ' / ' + number(limits.edges)],['mapCoveragePages',number(progress.pages) + ' / ' + number(limits.pages)],['mapCoverageTime',number(limits.minutes) + ' ' + t('mapCoverageMinutes')]];
  const sources = ['inventory','vpc_flow','firewall','http_lb','other'].filter(key => c.sources && Object.hasOwn(c.sources,key)).map(key => {
    const count = c.sources[key];
    return `<tr><th scope="row">${esc(t('mapCoverageSource_' + key))}${validDate(count.first) && validDate(count.last) ? `<small>${esc(fmtDate(count.first))} — ${esc(fmtDate(count.last))}</small>` : ''}</th><td>${number(count.read)}</td><td>${number(count.mapped)}</td><td>${number(count.skipped)}</td><td>${key === 'http_lb' ? number(count.unknown_backend) : '—'}</td></tr>`;
  }).join('');
  const skipKeys = ['inventory_type','inventory_identity','inventory_data','resource_type','invalid_payload','invalid_endpoint','unsupported_protocol','invalid_port','invalid_http_envelope','invalid_client_address','non_public_client','invalid_server_address','unspecified'];
  const skipped = skipKeys.filter(key => Number(c.skips?.[key]) > 0).map(key => `<div><dt>${esc(t('mapSkip_' + key))}</dt><dd>${number(c.skips[key])}</dd></div>`).join('');
  const stop = t('mapCoverageStop_' + c.stop);
  return `<details class="map-detail-section map-coverage" id="map-coverage"><summary>${heading}<span class="map-coverage-stop">${esc(stop)}</span>${icon('chevron')}</summary><div class="map-coverage-body">
    <p class="map-coverage-caption">${esc(t('mapCoverageLatest'))}${validDate(c.from) && validDate(c.to) ? ` ${esc(fmtDate(c.from))} — ${esc(fmtDate(c.to))}` : ''}</p>
    <div class="map-coverage-states"><span>${esc(t('mapCoverageInventory'))}: ${esc(stateLabel(current.inventory))}</span><span>${esc(t('mapCoverageLogs'))}: ${esc(stateLabel(current.logs))}</span></div>
    <dl class="map-coverage-budgets">${budget.map(([key,value]) => `<div><dt>${esc(t(key))}</dt><dd>${esc(value)}</dd></div>`).join('')}</dl>
    <div class="map-coverage-table" tabindex="0" role="region" aria-label="${esc(t('mapCoverageSources'))}"><table><thead><tr>${['mapCoverageSources','mapCoverageRead','mapCoverageMapped','mapCoverageSkipped','networkMapBackendUnknown'].map(key => `<th scope="col">${esc(t(key))}</th>`).join('')}</tr></thead><tbody>${sources}</tbody></table></div>
    ${skipped ? `<h3>${esc(t('mapCoverageSkipReasons'))}</h3><dl class="map-coverage-skips">${skipped}</dl>` : `<p class="map-coverage-caption">${esc(t('mapCoverageNoSkips'))}</p>`}
    <p class="map-coverage-caption">${esc(t('mapCoverageCountsHint'))}</p></div></details>`;
}

function networkMapCurrentSummary(project,summary) {
  const saved=project.network_map;
  return summary&&(!saved||Number(summary.revision||0)>Number(saved.revision||0))?summary:saved||summary||{status:'not_checked',progress:{}};
}

function networkMapNotices(current) {
  const notices=[],published=validDate(current.published_at);
  if(current.stale)notices.push(t('networkMapStale'));
  if(current.status==='interrupted')notices.push(t(published?'networkMapInterrupted':'networkMapInterruptedFirst'));
  if(current.status==='partial')notices.push(t('networkMapPartial'));
  if(current.logs==='permission_denied')notices.push(t('networkMapLogsUnavailable'));
  if(['unavailable','credentials','permission_denied','api_disabled'].includes(current.inventory))notices.push(t('networkMapInventoryUnavailable'));
  return notices;
}

function networkMapToolsButtonsHTML(showCounts=true) {
  return `<div class="map-tools-nav" role="group" aria-label="${esc(t('mapToolsTitle'))}">${[['coverage','mapCoverageTitle'],['changes','mapChangesTitle'],['security','mapSecurityTitle'],['paths','mapPathTitle']].map(([tool,key])=>`<button type="button" class="button secondary small" data-action="infra-map-tool" data-map-tool="${tool}" aria-expanded="false" aria-controls="map-tool-${tool}">${esc(t(key))}${tool==='security'&&showCounts?'<small id="map-tools-finding-count"></small>':''}</button>`).join('')}</div>`;
}

function updateNetworkMapTools() {
  const panel=$('#map-tools-panel');if(!panel)return;
  const keys={coverage:'mapCoverageTitle',changes:'mapChangesTitle',security:'mapSecurityTitle',paths:'mapPathTitle'};
  for(const tool of Object.keys(keys)){
    const section=$('#map-tool-'+tool);if(section)section.hidden=tool!==mapUI.tool;
    for(const picker of $$('details.scope-picker[open]',section))if(tool!==mapUI.tool)picker.open=false;
  }
  const label=$('#map-tools-active-label');if(label)label.textContent=t(keys[mapUI.tool]);
  for(const button of $$('[data-action="infra-map-tool"]')){
    button.setAttribute('aria-expanded',String(!!panel.open&&button.dataset.mapTool===mapUI.tool));
    if(button.dataset.mapTool==='security'){
      const filtered=!!mapUI.securityFilter.severity||mapUI.securityFilter.findingsOnly;
      button.classList.toggle('has-active-filter',filtered);
      button.title=filtered?[mapUI.securityFilter.severity?t(severityKey(mapUI.securityFilter.severity)):'',mapUI.securityFilter.findingsOnly?t('mapSecurityWithFindings'):''].filter(Boolean).join(' · '):'';
    }
  }
  if(panel.open){
    const inner=$({coverage:'#map-coverage',changes:'#map-change-panel',paths:'#map-path-panel'}[mapUI.tool]||'#map-tool-security');
    if(inner?.tagName==='DETAILS')inner.open=true;
  }
  const data=mapUI.cache?.view&&networkMapSecurityForView(mapUI.cache.view),count=$('#map-tools-finding-count');
  if(count){count.textContent=data?' '+Number(data.matched+data.unmatched).toLocaleString(formatLocale()):'';count.title=data?t('mapSecurityMatched')+': '+data.matched+' · '+t('mapSecurityUnmatched')+': '+data.unmatched:'';}
}

function toggleNetworkMapTool(tool) {
  if(!['coverage','changes','security','paths'].includes(tool)||route()[2]!=='map')return;
  const panel=$('#map-tools-panel');if(!panel)return;
  const close=panel.open&&mapUI.tool===tool;
  mapUI.tool=tool;panel.open=!close;updateNetworkMapTools();
  if(panel.open)panel.scrollIntoView({block:'nearest',behavior:'smooth'});
}

function networkMapLegendHTML() {
  return `<div class="map-legend">${['observed','configured','inferred'].map(kind=>`<span class="map-key ${kind}">${esc(t('mapEvidence_'+kind))}</span>`).join('')}<span class="map-legend-note">${esc(t('networkMapSampled'))}</span></div>`;
}

function networkMapHeaderHTML(project,summary) {
  const current=networkMapCurrentSummary(project,summary),progress=current.progress||{},published=validDate(current.published_at);
  const count=value=>Number(value||0).toLocaleString(formatLocale());
  const action=(name,key)=>`<button type="button" class="button secondary small" data-action="infra-map-${name}" data-id="${esc(project.id)}">${esc(t(key))}</button>`;
  const controls=current.status==='running'?action('cancel','cancel'):action('refresh','networkMapRefresh')+(current.can_resume?action('resume','networkMapResume'):'');
  const notices=networkMapNotices(current),period=validDate(current.from)&&validDate(current.to)?fmtDate(current.from)+' — '+fmtDate(current.to):'';
  const phase=['running','interrupted'].includes(current.status)?`<div class="map-progress" role="status"><span>${esc(t('mapPhase_'+progress.phase))}</span><span>${count(progress.records)} ${esc(t('networkMapRecords'))}</span><span>${esc((Number(progress.bytes||0)/1048576).toFixed(2)+' MiB')}</span></div>`:'';
  return `<div class="panel-head"><div class="exposure-panel-title"><h2>${esc(t('networkMapTitle'))}</h2>${pill(t('infraInventoryStatus_'+current.status),['partial','interrupted'].includes(current.status)?'review':'')}</div><div class="button-group">${controls}<button type="button" class="button scanner-more-info small" data-action="infra-map-info" aria-haspopup="dialog" aria-controls="network-map-dialog">${icon('info')}${esc(t('scannerMoreInfo'))}</button></div></div><div class="map-overview-bar"><div class="map-summary map-summary-compact"><div class="exposure-stats">${['networkMapResources','networkMapLinks'].map((key,index)=>`<span class="exposure-stat"><span>${esc(t(key))}</span><strong>${published?count(index?current.edges:current.nodes):'—'}</strong></span>`).join('')}</div>${notices.length?`<button type="button" class="map-attention" data-action="infra-map-tool" data-map-tool="coverage" aria-controls="map-tool-coverage" title="${esc(notices.join(' '))}">${icon('info')}${esc(t('mapToolsReview'))}</button><span class="map-status-announcement" role="status">${esc(notices.join(' '))}</span>`:''}<span class="exposure-timestamp" title="${esc(period)}">${published?esc(fmtDate(current.published_at)):esc(t('networkMapNotPublished'))}</span></div>${networkMapToolsButtonsHTML()}</div>${phase}`;
}

function renderNetworkMapHeader(project) {
  const current=networkMapCurrentSummary(project,mapUI.cache?.project===project.id?mapUI.cache.view.summary:null);
  const header=$('#network-map-header');if(header)header.innerHTML=networkMapHeaderHTML(project,current);
  const coverage=$('#map-coverage-details');
  if(coverage){const open=$('#map-coverage')?.open;coverage.innerHTML=networkMapNotices(current).map(notice=>`<p class="map-tool-notice">${esc(notice)}</p>`).join('')+(networkMapCoverageHTML(current)||`<p class="map-tool-notice">${esc(t('networkMapNotPublished'))}</p>`);if(open&&$('#map-coverage'))$('#map-coverage').open=true;}
  updateNetworkMapTools();
}

async function loadNetworkMap(project,force=false) {
 const workspace=session.workspace?.data_directory||session.workspace?.storage_paths?.database||'',hash=location.hash;
 if(!force&&mapUI.cache?.project===project.id&&mapUI.cache.view.summary.published_at===project.network_map?.published_at){mapUI.cache.view.summary=project.network_map;void loadNetworkMapSecurity(project);return;}
 const sequence=++mapUI.request;
 try {
  const view=await invoke('NetworkMap',project.id);
  if(sequence!==mapUI.request||hash!==location.hash||workspace!==(session.workspace?.data_directory||session.workspace?.storage_paths?.database||'')||route()[2]!=='map')return;
  if(view.schema!==1||!Array.isArray(view.nodes)||!Array.isArray(view.edges)||view.nodes.length>2000||view.edges.length>5000)throw new Error(t('error_infra_map_unavailable'));
  mapUI.cache={project:project.id,workspace,revision:view.summary.revision,view};
  renderNetworkMapHeader(project);renderNetworkMapGraph();void loadNetworkMapSecurity(project);
 }catch(error){if(sequence===mapUI.request&&hash===location.hash){const content=$('#network-map-content');if(content)content.innerHTML=`<p class="map-empty form-error" role="alert">${esc(formatError(error))}</p>`;}}
}

function networkMapSecurityForView(view) {
  const context = networkMapFocusContext();
  return context?.view===view && mapUI.security?.project===context.project && mapUI.security.workspace===context.workspace && mapUI.security.data.published_at===view.summary.published_at ? mapUI.security.data : null;
}

async function loadNetworkMapSecurity(project,force=false) {
  const context=networkMapFocusContext();
  if (!context || context.project!==project.id || !validDate(context.view.summary.published_at)) return;
  const published=context.view.summary.published_at, workspace=context.workspace;
  const key=JSON.stringify([workspace,project.id,published,project.network_map?.findings_revision||0,project.revision||0]);
  if (!force && (mapUI.security?.key===key || mapUI.securityPending===key)) return;
  const sequence=++mapUI.securityRequest;
  mapUI.securityPending=key;mapUI.securityError='';
  try {
    const data=await invoke('NetworkMapSecurity',project.id);
    const active=networkMapFocusContext();
    if (sequence!==mapUI.securityRequest || active?.project!==project.id || active.workspace!==workspace || active.view.summary.published_at!==published || session.changingDataDirectory) return;
    if(data.published_at && data.published_at!==published)return;
    if (data.schema!==1 || data.published_at!==published || !Array.isArray(data.findings) || data.findings.length>5000) throw new Error(t('error_infra_map_unavailable'));
    mapUI.security={key,project:project.id,workspace,data};
    renderNetworkMapGraph();
  } catch(error) {
    const active=networkMapFocusContext();
    if (sequence!==mapUI.securityRequest || active?.workspace!==workspace || active.project!==project.id || active.view.summary.published_at!==published) return;
    mapUI.security=null;mapUI.securityError=formatError(error);renderNetworkMapGraph();
  } finally {
    if (sequence===mapUI.securityRequest) mapUI.securityPending='';
  }
}

function networkMapSecurityLevel(entries) {
  const levels=['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'];
  return levels.find(level=>entries.some(entry=>(levels.includes(entry.finding.severity)?entry.finding.severity:'UNKNOWN')===level)) || 'UNKNOWN';
}

function renderNetworkMapSecurity(view) {
  const root=$('#map-security');if(!root)return;
  const data=networkMapSecurityForView(view);
  const hint=t('mapSecurityHint');
  if (!data) {
    root.innerHTML=`<div class="map-security-panel"><strong>${esc(t('mapSecurityTitle'))}</strong><p>${esc(t(mapUI.securityError?'mapSecurityUnavailable':validDate(view.summary.published_at)?'mapSecurityLoading':'mapSecurityNoMap'))}</p>${mapUI.securityError?`<button type="button" class="button secondary small" data-action="infra-map-security-retry">${esc(t('mapSecurityRetry'))}</button>`:''}</div>`;
    return;
  }
  const f=mapUI.securityFilter,paused=!!networkMapActivePath(view);
  root.innerHTML=`<div class="map-security-panel"><div class="map-security-heading"><strong>${esc(t('mapSecurityTitle'))}</strong><div class="map-security-counts"><span>${esc(t('mapSecurityMatched'))}: <b>${Number(data.matched||0)}</b></span><button type="button" class="text-link" data-action="infra-map-security-gaps">${esc(t('mapSecurityUnmatched'))}: <b>${Number(data.unmatched||0)}</b></button></div></div><p>${esc(hint)}</p><div class="map-security-filters"><label><span>${esc(t('severity'))}</span><select id="map-security-severity" ${paused?'disabled':''}><option value="">${esc(t('allSeverities'))}</option>${['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'].map(level=>`<option value="${level}" ${f.severity===level?'selected':''}>${esc(t(severityKey(level)))}</option>`).join('')}</select></label><label><span>${esc(t('networkMapResources'))}</span><select id="map-security-only" ${paused?'disabled':''}><option value="">${esc(t('networkMapAllResources'))}</option><option value="findings" ${f.findingsOnly?'selected':''}>${esc(t('mapSecurityWithFindings'))}</option></select></label></div></div>`;
  $('#map-security-severity').addEventListener('change',event=>{mapUI.securityFilter.severity=event.target.value;renderNetworkMapGraph();$('#map-security-severity').focus();});
  $('#map-security-only').addEventListener('change',event=>{mapUI.securityFilter.findingsOnly=event.target.value==='findings';renderNetworkMapGraph();$('#map-security-only').focus();});
}

function openNetworkMapSecurityList(members,mode='matched',page=1) {
  const view=networkMapFocusContext()?.view, data=view&&networkMapSecurityForView(view);
  if(!data)return;
  const selected=new Set(members||[]), severity=mapUI.securityFilter.severity;
  const entries=data.findings.filter(entry=>(mode==='gaps'?!entry.node:selected.has(entry.node))&&(!severity||entry.finding.severity===severity));
  const pages=Math.max(1,Math.ceil(entries.length/50));page=Math.max(1,Math.min(page,pages));
  mapUI.securitySelection={members,mode,page,revision:data.revision};
  const names=new Map(view.nodes.map(node=>[node.id,node.name]));
  const rows=entries.slice((page-1)*50,page*50).map(entry=>`<li><button type="button" class="map-security-finding text-link" data-action="infra-map-security-finding" data-map-finding="${esc(entry.finding.id)}" data-map-security-revision="${esc(data.revision)}">${esc(entry.finding.artifact?.advisory||t('infraRule_'+entry.finding.rule))}</button>${pill(t(severityKey(entry.finding.severity)),severityKey(entry.finding.severity))}<small>${esc(entry.node?names.get(entry.node):t('mapSecurityReason_'+entry.reason))}</small><small>${esc(fmtDate(entry.finding.last_seen))}</small></li>`).join('');
  showNetworkMapDialog(t(mode==='gaps'?'mapSecurityUnmatched':'mapSecurityTitle'),`<p class="map-dialog-note">${esc(t(mode==='gaps'?'mapSecurityGapHint':'mapSecurityAssociation'))}</p><p class="map-dialog-note">${esc(t('mapSecurityHistory'))}</p><ul class="map-security-list">${rows||`<li>${esc(t('mapSecurityEmpty'))}</li>`}</ul><div class="map-change-pagination"><span>${entries.length} · ${page} / ${pages}</span><div class="button-group"><button type="button" class="button secondary small" data-action="infra-map-security-prev" ${page===1?'disabled':''}>${esc(t('previousPage'))}</button><button type="button" class="button secondary small" data-action="infra-map-security-next" ${page===pages?'disabled':''}>${esc(t('nextPage'))}</button></div></div>`);
}

function pageNetworkMapSecurityList(offset) {
  const selection=mapUI.securitySelection, view=networkMapFocusContext()?.view;
  if(!selection||!view||networkMapSecurityForView(view)?.revision!==selection.revision)return;
  openNetworkMapSecurityList(selection.members,selection.mode,selection.page+offset);
}

function openNetworkMapSecurityFinding(target) {
  const view=networkMapFocusContext()?.view,data=view&&networkMapSecurityForView(view);
  if(!data || data.revision!==target.dataset.mapSecurityRevision)return;
  const entry=data.findings.find(item=>item.finding.id===target.dataset.mapFinding);if(!entry)return;
  const f=entry.finding, node=view.nodes.find(node=>node.id===entry.node);
  showNetworkMapDialog(f.artifact?.advisory||t('infraRule_'+f.rule),`<div class="detail-tags">${pill(t(severityKey(f.severity)),severityKey(f.severity))}${pill(t('infraCategory_'+infrastructureFindingCategory(f)))}</div><p class="map-dialog-note">${esc(node?t('mapSecurityAssociation'):t('mapSecurityReason_'+entry.reason))}</p>${node?networkMapDetailRows([['mapField_resource',node.resource]]):''}<p class="map-dialog-note">${esc(t('mapSecurityHistory'))}</p>${infrastructureVerificationHTML(f,true)}${infrastructureRuleGuidanceHTML(f)}${f.cvss?.length?cvssProvenanceHTML(f.cvss):''}${infrastructurePriorityHTML(f)}${networkMapDetailRows([['infraRisk',f.score],['mapSecurityConfidence',t('infraConfidence_'+f.confidence)],['infraLastSeen',fmtDate(f.last_seen)],['infraOccurrences',f.occurrences]])}${f.artifact?networkMapDetailRows([['infraImageDigest',f.artifact.digest],['mapSecurityPackage',f.artifact.package],['mapSecurityVersion',f.artifact.version]]):''}`);
}

function openNetworkMapInfo() {
  const sections = ['Inventory','Evidence','Coverage','Privacy','Recovery'].map((section, index) => `<details class="map-help-section" ${index === 0 ? 'open' : ''}><summary><span>${esc(t('networkMapHelp' + section + 'Title'))}</span>${icon('chevron')}</summary><div><p>${esc(t('networkMapHelp' + section))}</p>${section === 'Inventory' ? `<p>${esc(t('networkMapLoadBalancingHint'))}</p><a href="https://console.cloud.google.com/apis/library/cloudasset.googleapis.com" target="_blank" rel="noreferrer">${esc(t('networkMapAssetAPI'))} ↗</a>` : ''}</div></details>`).join('');
  showNetworkMapDialog(t('networkMapTitle'), sections);
}

async function handleNetworkMapAction(action,id,target) {
 if(action==='info'){openNetworkMapInfo();return;}
 if(action==='tool'){toggleNetworkMapTool(target.dataset.mapTool);return;}
 if(action.startsWith('path-')){handleNetworkMapPathAction(action.slice(5),target);return;}
 if(action==='link-prev'||action==='link-next'){if(!target.disabled)pageNetworkMapLink(action==='link-next'?1:-1);return;}
 if(action==='link-endpoint'){openNetworkMapLinkEndpoint(target.dataset.mapResource);return;}

 if(action==='security-retry'){const project=infrastructureUI.snapshot.projects.find(item=>item.id===mapUI.cache?.project);if(project)void loadNetworkMapSecurity(project,true);return;}
 if(action==='security-gaps'){openNetworkMapSecurityList(null,'gaps');return;}
 if(action==='security-list'){openNetworkMapSecurityList(target.dataset.mapMembers?.split(',')||[]);return;}
 if(action==='security-finding'){openNetworkMapSecurityFinding(target);return;}
 if(action==='security-prev'||action==='security-next'){pageNetworkMapSecurityList(action==='security-next'?1:-1);return;}

 if(action==='change'){openNetworkMapChange(target);return;}
 if(action==='changes-prev'||action==='changes-next'){
  const view=networkMapFocusContext()?.view;
  if(view&&!target.disabled){mapUI.changePage=Math.max(1,mapUI.changePage+(action==='changes-next'?1:-1));renderNetworkMapChanges(view);$('[data-action="infra-map-'+action+'"]')?.focus();}
  return;
 }
 if(action==='focus'){
  if(focusNetworkMapResource(target.dataset.mapResource,target.dataset.mapProject,target.dataset.mapPublished)){
   if($('#network-map-dialog').open)$('#network-map-dialog').close();
   renderNetworkMapGraph();
   $('[data-action="infra-map-unfocus"]')?.focus();
  }
  return;
 }
 if(action==='unfocus'){clearNetworkMapFocus();renderNetworkMapGraph();$('.map-canvas')?.focus();return;}
 if(action==='hop'){
  if(mapUI.focus && networkMapFocusContext() && ['1','2'].includes(target.dataset.hops)){mapUI.focus.hops=Number(target.dataset.hops);renderNetworkMapGraph();$('[data-action="infra-map-hop"][data-hops="'+mapUI.focus.hops+'"]')?.focus();}
  return;
 }
 if(action.startsWith('zoom-')||action==='reset'){
  mapUI.zoom=action==='reset'?.85:Math.max(.4,Math.min(2,mapUI.zoom+(action==='zoom-in'?.15:-.15)));renderNetworkMapGraph();return;
 }
 if(!['cancel','refresh','resume'].includes(action)||target.disabled)return;target.disabled=true;
 try {
  if(action==='cancel')await invoke('CancelNetworkMap',id);
  else await invoke('RefreshNetworkMap',id,action==='resume');
  mapUI.request++;mapUI.cache=null;await pollInfrastructure(true);
 }catch(error){toast(formatError(error),true);}finally{target.disabled=false;}
}

export { handleNetworkMapAction, loadNetworkMap, networkMapLegendHTML, networkMapSecurityForView, networkMapSecurityLevel, networkMapTabs, openNetworkMapSecurityList, renderNetworkMapHeader, renderNetworkMapPage, renderNetworkMapSecurity, updateNetworkMapTools };
