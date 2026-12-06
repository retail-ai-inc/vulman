import { networkMapLegendHTML, networkMapSecurityForView, networkMapSecurityLevel, openNetworkMapSecurityList, renderNetworkMapSecurity, updateNetworkMapTools } from './index.js';
import { networkMapActivePath, renderNetworkMapPaths } from './paths.js';
import { $, esc, icon, route } from '../shared/dom.js';
import { fmtDate, formatLocale, localize, severityKey, t, validDate } from '../shared/i18n.js';
import { mapUI, session } from '../shared/state.js';
import { pill, showDialog } from '../shared/view.js';

function networkMapWorkspace() {
  return session.workspace?.data_directory || session.workspace?.storage_paths?.database || '';
}

function networkMapFocusContext() {
  const cache = mapUI.cache;
  return cache && route()[0] === 'infrastructure' && route()[2] === 'map' && route()[1] === cache.project && cache.workspace === networkMapWorkspace() ? cache : null;
}

function focusNetworkMapResource(resource, project, published) {
  const cache = networkMapFocusContext();
  if (!cache || cache.project !== project || cache.view.summary.published_at !== published || !cache.view.nodes.some(node => node.id === resource)) return false;
  if(mapUI.pathState)mapUI.pathState.selected=-1;
  const before = mapUI.focus?.before || {...mapUI.filter};
  mapUI.focus = {node:resource, hops:1, project, workspace:cache.workspace, before};
  mapUI.filter = {...mapUI.filter, search:'', kind:''};
  return true;
}

function clearNetworkMapFocus() {
  if (mapUI.focus) mapUI.filter = {...mapUI.focus.before};
  mapUI.focus = null;
}

function networkMapLoadBalancingKind(kind) {
  return ['forwarding_rule','backend','proxy','url_map'].includes(kind);
}

function networkMapMatchesResource(node, filter) {
  const kindMatches = !filter.kind || node.kind===filter.kind || filter.kind==='load_balancing' && networkMapLoadBalancingKind(node.kind);
  const query = filter.search.trim().toLocaleLowerCase();
  const labels = [node.name,node.ip,node.scope,node.namespace,node.cluster,node.resource,node.kind,t('mapKind_'+node.kind)];
  if(networkMapLoadBalancingKind(node.kind))labels.push(t('mapKind_load_balancing'),'load balancer','load balancing');
  return kindMatches && (!query || labels.some(value=>String(value||'').toLocaleLowerCase().includes(query)));
}

function networkMapNeighborhood(view, filter, focus, securityMatch=()=>true) {
  const matches = node => networkMapMatchesResource(node,filter);
  const eligible = new Set(view.nodes.filter(node => node.id === focus.node || matches(node) && securityMatch(node)).map(node => node.id));
  const adjacency = new Map();
  const edges = view.edges.filter(edge => (!filter.evidence || edge.kind === filter.evidence) && eligible.has(edge.from) && eligible.has(edge.to));
  for (const edge of edges) {
    if (!adjacency.has(edge.from)) adjacency.set(edge.from,new Set());
    if (!adjacency.has(edge.to)) adjacency.set(edge.to,new Set());
    adjacency.get(edge.from).add(edge.to); adjacency.get(edge.to).add(edge.from);
  }
  const distance = new Map([[focus.node,0]]), queue = [focus.node], hops = focus.hops === 2 ? 2 : 1;
  for (let index=0; index<queue.length; index++) {
    const node = queue[index], depth = distance.get(node);
    if (depth >= hops) continue;
    for (const neighbor of adjacency.get(node) || []) if (!distance.has(neighbor)) { distance.set(neighbor,depth+1); queue.push(neighbor); }
  }
  return {distance,edges:edges.filter(edge => distance.has(edge.from) && distance.has(edge.to))};
}

function networkMapDisplay(view, filter=mapUI.filter, focus=mapUI.focus, security=networkMapSecurityForView(view)) {
  const findings = new Map();
  for (const entry of security?.findings || []) if (entry.node && (!mapUI.securityFilter.severity || entry.finding.severity===mapUI.securityFilter.severity)) {
    if (!findings.has(entry.node)) findings.set(entry.node,[]);
    findings.get(entry.node).push(entry);
  }
  const securityActive = !!security && (mapUI.securityFilter.findingsOnly || !!mapUI.securityFilter.severity);
  const securityMatch = node => !securityActive || findings.has(node.id);
  const all = new Map(view.nodes.map(node => [node.id,node]));
  const path = networkMapActivePath(view);
  const active = !path && focus && all.has(focus.node) ? focus : null;
  let included, edges, distance = new Map();
  if (path) {
    included=new Set(path.nodes);const ids=new Set(path.steps.flatMap(step=>step.members));edges=view.edges.filter(edge=>ids.has(edge.id));
  } else if (active) {
    const neighborhood = networkMapNeighborhood(view,filter,active,securityMatch);
    distance = neighborhood.distance; included = new Set(distance.keys()); edges = neighborhood.edges;
  } else {
    const matches = node => networkMapMatchesResource(node,filter);
    const selected = new Set(view.nodes.filter(node=>matches(node)&&securityMatch(node)).map(node => node.id));
    edges = view.edges.filter(edge => (!filter.evidence || edge.kind === filter.evidence) && (securityActive ? selected.has(edge.from) && selected.has(edge.to) : selected.has(edge.from) || selected.has(edge.to)));
    included = new Set(selected); for (const edge of edges) { included.add(edge.from); included.add(edge.to); }
  }
  const groups = new Map(), membership = new Map();
  const changes = new Map((view.changes?.status==='compared'?view.changes.nodes||[]:[]).filter(change=>change.after).map(change=>[change.id,change.status]));
  const grouped = filter.grouped && !active && !path;
  for (const node of view.nodes) {
    if (!included.has(node.id)) continue;
    const scope = [node.cluster || node.scope || '',node.namespace || ''].join(' · ');
    const id = grouped ? JSON.stringify([node.kind,scope]) : node.id;
    if (!groups.has(id)) groups.set(id,{...node,id,count:0,members:[],internal:0,label:grouped?t('mapKind_'+node.kind):node.name,focused:active?.node===node.id,distance:distance.get(node.id)});
    const group = groups.get(id);
    group.path=!!path;
    group.security ||= [];group.security.push(...(findings.get(node.id)||[]));
    const change = changes.get(node.id);
    if (change && (change==='changed' || !group.change)) group.change=change;
    group.count++; group.members.push(node.id); membership.set(node.id,id);
  }
  for (const node of groups.values()) if (node.count === 1) node.label = node.name;
  // Keep frontends ahead of their many backend and neighboring resources in
  // the bounded load-balancing view. No resource identities are combined.
  const rank = node => filter.kind==='load_balancing' ? ({forwarding_rule:0,proxy:1,url_map:2,backend:3}[node.kind]??4) : 0;
  const nodes = [...groups.values()].sort((a,b) => (active ? a.distance-b.distance : 0) || rank(a)-rank(b) || a.kind.localeCompare(b.kind) || a.label.localeCompare(b.label) || a.id.localeCompare(b.id));
  const visible = nodes.slice(0,80), visibleIDs = new Set(visible.map(node => node.id));
  const aggregated = new Map();
  for (const edge of edges) {
    const from = membership.get(edge.from), to = membership.get(edge.to);
    if (from === to) { const group=groups.get(from); if(group)group.internal++; continue; }
    if (!visibleIDs.has(from) || !visibleIDs.has(to)) continue;
    const key = JSON.stringify([from,to,edge.kind,edge.protocol,edge.port,edge.relation]);
    if (!aggregated.has(key)) aggregated.set(key,{...edge,from,to,records:0,bytes:0,links:0,members:[],bytes_known:true,first_seen:'',last_seen:''});
    const group = aggregated.get(key);
    group.members.push(edge.id);group.records+=Number(edge.records||0);group.bytes+=Number(edge.bytes||0);group.links++;
    group.bytes_known=group.bytes_known&&edge.bytes_known===true;
    if (Number.isFinite(Date.parse(edge.first_seen)) && (!group.first_seen || Date.parse(edge.first_seen)<Date.parse(group.first_seen))) group.first_seen=edge.first_seen;
    if (Number.isFinite(Date.parse(edge.last_seen)) && (!group.last_seen || Date.parse(edge.last_seen)>Date.parse(group.last_seen))) group.last_seen=edge.last_seen;
  }
  edges = [...aggregated.values()];
  if (path) edges.forEach(edge=>{edge.path=true;});
  if (active) edges.sort((a,b) => Number(b.from===active.node||b.to===active.node)-Number(a.from===active.node||a.to===active.node));
  return {nodes:visible,edges:edges.slice(0,180),truncated:nodes.length>80||edges.length>180,all,focus:active,path,neighborCount:active?Math.max(0,nodes.length-1):0};
}

function renderNetworkMapFocus(view, display) {
  const bar = $('#map-focus-bar'), toggle = $('#map-grouped');
  if (toggle) { toggle.disabled=!!display.focus||!!display.path; toggle.checked=display.focus||display.path?false:mapUI.filter.grouped; }
  for (const [selector,key] of [['#map-search','search'],['#map-kind','kind'],['#map-evidence','evidence']]) if ($(selector)) {$(selector).value=mapUI.filter[key];$(selector).disabled=!!display.path;}
  if (!bar) return;
  if(display.path){
    bar.hidden=false;
    bar.innerHTML=`<div class="map-focus-heading"><strong>${esc(t('mapToolsPathActive'))}</strong><button type="button" class="button secondary small" data-action="infra-map-path-exit">${esc(t('mapPathExit'))}</button></div>`;
    return;
  }
  bar.hidden = !display.focus;
  if (!display.focus) { bar.innerHTML=''; return; }
  const node = display.all.get(display.focus.node);
  bar.innerHTML = `<div class="map-focus-heading"><div class="map-focus-title"><span>${esc(t('mapFocusTitle'))}</span><strong>${esc(node.name)}</strong></div><div class="button-group"><div class="map-hop-controls" role="group" aria-label="${esc(t('mapFocusDistance'))}">${[1,2].map(hops => `<button type="button" class="button secondary small ${display.focus.hops===hops?'is-active':''}" data-action="infra-map-hop" data-hops="${hops}" aria-pressed="${display.focus.hops===hops}">${esc(t('mapFocusHop'+hops))}</button>`).join('')}</div><button type="button" class="button secondary small" data-action="infra-map-unfocus">${esc(t('mapFocusBack'))}</button></div></div><p>${esc(t('mapFocusCount').replace('{count}',Number(display.neighborCount).toLocaleString(formatLocale())))}</p><p>${esc(t('mapFocusHint'))}</p>`;
}

function networkMapChangeEntries(view) {
  if (view.changes?.version !== 1 || view.changes.status !== 'compared') return [];
  return [...(view.changes.nodes || []).map(change => ({...change,type:'node'})),...(view.changes.edges || []).map(change => ({...change,type:'edge'}))];
}

function networkMapChangeNames(view) {
  const names = new Map(view.nodes.map(node => [node.id,node.name]));
  for (const change of view.changes?.nodes || []) if (!names.has(change.id)) names.set(change.id,(change.before || change.after).name);
  return names;
}

function networkMapChangeName(entry, view, names) {
  const item = entry.after || entry.before;
  if (entry.type === 'node') return item.name;
  names ||= networkMapChangeNames(view);
  return `${names.get(item.from) || item.from} → ${names.get(item.to) || item.to}`;
}

function networkMapComparisonCoverageHTML(changes) {
  const snapshots = [['mapChangesBefore',changes.previous],['mapChangesAfter',changes.current]].map(([label,snapshot]) => {
    const coverage = snapshot.coverage;
    const period = validDate(snapshot.from) && validDate(snapshot.to) ? `${fmtDate(snapshot.from)} — ${fmtDate(snapshot.to)}` : t('mapCoverageUnavailable');
    const status = value => t(value==='complete'?'complete':value==='disabled'?'mapCoverageDisabled':'mapChangesLimited');
    const sources = Object.entries(coverage?.sources || {}).map(([source,count]) => `<li><span>${esc(t('mapCoverageSource_'+source))}</span><span>${esc(t('mapCoverageRead'))}: ${Number(count.read||0)} · ${esc(t('mapCoverageSkipped'))}: ${Number(count.skipped||0)}</span></li>`).join('');
    return `<section class="map-change-snapshot"><h3>${esc(t(label))}</h3><p>${esc(period)}</p><p>${esc(t('mapCoverageInventory'))}: ${esc(status(snapshot.inventory))}<br>${esc(t('mapCoverageLogs'))}: ${esc(status(snapshot.logs))}</p>${coverage?`<p>${esc(t('mapCoverageStop_'+coverage.stop))}</p><ul class="map-comparison-sources">${sources}</ul>`:''}</section>`;
  }).join('');
  return `<details class="map-comparison-coverage"><summary>${esc(t('mapChangesCoverageDetails'))}</summary><div class="map-change-snapshots">${snapshots}</div></details>`;
}

function renderNetworkMapChanges(view) {
  const root = $('#map-changes');
  if (!root) return;
  const open = $('#map-change-panel')?.open, c = view.changes;
  const heading = `<span>${esc(t('mapChangesTitle'))}</span>`;
  if (!c || c.version !== 1 || c.status !== 'compared') {
    const message = c?.status === 'settings_changed' ? 'mapChangesSettings' : 'mapChangesBaseline';
    root.innerHTML = `<details class="map-detail-section map-changes" id="map-change-panel" ${open?'open':''}><summary>${heading}<span class="map-coverage-stop">${esc(t('mapChangesBaselineShort'))}</span>${icon('chevron')}</summary><p class="map-changes-note">${esc(t(message))}</p></details>`;
    return;
  }
  const entries = networkMapChangeEntries(view), f = mapUI.changeFilter, names = networkMapChangeNames(view);
  const query = f.search.trim().toLocaleLowerCase();
  const filtered = entries.filter(entry => (!f.status || entry.status === f.status) && (!f.type || entry.type === f.type) && (!query || [networkMapChangeName(entry,view,names),...[entry.before,entry.after].flatMap(item=>item?[item.name,item.resource,item.ip,item.scope,item.protocol,item.port]:[])].some(value=>String(value??'').toLocaleLowerCase().includes(query))));
  const pages = Math.max(1,Math.ceil(filtered.length/50));
  mapUI.changePage = Math.min(mapUI.changePage,pages);
  const rows = filtered.slice((mapUI.changePage-1)*50,mapUI.changePage*50).map(entry => `<tr><td><button type="button" class="map-change-detail text-link" data-action="infra-map-change" data-map-resource="${esc(entry.id)}" data-map-kind="${entry.type}" data-map-published="${esc(c.current.published_at)}">${esc(networkMapChangeName(entry,view,names))}</button><small>${esc(entry.type==='node'?t('mapKind_'+(entry.after||entry.before).kind):t('networkMapLinks')+' · '+t('mapEvidence_'+(entry.after||entry.before).kind)+' · '+((entry.after||entry.before).protocol||'').toUpperCase()+((entry.after||entry.before).port?' : '+(entry.after||entry.before).port:''))}</small></td><td>${pill(t('mapChange_'+entry.status),entry.status==='changed'?'review':'')}</td><td>${esc(t(entry.comparable?'mapChangesComparable':'mapChangesLimited'))}</td></tr>`).join('');
  root.innerHTML = `<details class="map-detail-section map-changes" id="map-change-panel" ${open?'open':''}><summary>${heading}<span class="map-coverage-stop">${esc(String(entries.length))}</span>${icon('chevron')}</summary><div class="map-changes-body"><p class="map-changes-period">${esc(fmtDate(c.previous.published_at))} → ${esc(fmtDate(c.current.published_at))}</p><div class="map-changes-counts">${['first_observed','changed','not_observed'].map(status => `<span>${esc(t('mapChange_'+status))}<strong>${entries.filter(entry=>entry.status===status).length}</strong></span>`).join('')}</div><div class="map-coverage-states"><span>${esc(t('mapCoverageInventory'))}: ${esc(t(c.inventory_comparable?'mapChangesComparable':'mapChangesLimited'))}</span><span>${esc(t('mapCoverageLogs'))}: ${esc(t(c.logs_comparable?'mapChangesComparable':'mapChangesLimited'))}</span></div><p class="map-changes-note">${esc(t('mapChangesCaution'))}</p>${networkMapComparisonCoverageHTML(c)}<div class="map-change-filters"><label><span>${esc(t('mapChangesSearch'))}</span><input id="map-change-search" type="search" maxlength="200" value="${esc(f.search)}"></label><label><span>${esc(t('mapChangesStatus'))}</span><select id="map-change-status"><option value="">${esc(t('mapChangesAll'))}</option>${['first_observed','changed','not_observed'].map(status=>`<option value="${status}" ${f.status===status?'selected':''}>${esc(t('mapChange_'+status))}</option>`).join('')}</select></label><label><span>${esc(t('mapChangesType'))}</span><select id="map-change-type"><option value="">${esc(t('mapChangesAll'))}</option>${['node','edge'].map(type=>`<option value="${type}" ${f.type===type?'selected':''}>${esc(t(type==='node'?'networkMapResources':'networkMapLinks'))}</option>`).join('')}</select></label></div><div class="map-change-table" tabindex="0" role="region" aria-label="${esc(t('mapChangesTitle'))}"><table><thead><tr>${['mapChangesItem','mapChangesStatus','mapChangesCoverage'].map(key=>`<th scope="col">${esc(t(key))}</th>`).join('')}</tr></thead><tbody>${rows || `<tr><td colspan="3">${esc(t('mapChangesEmpty'))}</td></tr>`}</tbody></table></div><div class="map-change-pagination"><span>${esc(String(filtered.length))} · ${mapUI.changePage} / ${pages}</span><div class="button-group"><button type="button" class="button secondary small" data-action="infra-map-changes-prev" ${mapUI.changePage===1?'disabled':''}>${esc(t('previousPage'))}</button><button type="button" class="button secondary small" data-action="infra-map-changes-next" ${mapUI.changePage===pages?'disabled':''}>${esc(t('nextPage'))}</button></div></div></div></details>`;
  $('#map-change-search').addEventListener('input',event => {
    mapUI.changeFilter.search = event.target.value;
    clearTimeout(mapUI.changesTimer);
    mapUI.changesTimer = setTimeout(() => {
      if (networkMapFocusContext()?.view !== view) return;
      const start = event.target.selectionStart, end = event.target.selectionEnd;
      mapUI.changePage=1;renderNetworkMapChanges(view);
      $('#map-change-search').focus();$('#map-change-search').setSelectionRange(start,end);
    },150);
  });
  for (const key of ['status','type']) $('#map-change-'+key).addEventListener('change',event => {mapUI.changeFilter[key]=event.target.value;mapUI.changePage=1;renderNetworkMapChanges(view);$('#map-change-'+key).focus();});
}

function openNetworkMapChange(target) {
  const view = networkMapFocusContext()?.view;
  if (!view || view.changes?.current?.published_at !== target.dataset.mapPublished) return;
  const entry = networkMapChangeEntries(view).find(change=>change.id===target.dataset.mapResource && change.type===target.dataset.mapKind);
  if (!entry) return;
  const detail = (item,side) => {
    if (!item) return `<section class="map-change-snapshot"><h3>${esc(t(side))}</h3><p>${esc(t('mapChangesAbsent'))}</p></section>`;
    const fields = entry.type==='node' ? [['name','mapField_name'],['resource','mapField_resource'],['scope','mapField_scope'],['ip','mapField_ip'],['public','mapField_public'],['cluster','mapField_cluster'],['namespace','mapField_namespace'],['source','mapField_source']] : [['from','mapField_from'],['to','mapField_to'],['kind','mapField_kind'],['relation','mapField_relation'],['source','mapField_source'],['protocol','mapField_protocol'],['port','mapField_port'],['role','mapField_role'],['decision','mapField_decision']];
    const value = key => {
      const raw = item[key];
      if (typeof raw==='boolean') return t(raw?'mapChangesYes':'mapChangesNo');
      if (['from','to'].includes(key)) {
        const change = view.changes.nodes?.find(change=>change.id===raw);
        const name = side==='mapChangesBefore' ? change?.before?.name : change?.after?.name;
        return name || view.nodes.find(node=>node.id===raw)?.name || raw;
      }
      const prefix = {kind:'mapEvidence_',relation:'mapRelation_',source:'mapSource_',role:'mapRole_',decision:'mapDecision_'}[key];
      if (key==='source' && ['inventory','vpc_flow','firewall','http_lb'].includes(raw) && entry.type==='edge') return t('mapCoverageSource_'+raw);
      return prefix && raw ? t(prefix+raw) : raw;
    };
    return `<section class="map-change-snapshot"><h3>${esc(t(side))}</h3>${networkMapDetailRows(fields.map(([key,label])=>[label,value(key)]))}</section>`;
  };
  const action = entry.type==='node' && entry.after ? `<button type="button" class="button secondary small map-focus-resource" data-action="infra-map-focus" data-map-resource="${esc(entry.id)}" data-map-project="${esc(mapUI.cache.project)}" data-map-published="${esc(view.summary.published_at)}">${icon('eye')}${esc(t('mapFocusAction'))}</button>` : '';
  const period = `${fmtDate(view.changes.previous.published_at)} → ${fmtDate(view.changes.current.published_at)}`;
  showNetworkMapDialog(networkMapChangeName(entry,view),`<div class="detail-tags">${pill(t('mapChange_'+entry.status))}${pill(t(entry.comparable?'mapChangesComparable':'mapChangesLimited'),entry.comparable?'':'review')}</div><p class="map-dialog-note">${esc(period)}</p><p class="map-dialog-note">${esc(t('mapChangesCaution'))}</p>${entry.fields?.length?`<p class="map-dialog-note">${esc(t('mapChangesFields'))}: ${entry.fields.map(field=>esc(t('mapField_'+field))).join(' · ')}</p>`:''}<div class="map-change-snapshots">${detail(entry.before,'mapChangesBefore')}${detail(entry.after,'mapChangesAfter')}</div>${action}`);
}

function networkMapSameLink(edge,ids) {
  const members=edge.members||[edge.id];
  return members.length===ids.length && members.every((id,index)=>id===ids[index]);
}

function clearNetworkMapLinkSelection() {
  mapUI.linkSelection=null;
  for(const link of document.querySelectorAll('[data-map-link]'))link.classList.remove('is-selected');
}

function networkMapLinkContext() {
  const context=networkMapFocusContext(), selection=mapUI.linkSelection;
  return context && selection && context.view===selection.view && context.project===selection.project && context.workspace===selection.workspace && context.view.summary.published_at===selection.published ? selection : null;
}

function networkMapLinkTime(value) {
  return Number.isFinite(Date.parse(value)) ? fmtDate(value) : '—';
}

function networkMapLinkItemHTML(edge,byID,open=false,endpoints=false) {
  const from=byID.get(edge.from),to=byID.get(edge.to);
  const protocol=edge.protocol?edge.protocol.toUpperCase()+(edge.port?' : '+Number(edge.port):''):'—';
  const source=['inventory','vpc_flow','firewall','http_lb'].includes(edge.source)?t('mapCoverageSource_'+edge.source):t('mapCoverageUnavailable');
  const decision=['observed','dropped','allowed','denied','unknown'].includes(edge.decision)?t('mapDecision_'+edge.decision):t('mapDecision_unknown');
  const role=['request','reply','unknown'].includes(edge.role)?t('mapRole_'+edge.role):t('mapRole_unknown');
  const buttons=endpoints?`<div class="map-link-endpoint-actions">${[['mapField_from',from],['mapField_to',to]].filter(([,node])=>node).map(([key,node])=>`<button type="button" class="button secondary small" data-action="infra-map-link-endpoint" data-map-resource="${esc(node.id)}" aria-label="${esc(t('mapLinkEndpoint')+' · '+t(key)+' · '+node.name)}"><span>${esc(t(key))}</span><strong>${esc(node.name)}</strong></button>`).join('')}</div>`:'';
  const rows=[['mapLinkFromIdentity',from?.resource||from?.ip||edge.from],['mapLinkToIdentity',to?.resource||to?.ip||edge.to],['networkMapEvidence',t('mapEvidence_'+edge.kind)],['mapLinkRelation',t('mapRelation_'+edge.relation)],['mapField_source',source],['mapField_protocol',protocol],['networkMapBackend',edge.relation==='http_frontend'?t('networkMapBackendUnknown'):''],['networkMapInitiation',role],['networkMapDecision',decision],['networkMapRecords',Number(edge.records||0).toLocaleString(formatLocale())],['networkMapReportedBytes',edge.bytes_known===true?(Number(edge.bytes||0)/1048576).toFixed(2)+' MiB':t('mapLinkBytesUnknown')],['mapLinkEvidenceTimes',networkMapLinkTime(edge.first_seen)+' — '+networkMapLinkTime(edge.last_seen)]];
  return `<details class="map-detail-item map-link-item" ${open?'open':''}><summary><span class="map-detail-name">${esc(from?.name||edge.from)} → ${esc(to?.name||edge.to)}</span><span class="map-detail-meta">${esc(t('mapEvidence_'+edge.kind))} · ${esc(t('mapRelation_'+edge.relation))}${edge.protocol?' · '+esc(protocol):''} · ${Number(edge.records||0).toLocaleString(formatLocale())} ${esc(t('networkMapRecords'))}</span></summary>${buttons}${networkMapDetailRows(rows)}</details>`;
}

function openNetworkMapLink(link,view,display,title='') {
  const context=networkMapFocusContext();
  if (!link || context?.view!==view) return;
  const ids=(link.members||[link.id]).filter(id=>typeof id==='string'), selected=new Set(ids);
  const edges=view.edges.filter(edge=>selected.has(edge.id));
  if (!edges.length || edges.length!==selected.size) return;
  const names=new Map(display.nodes.map(node=>[node.id,node.label]));
  mapUI.linkSelection={view,ids,project:context.project,workspace:context.workspace,published:view.summary.published_at,page:1,title:title||`${names.get(link.from)||t('mapField_from')} → ${names.get(link.to)||t('mapField_to')}`};
  const index=(display.edges||networkMapDisplay(view).edges).findIndex(edge=>networkMapSameLink(edge,ids));
  for(const line of document.querySelectorAll('[data-map-link]'))line.classList.toggle('is-selected',Number(line.dataset.mapLink)===index);
  renderNetworkMapLink();
}

function renderNetworkMapLink() {
  const selection=networkMapLinkContext();if(!selection)return;
  const ids=new Set(selection.ids), view=selection.view, byID=new Map(view.nodes.map(node=>[node.id,node]));
  const edges=view.edges.filter(edge=>ids.has(edge.id));
  const pages=Math.max(1,Math.ceil(edges.length/50));selection.page=Math.max(1,Math.min(selection.page,pages));
  const body=edges.slice((selection.page-1)*50,selection.page*50).map(edge=>networkMapLinkItemHTML(edge,byID,edges.length===1,true)).join('');
  showNetworkMapDialog(selection.title,`<div class="detail-tags">${pill(t('mapLinkDetails'))}${pill(edges.length.toLocaleString(formatLocale())+' '+t('networkMapLinks'))}</div><p class="map-dialog-note">${esc(t('mapLinkHint'))}</p><p class="map-dialog-note">${esc(t('mapLinkPublishedAt'))}: ${esc(networkMapLinkTime(selection.published))}</p><div class="map-detail-section map-link-evidence">${body}</div>${pages>1?`<div class="map-change-pagination"><span>${selection.page} / ${pages}</span><div class="button-group"><button type="button" class="button secondary small" data-action="infra-map-link-prev" ${selection.page===1?'disabled':''}>${esc(t('previousPage'))}</button><button type="button" class="button secondary small" data-action="infra-map-link-next" ${selection.page===pages?'disabled':''}>${esc(t('nextPage'))}</button></div></div>`:''}`,true);
}

function pageNetworkMapLink(offset) {
  const selection=networkMapLinkContext();if(!selection)return;
  selection.page+=offset;renderNetworkMapLink();
  $(`[data-action="infra-map-link-${offset>0?'next':'prev'}"]`)?.focus();
}

function openNetworkMapLinkEndpoint(id) {
  const selection=networkMapLinkContext();if(!selection)return;
  const edges=selection.view.edges.filter(edge=>selection.ids.includes(edge.id));
  if (!edges.some(edge=>edge.from===id||edge.to===id)) return;
  const node=selection.view.nodes.find(node=>node.id===id);
  if(node)openNetworkMapNode(node,selection.view);
}

function networkMapSVG(display) {
 const columns=[[],[],[],[],[]];
 const column=node=>['network','subnet'].includes(node.kind)?0:['router','forwarding_rule','backend','proxy','url_map'].includes(node.kind)?1:['cluster','namespace','workload','pod','service','instance'].includes(node.kind)?2:['database','cache'].includes(node.kind)?3:node.public?4:3;
 display.nodes.forEach(node=>columns[column(node)].push(node));
 const height=Math.max(460,...columns.map(nodes=>nodes.length*90+48)),positions=new Map();
 columns.forEach((nodes,c)=>nodes.forEach((node,r)=>positions.set(node.id,{x:20+c*234,y:28+r*90})));
 const names=new Map(display.nodes.map(node=>[node.id,node.label]));
 const lines=display.edges.map((edge,index)=>{
  const a=positions.get(edge.from),b=positions.get(edge.to);if(!a||!b)return '';
  const forward=b.x>a.x,x1=a.x+(forward?190:0),x2=b.x+(forward?0:190),y1=a.y+30,y2=b.y+30;
  const same=a.x===b.x;
  const start=same?a.x+190:x1,end=same?b.x+190:x2;
  const bend=same?22:Math.max(50,Math.abs(x2-x1)/2),c1=same?start+bend:x1+(forward?bend:-bend),c2=same?end+bend:x2+(forward?-bend:bend);
  const label=edge.relation==='http_frontend'?t('mapFrontendShort'):edge.protocol?edge.protocol.toUpperCase()+(edge.port?' : '+edge.port:''):t('mapRelation_'+edge.relation);
  const path=`M ${start} ${y1} C ${c1} ${y1} ${c2} ${y2} ${end} ${y2}`;
  const description=`${names.get(edge.from)} → ${names.get(edge.to)} · ${t('mapEvidence_'+edge.kind)} · ${label} · ${edge.links||1} ${t('networkMapLinks')}`;
  const selected=mapUI.linkSelection && mapUI.linkSelection.view===mapUI.cache?.view && networkMapSameLink(edge,mapUI.linkSelection.ids);
  return `<g class="map-link ${esc(edge.kind)}${selected?' is-selected':''}${edge.path?' is-path':''}" role="button" tabindex="0" aria-haspopup="dialog" aria-controls="network-map-dialog" aria-label="${esc(t('mapLinkOpen')+' · '+description)}" data-map-link="${index}"><title>${esc(description)}</title><path class="map-link-hit" d="${path}" vector-effect="non-scaling-stroke"/><path class="map-link-line" d="${path}" marker-end="url(#map-arrow-${esc(edge.kind)})"/><text x="${same?start+24:(x1+x2)/2}" y="${(y1+y2)/2-6}" text-anchor="middle">${esc(label)}</text></g>`;

 }).join('');
 const cards=display.nodes.map((node,index)=>{
  const pos=positions.get(node.id),label=node.label.length>23?node.label.slice(0,21)+'…':node.label;
  const subtitle=node.count>1?`${node.count} ${t('networkMapResources')}`:t('mapKind_'+node.kind);
  const entries=node.security||[],level=networkMapSecurityLevel(entries);
  const badgeLabel=t('mapSecurityBadge').replace('{count}',entries.length).replace('{severity}',t(severityKey(level)));
  return `<g transform="translate(${pos.x},${pos.y})"><g class="map-node ${esc(node.kind)}${node.focused?' is-focus':''}" role="button" tabindex="0" aria-haspopup="dialog" aria-controls="network-map-dialog" data-map-node="${index}" aria-label="${esc(node.label+' · '+subtitle+(node.change?' · '+t('mapChange_'+node.change):''))}"><title>${esc(node.label+' · '+(node.namespace||node.scope||node.resource||''))}</title><rect width="190" height="64" rx="10"/><circle cx="16" cy="19" r="4"/>${node.change?`<g class="map-node-change"><title>${esc(t('mapChange_'+node.change))}</title><text x="176" y="20" text-anchor="middle">${node.change==='changed'?'~':'+'}</text></g>`:''}<text x="28" y="23" class="map-node-name">${esc(label)}</text><text x="14" y="44">${esc(subtitle)}${node.internal&&!entries.length?' · '+node.internal+' '+esc(t('networkMapInternal')):''}</text></g>${entries.length?`<g class="map-security-badge ${esc(severityKey(level))}" role="button" tabindex="0" aria-haspopup="dialog" aria-controls="network-map-dialog" aria-label="${esc(badgeLabel+' · '+node.label)}" data-map-security-node="${index}"><title>${esc(badgeLabel)}</title><rect x="135" y="40" width="45" height="17" rx="5"/><text x="157" y="52" text-anchor="middle">${entries.length}</text></g>`:''}</g>`;

 }).join('');
 return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 ${height}" width="${1200*mapUI.zoom}" height="${height*mapUI.zoom}" aria-label="${esc(t('networkMapTitle'))}"><defs>${['observed','configured','inferred'].map(kind=>`<marker id="map-arrow-${kind}" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="5" markerHeight="5" orient="auto-start-reverse"><path d="M 0 0 L 8 4 L 0 8 z" class="${kind}"/></marker>`).join('')}</defs>${lines}${cards}</svg>`;
}

function renderNetworkMapGraph() {
 const container=$('#network-map-content');if(!container||route()[2]!=='map')return;
 const view=mapUI.cache?.view;
 const controls=$('.map-controls');if(controls)controls.hidden=!view?.nodes.length;
 if(!view){container.innerHTML=`<p class="map-empty" role="status">${esc(t('networkMapLoading'))}</p>`;return;}
 if(mapUI.focus && (!networkMapFocusContext() || mapUI.focus.project!==mapUI.cache.project || mapUI.focus.workspace!==networkMapWorkspace() || !view.nodes.some(node=>node.id===mapUI.focus.node)))clearNetworkMapFocus();
 renderNetworkMapChanges(view);renderNetworkMapSecurity(view);renderNetworkMapPaths(view);
 const display=networkMapDisplay(view);
 renderNetworkMapFocus(view,display);updateNetworkMapTools();
 if(!display.nodes.length){const empty=!view.nodes.length,unpublished=!validDate(view.summary.published_at);container.innerHTML=`<div class="empty-state map-empty-state"><h3>${esc(t(empty?(unpublished?'networkMapNotPublished':'networkMapEmptyPublished'):'networkMapNoMatches'))}</h3><p>${esc(t(empty&&unpublished&&view.summary.can_resume?'networkMapResumeHint':empty?'networkMapEmptyHint':'networkMapFilterHint'))}</p></div>`;return;}
 container.innerHTML=`<div class="map-canvas" tabindex="0" role="region" aria-label="${esc(t('networkMapCanvas'))}">${networkMapSVG(display)}</div>${networkMapLegendHTML()}${display.truncated?`<p class="map-limited" role="status">${esc(t('networkMapLimited'))}</p>`:''}<p class="map-footer form-note">${esc(t('networkMapCanvasHint'))}</p>`;
 const chart=$('.map-canvas',container);
 if(display.focus)requestAnimationFrame(()=>{if(chart.isConnected)$('.map-node.is-focus',chart)?.scrollIntoView({block:'nearest',inline:'center'});});
 chart.addEventListener('click',event=>{const link=event.target.closest('[data-map-link]');if(link){openNetworkMapLink(display.edges[Number(link.dataset.mapLink)],view,display);return;}const badge=event.target.closest('[data-map-security-node]');if(badge){openNetworkMapSecurityList(display.nodes[Number(badge.dataset.mapSecurityNode)].members);return;}const node=event.target.closest('[data-map-node]');if(node)openNetworkMapNode(display.nodes[Number(node.dataset.mapNode)],view);});
 chart.addEventListener('keydown',event=>{if(['Enter',' '].includes(event.key)){const link=event.target.closest('[data-map-link]');if(link){event.preventDefault();openNetworkMapLink(display.edges[Number(link.dataset.mapLink)],view,display);return;}const badge=event.target.closest('[data-map-security-node]');if(badge){event.preventDefault();openNetworkMapSecurityList(display.nodes[Number(badge.dataset.mapSecurityNode)].members);return;}const node=event.target.closest('[data-map-node]');if(node){event.preventDefault();openNetworkMapNode(display.nodes[Number(node.dataset.mapNode)],view);}}});
 let drag=null;
 chart.addEventListener('pointerdown',event=>{if(event.button!==0||event.target.closest('[data-map-node],[data-map-security-node],[data-map-link]'))return;drag={x:event.clientX,y:event.clientY,left:chart.scrollLeft,top:chart.scrollTop};chart.setPointerCapture(event.pointerId);});
 chart.addEventListener('pointermove',event=>{if(drag){chart.scrollLeft=drag.left+drag.x-event.clientX;chart.scrollTop=drag.top+drag.y-event.clientY;}});
 chart.addEventListener('pointerup',()=>{drag=null;});chart.addEventListener('pointercancel',()=>{drag=null;});
}

function showNetworkMapDialog(title, body, keepLinkSelection=false) {
  if (!keepLinkSelection) clearNetworkMapLinkSelection();
  const dialog = $('#network-map-dialog');
  $('#network-map-dialog-title').textContent = title;
  $('#network-map-dialog-title').setAttribute('title', title);
  $('#network-map-dialog-body').innerHTML = body;
  $('#network-map-dialog .close-dialog').setAttribute('aria-label', t('close'));
  localize(dialog);
  showDialog(dialog);
}

function networkMapDetailRows(rows) {
  return `<dl class="exposure-source-details map-detail-fields">${rows.filter(([,value]) => value !== undefined && value !== '').map(([key,value]) => `<div><dt>${esc(t(key))}</dt><dd>${esc(value)}</dd></div>`).join('')}</dl>`;
}

function openNetworkMapNode(node, view) {
  if (!node) return;
  const members = new Set(node.members || [node.id]), byID = new Map(view.nodes.map(item => [item.id,item]));
  const resources = view.nodes.filter(item => members.has(item.id));
  const edges = view.edges.filter(edge => members.has(edge.from) || members.has(edge.to));
  const context = networkMapFocusContext();
  const focusButton = item => context?.view === view ? `<button type="button" class="button secondary small map-focus-resource" data-action="infra-map-focus" data-map-resource="${esc(item.id)}" data-map-project="${esc(context.project)}" data-map-published="${esc(view.summary.published_at)}">${icon('eye')}${esc(t('mapFocusAction'))}</button>` : '';
  const resourceList = resources.slice(0,100).map(item => `<details class="map-detail-item" ${resources.length === 1 ? 'open' : ''}><summary><span class="map-detail-name">${esc(item.name)}</span><span class="map-detail-meta">${esc(t('mapKind_' + item.kind))} · ${esc(t('mapSource_' + item.source))}</span></summary>${networkMapDetailRows([['networkMapIdentifier',item.resource || item.ip],['networkMapScope',item.scope],['networkMapSnapshot',fmtDate(item.as_of)]])}${focusButton(item)}</details>`).join('');
  const linkList = edges.slice(0,100).map(edge=>networkMapLinkItemHTML(edge,byID)).join('');

  const section = (key, count, body, open) => `<details class="map-detail-section" ${open ? 'open' : ''}><summary><span>${esc(t(key))}</span>${pill(Number(count).toLocaleString(formatLocale()))}${icon('chevron')}</summary><div class="map-detail-list">${body || `<p class="map-detail-empty">${esc(t('networkMapNoLinks'))}</p>`}</div></details>`;

  const security=networkMapSecurityForView(view);
  const findingsButton=security?.findings.some(entry=>members.has(entry.node))?`<button type="button" class="button secondary small map-focus-resource" data-action="infra-map-security-list" data-map-members="${esc([...members].join(','))}">${icon('vulnerabilities')}${esc(t('mapSecurityViewFindings'))}</button>`:'';
  showNetworkMapDialog(node.label || node.name, `${findingsButton}<p class="map-dialog-note">${esc(t('networkMapNodeHint'))}</p>${section('networkMapResources',resources.length,resourceList,resources.length <= 5)}${section('networkMapLinks',edges.length,linkList,false)}${resources.length > 100 || edges.length > 100 ? `<p class="form-note">${esc(t('networkMapDetailLimited'))}</p>` : ''}`);
}

export { clearNetworkMapFocus, clearNetworkMapLinkSelection, focusNetworkMapResource, networkMapDetailRows, networkMapDisplay, networkMapFocusContext, networkMapLinkContext, networkMapSameLink, openNetworkMapChange, openNetworkMapLink, openNetworkMapLinkEndpoint, pageNetworkMapLink, renderNetworkMapChanges, renderNetworkMapGraph, showNetworkMapDialog };
