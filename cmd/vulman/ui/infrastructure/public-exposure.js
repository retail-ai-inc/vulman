import { networkMapTabs } from '../network-map/index.js';
import { invoke } from '../shared/bridge.js';
import { $, esc, icon, route } from '../shared/dom.js';
import { fmtDate, formatError, formatLocale, t } from '../shared/i18n.js';
import { pollInfrastructure } from '../shared/lifecycle.js';
import { exposureUI, infrastructureUI, session } from '../shared/state.js';
import { heading, pill, showDialog } from '../shared/view.js';

function publicExposureTabs(project, exposure) {return networkMapTabs(project,exposure?'exposure':'');}

function renderPublicExposurePage(project) {
  if(exposureUI.inventoryProject!==project.id){exposureUI.inventoryProject=project.id;exposureUI.inventoryPage=1;exposureUI.inventorySearch='';exposureUI.inventoryRequest++;exposureUI.inventoryCache=null;}
  $('#main').innerHTML = heading(project.name,project.description,`<a class="button secondary" href="#infrastructure/${esc(project.id)}/edit">${icon('edit')}${esc(t('editProject'))}</a>`) + publicExposureTabs(project,true) + `<section class="panel infra-inventory" id="infra-inventory"><div id="infra-inventory-header"></div><div class="infra-inventory-search"><label><span>${esc(t('infraInventorySearch'))}</span><input type="search" id="infra-inventory-search" maxlength="200" value="${esc(exposureUI.inventorySearch)}" placeholder="${esc(t('infraInventorySearchHint'))}"></label></div><div id="infra-inventory-results" aria-live="polite"></div></section><section class="panel infra-inventory infra-tcp" id="infra-tcp"><div id="infra-tcp-header"></div><div id="infra-tcp-results" aria-live="polite"></div></section>`;
  $('#infra-inventory-search').addEventListener('input',event=>{
    exposureUI.inventorySearch=event.target.value;exposureUI.inventoryPage=1;exposureUI.inventoryRequest++;
    clearTimeout(exposureUI.inventoryTimer);
    exposureUI.inventoryTimer=setTimeout(()=>{if(route()[2]==='exposure')void loadPublicInventory(project,true);},200);
  });
  renderPublicInventory(project);
}

function publicExposureInfoButton(kind,id) {
  return `<button type="button" class="button scanner-more-info small" data-action="infra-exposure-info" data-info-kind="${kind}" data-id="${esc(id)}">${icon('info')}${esc(t('scannerMoreInfo'))}</button>`;
}

function publicExposureInfoHTML(kind,project={}) {
  if(kind==='inventory') {
    const summary=project.public_inventory||{};
    const sources=summary.sources||[];
    const coverage=sources.length?`<h3>${esc(t('infraExposureSourceCoverage'))}</h3><dl class="exposure-source-details">${sources.map(source=>`<div><dt>${esc(t('infraInventorySource_'+source.name))}</dt><dd>${esc(t('infraInventoryStatus_'+source.status))}${source.reason?' · '+esc(t('infraInventoryReason_'+source.reason)):''}</dd></div>`).join('')}</dl>`:'';
    return ['infraInventoryHint','infraInventorySafety','infraInventoryPermissions','infraInventoryLimits'].map(key=>`<p>${esc(t(key))}</p>`).join('')+coverage+(summary.status!=='not_checked'&&summary.status!=='complete'?`<p>${esc(t(summary.complete?'infraInventoryRetained':'infraInventoryPartial'))}</p>`:'');
  }
  if(kind==='tcp') {
    const summary=project.tcp_scan||{},run=summary.current||{};
    const settings=run.settings;
    const plan=settings?`<h3>${esc(t('exposureScanSettings'))}</h3><dl class="exposure-source-details">${[['tcpScanPortRanges',settings.ports],['tcpScanConcurrency',settings.concurrency],['tcpScanRate',settings.rate],['tcpScanTimeout',settings.timeout_ms],['tcpScanDuration',settings.max_minutes]].map(([key,value])=>`<div><dt>${esc(t(key))}</dt><dd>${esc(value)}</dd></div>`).join('')}</dl>`:'';
    return ['tcpScanDisclosure','tcpScanHint','tcpScanNeedsInventory','tcpScanLimits'].map(key=>`<p>${esc(t(key))}</p>`).join('')+plan+(summary.completed&&run.status!=='complete'?`<p>${esc(t('tcpScanRetained'))}</p>`:'')+(summary.stale?`<p>${esc(t('tcpScanStale'))}</p>`:'');
  }
  return '';
}

function openPublicExposureInfo(kind,id) {
  const project=infrastructureUI.snapshot.projects?.find(project=>project.id===id)||{};
  const body=publicExposureInfoHTML(kind,project);if(!body)return;
  $('#database-info-title').textContent=t(kind==='inventory'?'infraPublicExposure':'tcpScanTitle');
  $('#database-info-body').innerHTML=body;
  showDialog($('#database-info-dialog'));
}

function publicInventoryHeaderHTML(project) {
  const summary=project.public_inventory||{status:'not_checked'},running=summary.status==='running';
  const control=(action,label)=>`<button class="button secondary small" data-action="infra-inventory-${action}" data-id="${esc(project.id)}" ${project.tcp_scan?.current?.status==='running'?'disabled':''}>${esc(t(label))}</button>`;
  const counts=['ipv4','ipv6','prefixes','in_use','reserved'].map(key=>`<span class="exposure-stat"><span>${esc(t('infraInventoryCount_'+key))}</span><strong>${summary.status==='not_checked'?'—':Number(summary[key]||0).toLocaleString(formatLocale())}</strong></span>`).join('');
  const stamp=summary.checked_at&&!String(summary.checked_at).startsWith('0001')?`<span class="exposure-timestamp">${esc(t('infraInventoryLastComplete'))}: ${esc(fmtDate(summary.checked_at))}</span>`:'';
  const notices=[];
  if(!['complete','not_checked'].includes(summary.status))notices.push(t(summary.complete?'infraInventoryRetainedShort':'infraInventoryPartialShort'));
  const issue=summary.sources?.find(source=>source.reason)?.reason||summary.reason;
  if(issue&&!['incomplete','interrupted'].includes(issue))notices.push(t('infraInventoryReason_'+issue));
  return `<div class="panel-head"><div class="exposure-panel-title"><h2>${esc(t('infraPublicExposure'))}</h2>${pill(t('infraInventoryStatus_'+summary.status),summary.status==='partial'?'review':'')}</div><div class="button-group">${running?control('cancel','cancel'):control('refresh','infraInventoryRefresh')}${summary.status==='interrupted'?control('resume','infraInventoryResume'):''}${publicExposureInfoButton('inventory',project.id)}</div></div><div class="infra-inventory-summary exposure-compact-summary"><div class="exposure-summary-row"><div class="exposure-stats">${counts}</div>${stamp}</div>${notices.length?`<p class="exposure-inline-notice" role="status">${esc(notices.join(' '))}</p>`:''}</div>`;
}

function renderPublicInventory(project) {
  const header=$('#infra-inventory-header');if(!header)return;
  header.innerHTML=publicInventoryHeaderHTML(project);
  renderTCPScanPanel(project);
  const revision=project.public_inventory?.revision || 0;
  const key=JSON.stringify([infrastructureUI.workspace,project.id,revision,exposureUI.inventoryPage,exposureUI.inventorySearch]);
  if(exposureUI.inventoryCache?.key===key) { $('#infra-inventory-results').innerHTML=publicInventoryRowsHTML(exposureUI.inventoryCache.view,project.id);return; }
  void loadPublicInventory(project);
}

async function loadPublicInventory(project,force=false) {
  if(route()[2]!=='exposure'||route()[1]!==project.id)return;
  const key=JSON.stringify([infrastructureUI.workspace,project.id,project.public_inventory?.revision||0,exposureUI.inventoryPage,exposureUI.inventorySearch]);
  if(!force&&exposureUI.inventoryCache?.key===key)return;
  const request=++exposureUI.inventoryRequest, workspace=infrastructureUI.workspace, hash=location.hash;
  const area=$('#infra-inventory-results');if(!area)return;
  area.setAttribute('aria-busy','true');
  try {
    const view=await invoke('PublicExposureInventory',project.id,exposureUI.inventoryPage,exposureUI.inventorySearch);
    if(request!==exposureUI.inventoryRequest||workspace!==infrastructureUI.workspace||hash!==location.hash||session.changingDataDirectory)return;
    exposureUI.inventoryCache={key,view};
    const current=infrastructureUI.snapshot.projects.find(item=>item.id===project.id);
    if(current)current.public_inventory=view.summary;
    $('#infra-inventory-header').innerHTML=publicInventoryHeaderHTML({...project,public_inventory:view.summary});
    $('#infra-inventory-results').innerHTML=publicInventoryRowsHTML(view,project.id);
  } catch(error) {if(request===exposureUI.inventoryRequest&&hash===location.hash&&workspace===infrastructureUI.workspace){$('#infra-inventory-results').textContent=formatError(error);}}
  finally {if(request===exposureUI.inventoryRequest&&hash===location.hash)$('#infra-inventory-results')?.setAttribute('aria-busy','false');}
}

function publicInventoryRowsHTML(view,id) {
  const rows=view.rows||[],summary=view.summary||{},total=Number(view.total||0),page=Number(view.page||1);
  const empty=summary.status==='not_checked'?'infraInventoryEmpty':summary.complete?'infraInventoryNoMatches':'infraInventoryNoComplete';
  if(!rows.length)return `<div class="empty-state"><p>${esc(t(empty))}</p></div>`;
  return `<div class="infra-table-scroll" tabindex="0" role="region" aria-label="${esc(t('infraPublicExposure'))}"><table><thead><tr><th>${esc(t('infraInventoryAddress'))}</th><th>${esc(t('infraInventoryStatusLabel'))}</th><th>${esc(t('infraResource'))}</th><th>${esc(t('infraInventoryScope'))}</th></tr></thead><tbody>${rows.map(row=>`<tr><td><code>${esc(row.address)}</code><small>${esc(t('infraInventoryCount_'+(row.prefix?'prefixes':row.family)))}</small></td><td>${pill(t('infraInventoryCount_'+row.status))}</td><td>${(row.resources||[]).map(resource=>`<small>${esc(t('infraInventoryKind_'+resource.kind))} · ${esc(resource.name)}</small>`).join('')}</td><td>${[...new Set((row.resources||[]).map(resource=>resource.scope))].map(scope=>`<small>${esc(scope)}</small>`).join('')}</td></tr>`).join('')}</tbody></table></div><div class="infra-inventory-pagination"><span>${(page-1)*25+1}–${Math.min(page*25,total)} / ${total}</span><div class="button-group"><button class="button secondary small" data-action="infra-inventory-previous" data-id="${esc(id)}" ${page<=1?'disabled':''}>${esc(t('previousPage'))}</button><button class="button secondary small" data-action="infra-inventory-next" data-id="${esc(id)}" ${page*25>=total?'disabled':''}>${esc(t('nextPage'))}</button></div></div>`;
}

async function handlePublicInventoryAction(action,id,target) {
  const project=infrastructureUI.snapshot.projects.find(item=>item.id===id);if(!project)return;
  target.disabled=true;
  try {
    if(action==='inventory-previous'||action==='inventory-next') {
      exposureUI.inventoryPage=Math.max(1,exposureUI.inventoryPage+(action==='inventory-next'?1:-1));
      await loadPublicInventory(project,true);return;
    }
    if(action==='inventory-cancel') await invoke('CancelPublicExposureInventory',id);
    else await invoke('RefreshPublicExposureInventory',id,action==='inventory-resume');
    exposureUI.inventoryCache=null;
    await pollInfrastructure(true);
  } finally {target.disabled=false;}
}

function tcpPortRanges(ports) {
  const ranges=[];
  for(let index=0;index<(ports||[]).length;index++) {
    const first=Number(ports[index]);let last=first;
    while(index+1<ports.length&&Number(ports[index+1])===last+1)last=Number(ports[++index]);
    ranges.push(first===last?String(first):`${first}-${last}`);
  }
  return ranges;
}

function tcpScanHeaderHTML(project) {
  const summary=project.tcp_scan||{},run=summary.current||{status:'not_scanned'},running=run.status==='running';
  const ready=project.public_inventory?.complete&&project.public_inventory?.status!=='running';
  const controls=running?`<button class="button secondary small" data-action="infra-tcp-cancel" data-id="${esc(project.id)}">${esc(t('tcpScanStop'))}</button>`:`<button class="button secondary small" data-action="infra-tcp-new" data-id="${esc(project.id)}" ${ready?'':'disabled'}>${esc(t('tcpScanStart'))}</button>${summary.can_resume?`<button class="button secondary small" data-action="infra-tcp-resume" data-id="${esc(project.id)}">${esc(t('tcpScanResume'))}</button>`:''}`;
  const counts=['open','closed','timeout','errors'].map(key=>`<span class="exposure-stat"><span>${esc(t('tcpScanCount_'+key))}</span><strong>${Number(run[key]||0).toLocaleString(formatLocale())}</strong></span>`).join('');
  const stamp=summary.completed?`<span class="exposure-timestamp">${esc(t('tcpScanLastComplete'))}: ${esc(fmtDate(summary.completed.finished_at))}</span>`:'';
  const notices=[];
  if(!ready)notices.push(t('tcpScanNeedsInventoryShort'));
  if(summary.completed&&run.status!=='complete')notices.push(t('tcpScanRetainedShort'));
  if(summary.stale)notices.push(t('tcpScanStaleShort'));
  if(run.reason)notices.push(t('tcpScanReason_'+run.reason));
  return `<div class="panel-head"><div class="exposure-panel-title"><h2>${esc(t('tcpScanTitle'))}</h2>${pill(t('tcpScanStatus_'+run.status))}</div><div class="button-group">${controls}${publicExposureInfoButton('tcp',project.id)}</div></div><div class="infra-inventory-summary exposure-compact-summary"><div class="exposure-summary-row"><div class="exposure-stats">${counts}</div>${stamp}</div>${run.total?`<div class="exposure-scan-progress"><span>${Number(run.processed||0).toLocaleString(formatLocale())} / ${Number(run.total).toLocaleString(formatLocale())} ${esc(t('tcpScanAttempts'))}</span><progress class="tcp-scan-progress" max="${Number(run.total)}" value="${Number(run.processed||0)}" aria-label="${esc(t('tcpScanTitle'))}"></progress></div>`:''}<p class="exposure-caption">${esc(t('tcpScanShortHint'))}</p>${notices.length?`<p class="exposure-inline-notice" role="status">${esc(notices.join(' '))}</p>`:''}</div>`;
}

function renderTCPScanPanel(project) {
  if(!$('#infra-tcp-header'))return;
  if(exposureUI.scanProject!==project.id){exposureUI.scanProject=project.id;exposureUI.scanPage=1;exposureUI.scanCache=null;exposureUI.scanRequest++;}
  $('#infra-tcp-header').innerHTML=tcpScanHeaderHTML(project);
  const key=JSON.stringify([infrastructureUI.workspace,project.id,project.tcp_scan?.revision||0,exposureUI.scanPage]);
  if(exposureUI.scanCache?.key===key){$('#infra-tcp-results').innerHTML=tcpScanRowsHTML(exposureUI.scanCache.view,project.id);return;}
  if(!project.tcp_scan?.revision){$('#infra-tcp-results').innerHTML=`<p class="infra-inventory-summary form-note">${esc(t('tcpScanEmpty'))}</p>`;return;}
  void loadTCPScanResults(project);
}

async function loadTCPScanResults(project) {
  const workspace=infrastructureUI.workspace,hash=location.hash,request=++exposureUI.scanRequest;
  const key=JSON.stringify([workspace,project.id,project.tcp_scan?.revision||0,exposureUI.scanPage]);
  try {
    const view=await invoke('PublicTCPScanResults',project.id,exposureUI.scanPage,'');
    if(request!==exposureUI.scanRequest||hash!==location.hash||workspace!==infrastructureUI.workspace||session.changingDataDirectory)return;
    exposureUI.scanCache={key,view};
    $('#infra-tcp-results').innerHTML=tcpScanRowsHTML(view,project.id);
    $('#infra-tcp-header').innerHTML=tcpScanHeaderHTML({...project,tcp_scan:view.summary});
  } catch(error){if(request===exposureUI.scanRequest&&hash===location.hash&&workspace===infrastructureUI.workspace)$('#infra-tcp-results').textContent=formatError(error);}
}

function tcpScanRowsHTML(view,id) {
  if(!view.rows?.length)return `<p class="infra-inventory-summary form-note">${esc(t('tcpScanEmpty'))}</p>`;
  return `<div class="infra-table-scroll" tabindex="0" role="region" aria-label="${esc(t('tcpScanTitle'))}"><table><thead><tr><th>${esc(t('infraInventoryAddress'))}</th><th>${esc(t('tcpScanOpenPorts'))}</th><th>${esc(t('tcpScanCoverage'))}</th><th>${esc(t('tcpScanInconclusive'))}</th></tr></thead><tbody>${view.rows.map(row=>{const ranges=tcpPortRanges(row.open_ports);return `<tr><td><code>${esc(row.address)}</code></td><td>${ranges.length?`<button class="text-link" data-action="infra-tcp-detail" data-id="${esc(id)}" data-address="${esc(row.address)}">${esc(ranges.slice(0,12).join(', '))}${ranges.length>12?'…':''}</button>`:esc(t(row.processed===row.total?'tcpScanNoOpen':'tcpScanPending'))}</td><td>${Number(row.processed)} / ${Number(row.total)}<small>${esc(t('tcpScanCount_closed'))}: ${Number(row.closed)}</small></td><td>${esc(t('tcpScanCount_timeout'))}: ${Number(row.timeout)}<small>${esc(t('tcpScanCount_errors'))}: ${Number(row.errors)}</small></td></tr>`;}).join('')}</tbody></table></div><div class="infra-inventory-pagination"><span>${(view.page-1)*25+1}–${Math.min(view.page*25,view.total)} / ${Number(view.total)}</span><div class="button-group">${['previous','next'].map(action=>`<button class="button secondary small" data-action="infra-tcp-${action}" data-id="${esc(id)}" ${(action==='previous'?view.page<=1:view.page*25>=view.total)?'disabled':''}>${esc(t(action+'Page'))}</button>`).join('')}</div></div>`;
}

function tcpScanDialogHTML(options) {
  const settings=options.settings,resume=options.resume,readOnly=resume?'readonly':'';
  const number=(name,key,min,max)=>`<label><span>${esc(t(key))}</span><input type="number" name="${name}" min="${min}" max="${max}" step="1" required value="${Number(settings[name])}" ${readOnly}></label>`;
  return `<p class="notice">${esc(t('tcpScanDisclosure'))}</p><p class="form-note">${esc(t('tcpScanInventoryDate'))}: ${esc(fmtDate(options.inventory_checked_at))}</p><div class="form-grid"><label class="span-2"><span>${esc(t('tcpScanPortRanges'))}</span><input name="ports" required maxlength="4096" value="${esc(settings.ports)}" ${readOnly}></label>${number('concurrency','tcpScanConcurrency',1,32)}${number('rate','tcpScanRate',1,100)}${number('timeout_ms','tcpScanTimeout',250,5000)}${number('max_minutes','tcpScanDuration',1,30)}</div><p class="form-note">${esc(t('tcpScanLimits'))}</p>${resume?'':`<label><span>${esc(t('tcpScanTargetSearch'))}</span><input type="search" id="tcp-target-search" maxlength="100"></label>`}<div id="tcp-targets" class="tcp-targets"></div><p id="tcp-target-count" class="form-note"></p><label class="checkbox-line tcp-scan-consent"><input type="checkbox" name="confirmed" required><span>${esc(t('tcpScanConsent'))}</span></label>`;
}

function renderTCPTargets() {
  if(!exposureUI.scanDraft)return;
  const search=($('#tcp-target-search')?.value||'').trim().toLowerCase();
  const addresses=exposureUI.scanDraft.options.addresses.filter(address=>address.toLowerCase().includes(search)).slice(0,128);
  $('#tcp-targets').innerHTML=addresses.map(address=>`<label><input type="checkbox" value="${esc(address)}" ${exposureUI.scanDraft.addresses.has(address)?'checked':''} ${exposureUI.scanDraft.resume?'disabled':''}><code>${esc(address)}</code></label>`).join('');
  $('#tcp-target-count').textContent=t('tcpScanSelected').replace('{count}',exposureUI.scanDraft.addresses.size);
}

async function openTCPScan(id,resume) {
  const workspace=infrastructureUI.workspace,hash=location.hash;
  const options=await invoke('PublicTCPScanOptions',id,resume);
  if(hash!==location.hash||workspace!==infrastructureUI.workspace||session.changingDataDirectory)return;
  exposureUI.scanDraft={id,resume,workspace,hash,options,addresses:new Set(resume?options.addresses:[])};
  $('#tcp-scan-dialog-body').innerHTML=tcpScanDialogHTML(options);
  $('#tcp-scan-error').textContent='';
  $('#tcp-scan-submit').textContent=t(resume?'tcpScanResume':'tcpScanStart');
  renderTCPTargets();
  if(!resume)$('#tcp-target-search').addEventListener('input',renderTCPTargets);
  $('#tcp-targets').onchange=event=>{
    if(!exposureUI.scanDraft||exposureUI.scanDraft.resume||event.target.type!=='checkbox')return;
    if(event.target.checked&&exposureUI.scanDraft.addresses.size>=128){event.target.checked=false;$('#tcp-scan-error').textContent=t('error_infra_tcp_targets');return;}
    if(event.target.checked)exposureUI.scanDraft.addresses.add(event.target.value);else exposureUI.scanDraft.addresses.delete(event.target.value);
    $('#tcp-target-count').textContent=t('tcpScanSelected').replace('{count}',exposureUI.scanDraft.addresses.size);
  };
  showDialog($('#tcp-scan-dialog'));
}

async function submitTCPScan(event) {
  event.preventDefault();
  const draft=exposureUI.scanDraft,form=event.target;
  if(!draft||draft.hash!==location.hash||draft.workspace!==infrastructureUI.workspace||session.changingDataDirectory)return;
  const confirmed=form.elements.namedItem('confirmed').checked;
  if(!confirmed||draft.addresses.size===0){$('#tcp-scan-error').textContent=t(confirmed?'error_infra_tcp_targets':'error_infra_tcp_consent');return;}
  const settings=Object.fromEntries(['ports','concurrency','rate','timeout_ms','max_minutes'].map(name=>[name,name==='ports'?form.elements.namedItem(name).value:Number(form.elements.namedItem(name).value)]));
  const button=$('#tcp-scan-submit');button.disabled=true;
  try {
    await invoke('StartPublicTCPScan',draft.id,{settings,addresses:[...draft.addresses],inventory_revision:draft.options.inventory_revision,confirmed},draft.resume);
    if(draft.workspace!==infrastructureUI.workspace||draft.hash!==location.hash||exposureUI.scanDraft!==draft)return;
    exposureUI.scanDraft=null;$('#tcp-scan-dialog').close();exposureUI.scanCache=null;
    await pollInfrastructure(true);
  }catch(error){if(exposureUI.scanDraft===draft)$('#tcp-scan-error').textContent=formatError(error);}
  finally{button.disabled=false;}
}

async function handleTCPScanAction(action,id,target) {
  if(action==='tcp-new'||action==='tcp-resume'){await openTCPScan(id,action==='tcp-resume');return;}
  if(action==='tcp-detail'){
    const row=exposureUI.scanCache?.view?.rows?.find(row=>row.address===target.dataset.address);if(!row)return;
    $('#detail-body').innerHTML=`<h2>${esc(t('tcpScanOpenPorts'))}</h2><p><code>${esc(row.address)}</code></p><p class="tcp-port-list">${esc(tcpPortRanges(row.open_ports).join(', '))}</p><p class="form-note">${esc(t('tcpScanHint'))}</p>`;
    showDialog($('#detail-dialog'),'tcpScanTitle');return;
  }
  const project=infrastructureUI.snapshot.projects.find(project=>project.id===id);if(!project)return;
  if(action==='tcp-previous'||action==='tcp-next'){exposureUI.scanPage=Math.max(1,exposureUI.scanPage+(action==='tcp-next'?1:-1));await loadTCPScanResults(project);return;}
  target.disabled=true;
  try{await invoke('CancelPublicTCPScan',id);await pollInfrastructure(true);}finally{target.disabled=false;}
}

export { handlePublicInventoryAction, handleTCPScanAction, openPublicExposureInfo, publicExposureTabs, renderPublicExposurePage, renderPublicInventory, submitTCPScan };
