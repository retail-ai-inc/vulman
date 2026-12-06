import { networkMapFocusContext, openNetworkMapLink, renderNetworkMapGraph, showNetworkMapDialog } from './graph.js';
import { $, esc, icon } from '../shared/dom.js';
import { formatLocale, t } from '../shared/i18n.js';
import { positionScopePicker } from '../shared/scope-picker.js';
import { mapUI } from '../shared/state.js';

const networkMapPathLimits=Object.freeze({nodes:2000,edges:5000,hops:6,paths:5,work:20000,predecessors:10000,queue:2000,batch:256});

// Shortest resource sequences are computed on raw identities, never grouped
// cards. Parallel evidence is kept together, without inventing a conversation.
// The generator yields cooperatively; all work and retained state are bounded.
function* networkMapPathSearch(view,options,budget={}) {
  const limits=networkMapPathLimits;
  const cap=key=>Math.min(limits[key],Math.max(1,Math.floor(Number(budget[key])||limits[key])));
  const workLimit=cap('work'),queueLimit=cap('queue'),predecessorLimit=cap('predecessors'),pathLimit=cap('paths');
  const result={status:'complete',paths:[],work:0,visited:0,hops:Number(options.hops),direction:options.direction,evidence:options.evidence};
  if (!Array.isArray(view.nodes)||!Array.isArray(view.edges)||view.nodes.length>limits.nodes||view.edges.length>limits.edges) return {...result,status:'memory_limit'};
  const nodes=new Set(view.nodes.map(node=>node.id));
  if (!nodes.has(options.from)||!nodes.has(options.to)||options.from===options.to||!Number.isInteger(result.hops)||result.hops<1||result.hops>limits.hops||!['forward','both'].includes(options.direction)||!['','observed','configured','inferred'].includes(options.evidence)) return {...result,status:'invalid'};

  const adjacency=new Map();
  const add=(from,to,id)=>{
    if(!adjacency.has(from))adjacency.set(from,new Map());
    const next=adjacency.get(from);
    if(!next.has(to))next.set(to,{to,members:[]});
    next.get(to).members.push(id);
  };
  for(const edge of view.edges){
    if(result.work>=workLimit)return {...result,status:'work_limit'};
    result.work++;
    if(nodes.has(edge.from)&&nodes.has(edge.to)&&edge.from!==edge.to&&(!options.evidence||edge.kind===options.evidence)){
      add(edge.from,edge.to,edge.id);
      if(options.direction==='both')add(edge.to,edge.from,edge.id);
    }
    if(result.work%limits.batch===0)yield {work:result.work,visited:result.visited};
  }
  for(const [node,next] of adjacency)adjacency.set(node,[...next.values()].sort((a,b)=>a.to.localeCompare(b.to)));

  const distance=new Map([[options.from,0]]),predecessors=new Map(),queue=[options.from];
  let predecessorCount=0,hopBound=false;
  result.visited=1;
  search: for(let head=0;head<queue.length;head++){
    const node=queue[head],depth=distance.get(node);
    if(distance.has(options.to)&&depth>=distance.get(options.to))break;
    if(depth>=result.hops){
      for(const arc of adjacency.get(node)||[]){
        if(result.work>=workLimit){result.status='work_limit';break search;}
        result.work++;
        if(!distance.has(arc.to)){hopBound=true;break;}
        if(result.work%limits.batch===0)yield {work:result.work,visited:result.visited};
      }
      continue;
    }
    for(const arc of adjacency.get(node)||[]){
      if(result.work>=workLimit){result.status='work_limit';break search;}
      result.work++;
      if(!distance.has(arc.to)){
        if(queue.length>=queueLimit){result.status='memory_limit';break search;}
        distance.set(arc.to,depth+1);queue.push(arc.to);result.visited++;
      }
      if(distance.get(arc.to)===depth+1){
        if(predecessorCount>=predecessorLimit){result.status='memory_limit';break search;}
        if(!predecessors.has(arc.to))predecessors.set(arc.to,[]);
        predecessors.get(arc.to).push({from:node,members:arc.members});predecessorCount++;
      }
      if(result.work%limits.batch===0)yield {work:result.work,visited:result.visited};
    }
  }
  if(!distance.has(options.to))return {...result,status:result.status==='complete'&&hopBound?'hop_limit':result.status};

  const stack=[{node:options.to,index:0}],reverseNodes=[options.to],reverseSteps=[];
  while(stack.length){
    if(result.work>=workLimit){result.status='work_limit';break;}
    result.work++;
    const frame=stack[stack.length-1];
    if(frame.node===options.from){
      if(result.paths.length>=pathLimit){if(result.status==='complete')result.status='result_limit';break;}
      result.paths.push({nodes:[...reverseNodes].reverse(),steps:[...reverseSteps].reverse()});
      stack.pop();reverseNodes.pop();reverseSteps.pop();
    }else{
      const parents=predecessors.get(frame.node)||[];
      if(frame.index>=parents.length){stack.pop();reverseNodes.pop();reverseSteps.pop();}
      else{
        const parent=parents[frame.index++];
        reverseSteps.push({from:parent.from,to:frame.node,members:parent.members});reverseNodes.push(parent.from);stack.push({node:parent.from,index:0});
      }
    }
    if(result.work%limits.batch===0)yield {work:result.work,visited:result.visited};
  }
  return result;
}

function networkMapPathContext() {
  const context=networkMapFocusContext(),state=mapUI.pathState;
  return context&&state&&context.view===state.view&&context.project===state.project&&context.workspace===state.workspace&&context.view.summary.published_at===state.published?state:null;
}

function networkMapActivePath(view) {
  const state=networkMapPathContext();
  return state?.view===view&&state.result&&state.selected>=0?state.result.paths[state.selected]||null:null;
}

function invalidateNetworkMapPaths() {
  mapUI.pathSequence++;
  const state=networkMapPathContext();
  if(state){state.running=false;state.result=null;state.selected=-1;state.status='idle';}
}

async function startNetworkMapPaths() {
  const state=networkMapPathContext();if(!state)return;
  invalidateNetworkMapPaths();
  const sequence=++mapUI.pathSequence,options={from:state.from,to:state.to,hops:state.hops,direction:state.direction,evidence:state.evidence};
  state.running=true;state.status='running';renderNetworkMapGraph();
  const current=()=>mapUI.pathSequence===sequence&&networkMapPathContext()===state;
  await new Promise(resolve=>setTimeout(resolve,0));
  const search=networkMapPathSearch(state.view,options);
  while(current()){
    const next=search.next();
    if(next.done){
      state.result=next.value;state.run=sequence;state.running=false;state.status=next.value.status;renderNetworkMapGraph();if(!$('#network-map-dialog')?.open)$('#map-path-status')?.focus({preventScroll:true});return;
    }
    await new Promise(resolve=>setTimeout(resolve,0));
  }
  search.return();
}

function networkMapPathNames(view) {
  const counts=new Map();
  for(const node of view.nodes)counts.set(node.name,(counts.get(node.name)||0)+1);
  return new Map(view.nodes.map(node=>[node.id,counts.get(node.name)>1?node.name+' · '+node.id.slice(0,12):node.name]));
}

function networkMapPathPickerHTML(state,end) {
  const node=state.view.nodes.find(node=>node.id===state[end]);
  return `<div class="scope-field map-path-field"><span id="map-path-${end}-label">${esc(t(end==='from'?'mapField_from':'mapField_to'))}</span><details class="scope-picker" id="map-path-${end}-picker"><summary aria-labelledby="map-path-${end}-label map-path-${end}-value"><span id="map-path-${end}-value" title="${esc([node?.resource,node?.ip,node?.scope,node?.id].filter(Boolean).join(' · '))}">${esc(node?networkMapPathNames(state.view).get(node.id)+' · '+t('mapKind_'+node.kind):t('mapPathChoose'))}</span></summary><div class="scope-picker-menu" tabindex="0" role="region" aria-label="${esc(t('mapPathChoose'))}"><div class="scope-search" role="search">${icon('search')}<input type="search" id="map-path-${end}-search" maxlength="200" placeholder="${esc(t('networkMapSearch'))}" aria-label="${esc(t('networkMapSearch'))}" autocomplete="off"></div><div id="map-path-${end}-choices"></div></div></details></div>`;
}

function renderNetworkMapPathChoices(end) {
  const state=networkMapPathContext();if(!state)return;
  const input=$(`#map-path-${end}-search`),target=$(`#map-path-${end}-choices`);
  if(!input||!target)return;
  const terms=String(input.value||'').normalize('NFKC').toLocaleLowerCase().trim().split(/\s+/).filter(Boolean);
  const matches=state.view.nodes.filter(node=>terms.every(term=>[node.name,node.resource,node.ip,node.scope,node.namespace,node.cluster,t('mapKind_'+node.kind)].some(value=>String(value||'').normalize('NFKC').toLocaleLowerCase().includes(term))));
  target.innerHTML=`<p class="map-path-choice-count" role="status">${esc(t('mapPathChoices').replace('{shown}',Math.min(100,matches.length)).replace('{count}',matches.length))}</p>${matches.slice(0,100).map(node=>`<button type="button" class="scope-choice map-path-choice" data-action="infra-map-path-pick" data-path-end="${end}" data-map-resource="${esc(node.id)}" data-path-scope="${state.scope}" aria-pressed="${state[end]===node.id}"><strong>${esc(node.name)}</strong><small>${esc([t('mapKind_'+node.kind),node.resource||node.ip,node.scope,node.namespace,node.id.slice(0,12)].filter(Boolean).join(' · '))}</small></button>`).join('')}`;
  const menu=target.closest?.('.scope-picker-menu');if(menu)menu.scrollTop=0;
}

function renderNetworkMapPaths(view) {
  const root=$('#map-paths'),context=networkMapFocusContext();if(!root||context?.view!==view)return;
  if(!networkMapPathContext()){
    mapUI.pathSequence++;
    mapUI.pathState={view,project:context.project,workspace:context.workspace,scope:++mapUI.pathScope,published:view.summary.published_at,from:mapUI.focus?.node||'',to:'',hops:4,direction:'forward',evidence:'',running:false,status:'idle',result:null,selected:-1};
  }
  const state=mapUI.pathState,open=$('#map-path-panel')?.open;
  const names=networkMapPathNames(view);
  const results=state.result?.paths||[];
  const output=state.status==='idle'?'':`<p class="map-path-status" id="map-path-status" tabindex="-1" role="status">${esc(t('mapPathStatus_'+state.status))}${state.result?' · '+state.result.work.toLocaleString(formatLocale())+' / '+networkMapPathLimits.work.toLocaleString(formatLocale())+' '+esc(t('mapPathWork')):''}</p>${state.result&&!results.length&&state.status!=='invalid'?`<p class="map-path-note">${esc(t('mapPathNone'))}</p>`:''}`;
  const paths=results.map((path,index)=>`<li><div class="map-path-result-heading"><strong>${esc(t('mapPathResult').replace('{number}',index+1).replace('{hops}',path.steps.length))}</strong><button type="button" class="button secondary small" data-action="infra-map-path-show" data-path-index="${index}" data-path-run="${state.run}" data-path-scope="${state.scope}" aria-pressed="${state.selected===index}">${esc(t('mapPathShow'))}</button></div><p class="map-path-sequence">${path.nodes.map(id=>esc(names.get(id)||id)).join(' — ')}</p><details class="map-path-hop-list"><summary>${esc(t('mapPathInspectHops'))}</summary><ol>${path.steps.map((step,hop)=>`<li><span>${esc(names.get(step.from))} — ${esc(names.get(step.to))}</span><button type="button" class="text-link" data-action="infra-map-path-hop" data-path-index="${index}" data-path-hop="${hop}" data-path-run="${state.run}" data-path-scope="${state.scope}">${esc(t('mapPathEvidence').replace('{count}',step.members.length))}</button></li>`).join('')}</ol></details></li>`).join('');
  root.innerHTML=`<details class="map-detail-section map-paths" id="map-path-panel" ${open||state.selected>=0?'open':''}><summary><span>${esc(t('mapPathTitle'))}</span><span class="map-coverage-stop">${results.length||''}</span>${icon('chevron')}</summary><div class="map-path-body"><div class="map-path-heading"><p>${esc(t('mapPathScope'))}</p><button type="button" class="button scanner-more-info small" data-action="infra-map-path-info">${icon('info')}${esc(t('scannerMoreInfo'))}</button></div><div class="map-path-endpoints">${networkMapPathPickerHTML(state,'from')}${networkMapPathPickerHTML(state,'to')}</div><div class="map-path-options"><label><span>${esc(t('mapPathHops'))}</span><select id="map-path-hops">${[1,2,3,4,5,6].map(hops=>`<option value="${hops}" ${state.hops===hops?'selected':''}>${hops}</option>`).join('')}</select></label><label><span>${esc(t('mapPathDirection'))}</span><select id="map-path-direction">${['forward','both'].map(direction=>`<option value="${direction}" ${state.direction===direction?'selected':''}>${esc(t('mapPathDirection_'+direction))}</option>`).join('')}</select></label><label><span>${esc(t('networkMapEvidence'))}</span><select id="map-path-evidence"><option value="">${esc(t('networkMapAllLinks'))}</option>${['observed','configured','inferred'].map(kind=>`<option value="${kind}" ${state.evidence===kind?'selected':''}>${esc(t('mapEvidence_'+kind))}</option>`).join('')}</select></label></div><div class="map-path-actions"><span>${esc(t('mapPathLimits'))}</span><div class="button-group">${state.selected>=0?`<button type="button" class="button secondary small" data-action="infra-map-path-exit">${esc(t('mapPathExit'))}</button>`:''}${state.running?`<button type="button" class="button secondary small" data-action="infra-map-path-cancel">${esc(t('cancel'))}</button>`:`<button type="button" class="button secondary small" data-action="infra-map-path-search" ${!state.from||!state.to||state.from===state.to?'disabled':''}>${icon('search')}${esc(t('mapPathSearch'))}</button>`}</div></div>${output}${paths?`<ol class="map-path-results">${paths}</ol>`:''}${state.selected>=0?`<p class="map-path-note">${esc(t('mapPathViewHint'))}</p>`:''}</div></details>`;
  for(const end of ['from','to']){
    const picker=$(`#map-path-${end}-picker`);
    picker.addEventListener('toggle',()=>{
      if(!picker.isConnected)return;
      if(picker.open){renderNetworkMapPathChoices(end);$(`#map-path-${end}-search`).focus({preventScroll:true});positionScopePicker(picker);}
      else $(`#map-path-${end}-search`).value='';
    });
    $(`#map-path-${end}-search`).addEventListener('input',()=>{renderNetworkMapPathChoices(end);positionScopePicker(picker);});
  }
  for(const key of ['hops','direction','evidence'])$(`#map-path-${key}`).addEventListener('change',event=>{
    invalidateNetworkMapPaths();state[key]=key==='hops'?Number(event.target.value):event.target.value;renderNetworkMapGraph();$(`#map-path-${key}`).focus();
  });
}

function handleNetworkMapPathAction(action,target) {
  const state=networkMapPathContext();if(!state)return;
  if(action==='info'){showNetworkMapDialog(t('mapPathTitle'),`<p class="map-dialog-note">${esc(t('mapPathHelp'))}</p><p class="map-dialog-note">${esc(t('mapPathScope'))}</p><p class="map-dialog-note">${esc(t('mapPathLimits'))}</p>`);return;}
  if(action==='search'){if(!target.disabled)void startNetworkMapPaths();return;}
  if(action==='cancel'){mapUI.pathSequence++;state.running=false;state.status='cancelled';state.result=null;state.selected=-1;renderNetworkMapGraph();$('[data-action="infra-map-path-search"]')?.focus();return;}
  if(action==='exit'){const selected=state.selected;state.selected=-1;renderNetworkMapGraph();if($('#map-tools-panel')?.open)$('[data-action="infra-map-path-show"][data-path-index="'+selected+'"]')?.focus();else $('.map-canvas')?.focus();return;}
  if(target.dataset.pathScope!==String(state.scope))return;
  if(action==='pick'){
    const end=target.dataset.pathEnd,id=target.dataset.mapResource;
    if(!['from','to'].includes(end)||!state.view.nodes.some(node=>node.id===id))return;
    invalidateNetworkMapPaths();state[end]=id;
    if(state.from===state.to)state[end==='from'?'to':'from']='';
    renderNetworkMapGraph();$(`#map-path-${end}-picker > summary`)?.focus();return;
  }
  if(target.dataset.pathRun!==String(state.run))return;
  const index=Number(target.dataset.pathIndex),path=Number.isInteger(index)&&state.result?.paths[index];if(!path)return;
  if(action==='show'){state.selected=index;const panel=$('#map-tools-panel');if(panel)panel.open=false;renderNetworkMapGraph();$('.map-canvas')?.focus();return;}
  if(action==='hop'){
    const hop=Number(target.dataset.pathHop),step=Number.isInteger(hop)&&path.steps[hop];if(!step)return;
    openNetworkMapLink({members:step.members,from:step.from,to:step.to},state.view,{nodes:state.view.nodes.map(node=>({...node,label:node.name}))},t('mapPathHopEvidence'));
  }
}

export { handleNetworkMapPathAction, networkMapActivePath, renderNetworkMapPaths };
