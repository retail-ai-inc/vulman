const {test}=require('node:test');
const assert=require('node:assert/strict');
const {app}=require('../helpers/ui-test-harness.cjs');
function graph(edges,extra=[]){const ids=[...new Set([...edges.flatMap(e=>[e[0],e[1]]),...extra])];return {schema:1,summary:{published_at:'2026-11-28T12:00:00Z'},nodes:ids.map(id=>({id,name:id,kind:'instance',scope:'private',resource:'//compute/'+id,source:'inventory'})),edges:edges.map(([from,to,kind='observed',port=443],i)=>({id:'e'+i,from,to,kind,relation:'packet',source:'vpc_flow',protocol:'tcp',port,role:'unknown',decision:'unknown',records:1,bytes_known:false}))};}
function drain(run,view,options,budget={}){run(`var pathIterator=networkMapPathSearch(${JSON.stringify(view)},${JSON.stringify(options)},${JSON.stringify(budget)});var pathYield;do{pathYield=pathIterator.next()}while(!pathYield.done)`);return JSON.parse(JSON.stringify(run('pathYield.value')));}
function options(overrides={}){return {from:'s',to:'t',hops:4,direction:'forward',evidence:'',...overrides};}
function setup(run,view){run(`state={data_directory:'/one'};location.hash='#infrastructure/p/map';networkMapCache={project:'p',workspace:'/one',view:${JSON.stringify(view)}};showDialog=()=>{};renderNetworkMapPaths(networkMapCache.view);`);}

test('paths use exact identities, preserve evidence and find only minimum-hop sequences without cycles',()=>{
 const run=app(),view=graph([['s','a'],['s','b'],['a','t'],['b','t'],['a','s'],['s','c'],['c','d'],['d','t'],['s','a','configured',80]]);
 const before=JSON.stringify(view),result=drain(run,view,options());
 assert.equal(result.status,'complete');assert.deepEqual(result.paths.map(p=>p.nodes),[['s','a','t'],['s','b','t']]);
 assert.deepEqual(result.paths[0].steps[0].members,['e0','e8']);
 assert.ok(result.paths.every(path=>new Set(path.nodes).size===path.nodes.length));
 const filtered=drain(run,view,options({evidence:'configured'}));assert.equal(filtered.paths.length,0);
 assert.equal(JSON.stringify(view),before);
 const falseBridge=graph([['s','a1'],['a2','t']]);falseBridge.nodes.forEach(n=>{n.kind='instance';n.scope='same-group';});
 assert.equal(drain(run,falseBridge,options()).paths.length,0);
 falseBridge.nodes[0].name='same-name';falseBridge.nodes[1].name='same-name';run(`var duplicateView=${JSON.stringify(falseBridge)}`);assert.notEqual(run("networkMapPathNames(duplicateView).get('s')"),run("networkMapPathNames(duplicateView).get('a1')"));
});

test('recorded direction, reverse traversal and all search bounds remain explicit',()=>{
 const run=app(),reverse=graph([['t','a'],['a','s']]);
 assert.equal(drain(run,reverse,options()).paths.length,0);
 const both=drain(run,reverse,options({direction:'both'}));assert.deepEqual(both.paths[0].nodes,['s','a','t']);assert.deepEqual(both.paths[0].steps.map(s=>s.members[0]),['e1','e0']);
 const chain=graph([['s','a'],['a','b'],['b','t']]);assert.equal(drain(run,chain,options({hops:2})).status,'hop_limit');
 assert.equal(drain(run,chain,options(),{work:2}).status,'work_limit');
 assert.equal(drain(run,chain,options(),{queue:2}).status,'memory_limit');
 assert.equal(drain(run,chain,options(),{predecessors:1}).status,'memory_limit');
 assert.equal(drain(run,chain,options({from:'missing'})).status,'invalid');assert.equal(drain(run,chain,options({from:'t'})).status,'invalid');
 const many=graph(Array.from({length:8},(_,i)=>[['s','m'+i],['m'+i,'t']]).flat());const limited=drain(run,many,options());assert.equal(limited.status,'result_limit');assert.equal(limited.paths.length,5);
 assert.ok(limited.work<=20000&&limited.visited<=2000);
 const tooBig=graph([],Array.from({length:2001},(_,i)=>'n'+i));assert.equal(drain(run,tooBig,options()).status,'memory_limit');
});

test('dense bounded graphs yield cooperatively and stop without unbounded enumeration',()=>{
 const run=app(),edges=[];
 for(let i=0;i<100;i++)for(let j=0;j<50;j++)edges.push(['n'+i,'n'+(j+100)]);
 const view=graph(edges,['s','t']);
 run(`var denseIterator=networkMapPathSearch(${JSON.stringify(view)},${JSON.stringify(options())});var denseStep;var yields=0;do{denseStep=denseIterator.next();if(!denseStep.done)yields++}while(!denseStep.done)`);
 assert.ok(run('yields')>0);assert.ok(run('denseStep.value.work')<=20000);assert.equal(run('denseStep.value.paths.length'),0);
});

test('selected path view pauses grouping and filters without mutating the snapshot or scores',()=>{
 const run=app(),view=graph([['s','a'],['a','t'],['s','other']]);setup(run,view);
 run("networkMapFilter={search:'no-match',kind:'database',evidence:'configured',grouped:true};networkMapSecurityFilter={severity:'HIGH',findingsOnly:true};networkMapFocus={node:'other',hops:1,project:'p',workspace:'/one',before:{}};networkMapPathState.from='s';networkMapPathState.to='t';var searchRun=networkMapPathSearch(networkMapCache.view,{from:'s',to:'t',hops:4,direction:'forward',evidence:''});var step;do{step=searchRun.next()}while(!step.done);networkMapPathState.result=step.value;networkMapPathState.selected=0");
 const before=run('JSON.stringify([networkMapCache.view,networkMapFilter,networkMapSecurityFilter,networkMapFocus])');
 const display=run('networkMapDisplay(networkMapCache.view)');assert.deepEqual(Array.from(display.nodes,n=>n.id).sort(),['a','s','t']);assert.equal(display.focus,null);assert.ok(display.nodes.every(n=>n.count===1));assert.ok(display.edges.every(e=>e.path));
 run('renderNetworkMapFocus(networkMapCache.view,networkMapDisplay(networkMapCache.view))');assert.equal(run("$('#map-grouped').disabled"),true);assert.equal(run("$('#map-search').disabled"),true);
 run(`$('[data-action="infra-map-path-show"][data-path-index="0"]').focus=()=>{};$('.map-canvas').focus=()=>{};renderNetworkMapGraph=()=>{};handleNetworkMapPathAction('exit',{})`);assert.equal(run('networkMapPathState.selected'),-1);assert.equal(run('JSON.stringify([networkMapCache.view,networkMapFilter,networkMapSecurityFilter,networkMapFocus])'),before);
});

test('path controls, search choices and reverse-hop evidence stay local and scoped',async()=>{
 const calls=[],run=app(async(...args)=>calls.push(args)),view=graph([['t','a','configured'],['a','s','inferred']]);view.nodes[0].name='<SCRIPT>target</SCRIPT>';setup(run,view);
 run(`renderNetworkMapGraph=()=>{};$('#map-path-status').focus=()=>{};$('[data-action="infra-map-path-search"]').focus=()=>{};networkMapPathState.from='s';networkMapPathState.to='t';networkMapPathState.direction='both';var uiSearch=networkMapPathSearch(networkMapCache.view,{from:'s',to:'t',hops:4,direction:'both',evidence:''});var uiStep;do{uiStep=uiSearch.next()}while(!uiStep.done);networkMapPathState.result=uiStep.value;networkMapPathState.run=10;`);
 run("document.querySelectorAll=selector=>selector==='[data-map-link]'?[{dataset:{mapLink:'0'},classList:{toggle(){},remove(){}}}]:[]");
 for(const language of ['en','ja']){
  run(`lang='${language}';renderNetworkMapPaths(networkMapCache.view)`);
  const html=run("$('#map-paths').innerHTML");assert.doesNotMatch(html,/<SCRIPT>/);assert.match(html,/&lt;SCRIPT&gt;/);assert.ok(html.includes(run("esc(t('mapPathScope'))")));
  run("handleNetworkMapPathAction('hop',{dataset:{pathScope:String(networkMapPathState.scope),pathRun:'10',pathIndex:'0',pathHop:'0'}})");
  assert.ok(run("$('#network-map-dialog-body').innerHTML").includes('a → s'));assert.ok(run("$('#network-map-dialog-body').innerHTML").includes(run("t('mapEvidence_inferred')")));
 }
 run("$('#network-map-dialog-title').textContent='unchanged';handleNetworkMapPathAction('hop',{dataset:{pathScope:String(networkMapPathState.scope),pathRun:'old',pathIndex:'0',pathHop:'0'}})");assert.equal(run("$('#network-map-dialog-title').textContent"),'unchanged');
 run("state.data_directory='/two';handleNetworkMapPathAction('hop',{dataset:{pathScope:String(networkMapPathState.scope),pathRun:'10',pathIndex:'0',pathHop:'0'}})");assert.equal(run("$('#network-map-dialog-title').textContent"),'unchanged');assert.deepEqual(calls,[]);
});

test('asynchronous searches cancel and reject changed publications before publishing results',async()=>{
 const run=app();setup(run,graph([['s','t']]));run(`renderNetworkMapGraph=()=>{};$('#map-path-status').focus=()=>{};$('[data-action="infra-map-path-search"]').focus=()=>{};networkMapPathState.from='s';networkMapPathState.to='t'`);
 let pending=run('startNetworkMapPaths()');run("handleNetworkMapPathAction('cancel',{});advanceTimers(0)");await pending;assert.equal(run('networkMapPathState.status'),'cancelled');assert.equal(run('networkMapPathState.result'),null);
 pending=run('startNetworkMapPaths()');run("networkMapCache.view.summary.published_at='2026-11-29T12:00:00Z';advanceTimers(0)");await pending;assert.equal(run('networkMapPathState.result'),null);
 run("renderNetworkMapPaths(networkMapCache.view);networkMapPathState.from='s';networkMapPathState.to='t'");pending=run('startNetworkMapPaths()');run('advanceTimers(0)');await pending;assert.equal(run('networkMapPathState.result.paths.length'),1);
});

test('endpoint pickers search all loaded identities while rendering only 100 choices',()=>{
 const run=app(),view=graph([],Array.from({length:2000},(_,i)=>'node'+i));setup(run,view);
 run("$('#map-path-from-search').value='';renderNetworkMapPathChoices('from')");
 assert.equal((run("$('#map-path-from-choices').innerHTML").match(/data-action="infra-map-path-pick"/g)||[]).length,100);
 run("$('#map-path-from-search').value='node1999';renderNetworkMapPathChoices('from')");
 assert.equal((run("$('#map-path-from-choices').innerHTML").match(/data-action="infra-map-path-pick"/g)||[]).length,1);
 assert.match(run("$('#map-path-from-choices').innerHTML"),/data-map-resource="node1999"/);
});
