const {test}=require('node:test');
const assert=require('node:assert/strict');
const {app}=require('../helpers/ui-test-harness.cjs');

function fixture(){return {schema:1,summary:{revision:3,status:'complete',nodes:3,edges:2,published_at:'2026-11-28T12:00:00Z',progress:{}},nodes:[
 {id:'vm',kind:'instance',name:'payments',scope:'private',resource:'//compute/instance',source:'inventory',as_of:'2026-11-28T12:00:00Z'},
 {id:'ip',kind:'endpoint',name:'10.2.0.4',ip:'10.2.0.4',scope:'private',source:'log',as_of:'2026-11-28T11:00:00Z'},
 {id:'remote',kind:'endpoint',name:'8.8.8.8',ip:'8.8.8.8',scope:'public',public:true,source:'log',as_of:'2026-11-28T11:00:00Z'}],edges:[
 {id:'configured',from:'vm',to:'ip',kind:'configured',relation:'assigned_ip',source:'inventory',records:0},
 {id:'observed',from:'ip',to:'remote',kind:'observed',relation:'packet',source:'vpc_flow',protocol:'tcp',port:443,role:'unknown',records:12,bytes:1000}
 ]};}

test('map navigation keeps exactly one current tab across all three infrastructure views',()=>{
 const run=app();
 for(const view of ['','exposure','map']){
  const html=run(`networkMapTabs({id:'project'},'${view}')`);
  assert.equal((html.match(/aria-current="page"/g)||[]).length,1);
  assert.equal((html.match(/<a /g)||[]).length,3);
  assert.match(html,new RegExp(`aria-current="page" href="#infrastructure/project${view?'/'+view:''}"`));
 }
 run("location.hash='#infrastructure/project/map'");assert.equal(run('infrastructureSelection()'),'project');
});

test('map grouping and filters preserve configured and observed evidence without manufacturing traffic',()=>{
 const run=app();run(`var mapView=${JSON.stringify(fixture())}`);
 const display=JSON.parse(JSON.stringify(run("networkMapDisplay(mapView,{search:'',kind:'',evidence:'',grouped:true})")));
 assert.equal(display.nodes.length,3);assert.equal(display.edges.length,2);
 assert.equal(display.edges.find(edge=>edge.kind==='configured').records,0);
 const observed=run("networkMapDisplay(mapView,{search:'',kind:'',evidence:'observed',grouped:false})");
 assert.equal(observed.edges.length,1);assert.equal(observed.edges[0].role,'unknown');
 assert.equal(run("networkMapDisplay(mapView,{search:'no such resource',kind:'',evidence:'',grouped:true}).nodes.length"),0);
});

test('load balancing filters and localized searches find components without merging identities',()=>{
 const run=app(),view=fixture();
 view.nodes.push(...['forwarding_rule','proxy','url_map','backend'].map((kind,index)=>({id:'lb'+index,kind,name:'component-'+index,scope:'global'})),{id:'unrelated',kind:'database',name:'private-db'});
 view.edges=[{id:'backend',from:'lb0',to:'vm',kind:'configured',relation:'backend',source:'inventory'}];
 run(`var lbView=${JSON.stringify(view)};var beforeLB=JSON.stringify(lbView)`);
 for(const language of ['en','ja']){
  run(`lang='${language}'`);
  for(const search of ['', 'load balancer', run("t('mapKind_load_balancing')")]){
   const display=run(`networkMapDisplay(lbView,{search:${JSON.stringify(search)},kind:'load_balancing',evidence:'',grouped:true})`);
   assert.deepEqual(Array.from(display.nodes).flatMap(node=>Array.from(node.members)).sort(),['lb0','lb1','lb2','lb3','vm'].sort());
   assert.equal(display.edges.length,1);assert.equal(display.edges[0].kind,'configured');
  }
  assert.equal(run("networkMapNeighborhood(lbView,{search:'',kind:'load_balancing',evidence:''},{node:'vm',hops:1}).distance.has('lb0')"),true);
  assert.ok(run("t('mapKind_forwarding_rule')").includes(language==='en'?'Load balancer':'ロードバランサー'));
 }
 assert.equal(run('JSON.stringify(lbView)'),run('beforeLB'));
});

test('bounded load balancing view keeps frontends ahead of large backend inventories',()=>{
 const run=app(),view=fixture();
 view.nodes=Array.from({length:100},(_,index)=>({id:'backend'+index,kind:'backend',name:'backend-'+index,scope:'global'}));
 view.nodes.push({id:'frontend',kind:'forwarding_rule',name:'frontend',scope:'global'});view.edges=[];
 run(`var lbView=${JSON.stringify(view)}`);
 const display=run("networkMapDisplay(lbView,{search:'',kind:'load_balancing',evidence:'',grouped:false})");
 assert.equal(display.nodes.length,80);assert.equal(display.nodes[0].id,'frontend');assert.equal(display.truncated,true);
});

test('map SVG and help remain escaped, localized and explicit about uncertainty',()=>{
 const run=app();const view=fixture();view.nodes[0].name='<SCRIPT>bad</SCRIPT>';view.nodes[0].scope='\"<IMG>';
 run(`var mapView=${JSON.stringify(view)}`);
 for(const language of ['en','ja']){
  run(`lang='${language}'`);
  const svg=run("networkMapSVG(networkMapDisplay(mapView,{search:'',kind:'',evidence:'',grouped:false}))");
  assert.doesNotMatch(svg,/<SCRIPT|<IMG/);assert.match(svg,/&lt;SCRIPT/);
  assert.match(svg,/map-link configured/);assert.match(svg,/map-link observed/);assert.match(svg,/data-map-node/);
  const header=run("networkMapHeaderHTML({id:'p',network_map:{status:'partial',inventory:'permission_denied',progress:{}}})");
  assert.ok(header.includes(run("t('networkMapPartial')")));
  run('showDialog=()=>{};openNetworkMapInfo()');const help=run("$('#network-map-dialog-body').innerHTML");
  assert.ok(help.includes(run("t('networkMapHelpPrivacy')")));
  assert.ok(help.includes(run("t('networkMapHelpCoverage')")));
  assert.notEqual(run("t('networkMapHelpPrivacy')"),'networkMapHelpPrivacy');
 }
});

test('map loading cannot cross workspaces and progress-only polling does not reload or redraw the graph',async()=>{
 let resolve;let calls=0;const view=fixture();
 const run=app(()=>{calls++;return new Promise(done=>{resolve=done;});});
 run("state={data_directory:'/one'};location.hash='#infrastructure/p/map';var project={id:'p',network_map:{revision:1}};renderNetworkMapGraph=()=>{throw new Error('unexpected redraw')};");
 const pending=run('loadNetworkMap(project)');run("state.data_directory='/two'");resolve(view);await pending;
 assert.equal(run('networkMapCache'),null);
 run(`networkMapCache={project:'p',view:${JSON.stringify(view)}};project.network_map={revision:8,published_at:'2026-11-28T12:00:00Z',status:'running'};`);
 await run('loadNetworkMap(project)');assert.equal(calls,1);assert.equal(run('networkMapCache.view.summary.status'),'running');
});

test('map refresh passes only project identity and explicit resume intent',async()=>{
 const calls=[];const run=app(async(...args)=>{calls.push(args);});
 run("pollInfrastructure=async()=>{};var mapButton={disabled:false};");
 await run("handleNetworkMapAction('refresh','p',mapButton)");
 await run("handleNetworkMapAction('resume','p',mapButton)");
 await run("handleNetworkMapAction('cancel','p',mapButton)");
 assert.deepEqual(JSON.parse(JSON.stringify(calls)),[['main.Desktop.RefreshNetworkMap','p',false],['main.Desktop.RefreshNetworkMap','p',true],['main.Desktop.CancelNetworkMap','p']]);
 assert.equal(run('mapButton.disabled'),false);
});

test('map header distinguishes an unpublished interrupted update and uses the newest revision',()=>{
 const run=app();
 const current={revision:2,status:'interrupted',can_resume:true,nodes:0,edges:0,progress:{phase:'logs',nodes:192,records:0,bytes:1024}};
 for(const language of ['en','ja']){
  run(`lang='${language}'`);
  run(`var mapProject={id:'p',network_map:${JSON.stringify(current)}};`);
  const html=run('networkMapHeaderHTML(mapProject)');
  assert.ok(html.includes(run("t('networkMapInterruptedFirst')")));
  assert.ok(!html.includes(run("t('networkMapInterrupted')")));
  assert.match(html,/data-action="infra-map-resume"/);
  assert.doesNotMatch(html,/class="map-legend"/);
  const updated=run(`networkMapHeaderHTML(mapProject,{revision:3,status:'complete',published_at:'2026-11-28T12:00:00Z',nodes:42,edges:60})`);
  assert.match(updated,/<strong>42<\/strong>/);
  assert.doesNotMatch(updated,/data-action="infra-map-resume"/);
 }
});

test('compact node details remain escaped, bounded and isolated from other information dialogs',()=>{
 const run=app();const view=fixture();
 view.nodes[0].name='<SCRIPT>private</SCRIPT>';view.nodes[0].resource='//example/"<IMG>';
 view.edges[0].decision='unknown';view.edges[0].first_seen=view.edges[0].last_seen='2026-11-28T12:00:00Z';
 run(`showDialog=()=>{};var detailView=${JSON.stringify(view)};$('#database-info-body').innerHTML='database details';`);
 for(const language of ['en','ja']){
  run(`lang='${language}';openNetworkMapNode({id:'vm',label:'<SCRIPT>private</SCRIPT>'},detailView)`);
  const html=run("$('#network-map-dialog-body').innerHTML");
  assert.match(html,/&lt;SCRIPT&gt;/);assert.doesNotMatch(html,/<SCRIPT|<IMG/);
  assert.ok(html.includes(run("t('mapDecision_unknown')")));
  assert.match(html,/map-detail-section/);
  assert.equal(run("$('#database-info-body').innerHTML"),'database details');
 }
 const large={nodes:Array.from({length:110},(_,i)=>({id:'n'+i,name:'resource'+i,kind:'instance',source:'inventory'})),edges:[]};
 run(`var largeView=${JSON.stringify(large)};openNetworkMapNode({label:'Group',members:largeView.nodes.map(n=>n.id)},largeView)`);
 const html=run("$('#network-map-dialog-body').innerHTML");
 assert.equal((html.match(/class="map-detail-item"/g)||[]).length,100);
 assert.ok(html.includes(run("t('networkMapDetailLimited')")));
});

test('map empty states distinguish unpublished, published-empty and filtered maps',()=>{
 const run=app();
 run("location.hash='#infrastructure/p/map';networkMapCache={view:{nodes:[],edges:[],summary:{status:'interrupted',can_resume:true}}};renderNetworkMapGraph()");
 assert.ok(run("$('#network-map-content').innerHTML").includes(run("t('networkMapResumeHint')")));
 assert.equal(run("$('.map-controls').hidden"),true);
 run("networkMapCache.view.summary={status:'complete',published_at:'2026-11-28T12:00:00Z'};renderNetworkMapGraph()");
 assert.ok(run("$('#network-map-content').innerHTML").includes(run("t('networkMapEmptyPublished')")));
 run(`networkMapCache.view=${JSON.stringify(fixture())};networkMapFilter.search='no match';renderNetworkMapGraph()`);
 assert.ok(run("$('#network-map-content').innerHTML").includes(run("t('networkMapFilterHint')")));
 assert.equal(run("$('.map-controls').hidden"),false);
});

test('coverage explains limits, sources and unknown backends without fabricating legacy counts',()=>{
 const run=app();
 const summary={status:'partial',inventory:'complete',logs:'limit',progress:{records:10,nodes:4,edges:3,bytes:1024,pages:4},coverage:{version:1,stop:'event_limit',limits:{events:10,bytes:67108864,nodes:2000,edges:5000,pages:256,minutes:5},sources:{http_lb:{read:10,mapped:9,skipped:1,unknown_backend:2}},skips:{invalid_server_address:1}}};
 run(`var coverageSummary=${JSON.stringify(summary)};`);
 for(const language of ['en','ja']){
  run(`lang='${language}'`);
  const html=run('networkMapCoverageHTML(coverageSummary)');
  for(const key of ['mapCoverageStop_event_limit','mapCoverageSource_http_lb','networkMapBackendUnknown','mapSkip_invalid_server_address','mapCoverageCountsHint']) assert.ok(html.includes(run(`t('${key}')`)));
  assert.match(html,/64\.00 MiB/);
  const legacy=run("networkMapCoverageHTML({status:'complete'})");
  assert.ok(legacy.includes(run("t('mapCoverageLegacy')")));
  assert.doesNotMatch(legacy,/<table/);
 }
});

test('frontend-only links label backend uncertainty in the graph and detail popup',()=>{
 const run=app(),view=fixture();
 view.edges=[{id:'frontend',from:'remote',to:'vm',kind:'observed',relation:'http_frontend',source:'http_lb',protocol:'http',port:0,role:'unknown',decision:'unknown',records:2}];
 run(`showDialog=()=>{};var frontendView=${JSON.stringify(view)};`);
 for(const language of ['en','ja']){
  run(`lang='${language}'`);
  const svg=run("networkMapSVG(networkMapDisplay(frontendView,{search:'',kind:'',evidence:'',grouped:false}))");
  assert.ok(svg.includes(run("t('mapFrontendShort')")));
  run("openNetworkMapNode({id:'remote',label:'Client'},frontendView)");
  assert.ok(run("$('#network-map-dialog-body').innerHTML").includes(run("t('networkMapBackendUnknown')")));
 }
});

test('focus traverses actual links in either direction with bounded hops and evidence filters',()=>{
 const run=app(),view=fixture();
 view.nodes.push({id:'far',kind:'database',name:'far'},{id:'isolated',kind:'instance',name:'isolated'});
 view.edges.push({id:'incoming',from:'far',to:'remote',kind:'observed',relation:'packet',protocol:'tcp',port:443}, {id:'cycle',from:'remote',to:'ip',kind:'observed',relation:'packet'});
 const original=JSON.stringify(view);
 run(`var focusView=${original};var focusFilter={search:'',kind:'',evidence:'',grouped:true};`);
 const ids=expression=>Array.from(run(expression),node=>node.id).sort();
 assert.deepEqual(ids("networkMapDisplay(focusView,focusFilter,{node:'ip',hops:1}).nodes"),['ip','remote','vm']);
 assert.deepEqual(ids("networkMapDisplay(focusView,focusFilter,{node:'ip',hops:2}).nodes"),['far','ip','remote','vm']);
 assert.equal(run("networkMapDisplay(focusView,focusFilter,{node:'ip',hops:2}).nodes[0].id"),'ip');
 assert.equal(run("networkMapDisplay(focusView,focusFilter,{node:'ip',hops:2}).nodes.every(n=>n.count===1)"),true);
 assert.deepEqual(ids("networkMapDisplay(focusView,{...focusFilter,evidence:'observed'},{node:'ip',hops:2}).nodes"),['far','ip','remote']);
 assert.deepEqual(ids("networkMapDisplay(focusView,{...focusFilter,kind:'database'},{node:'ip',hops:2}).nodes"),['ip']);
 assert.equal(run("networkMapDisplay(focusView,focusFilter,{node:'isolated',hops:2}).neighborCount"),0);
 const edge=run("networkMapDisplay(focusView,focusFilter,{node:'ip',hops:1}).edges.find(e=>e.id==='observed')");
 assert.equal(edge.from,'ip');assert.equal(edge.to,'remote');assert.equal(edge.role,'unknown');
 assert.equal(run('JSON.stringify(focusView)'),original);
});

test('focus retains the anchor and nearest neighbors under node and edge display limits',()=>{
 const run=app();
 const view={nodes:[{id:'anchor',name:'zzzz',kind:'endpoint'},{id:'near',name:'zzzz',kind:'endpoint'}],edges:[{from:'anchor',to:'near',kind:'configured',relation:'contains'}]};
 for(let i=0;i<100;i++){
  view.nodes.push({id:'n'+i,name:'a'+i,kind:'database'});
  for(let port=1;port<=3;port++) view.edges.push({from:'near',to:'n'+i,kind:'observed',relation:'packet',protocol:'tcp',port});
 }
 run(`var limited=${JSON.stringify(view)};var focused=networkMapDisplay(limited,{search:'',kind:'',evidence:'',grouped:true},{node:'anchor',hops:2})`);
 assert.equal(run('focused.nodes.length'),80);assert.equal(run('focused.edges.length'),180);
 assert.equal(run('focused.nodes[0].id'),'anchor');assert.equal(run('focused.nodes[1].id'),'near');
 assert.equal(run('focused.nodes[0].focused'),true);assert.equal(run('focused.neighborCount'),101);
 assert.equal(run('focused.truncated'),true);assert.equal(run('focused.edges[0].from'),'anchor');
 assert.equal(run('focused.edges.every(e=>focused.nodes.some(n=>n.id===e.from)&&focused.nodes.some(n=>n.id===e.to))'),true);
});

test('focus actions stay local, restore filters and reject stale project, workspace and publication context',async()=>{
 const calls=[],run=app(async(...args)=>{calls.push(args);});
 run(`state={data_directory:'/one'};location.hash='#infrastructure/p/map';networkMapCache={project:'p',workspace:'/one',view:${JSON.stringify(fixture())}};networkMapFilter={search:'payments',kind:'instance',evidence:'configured',grouped:true};renderNetworkMapGraph=()=>{};var focusButtonFixture={dataset:{mapResource:'vm',mapProject:'p',mapPublished:networkMapCache.view.summary.published_at}};`);
 for(const selector of ['[data-action="infra-map-unfocus"]','.map-canvas','[data-action="infra-map-hop"][data-hops="2"]']) run(`$(${JSON.stringify(selector)}).focus=()=>{}`);
 await run("handleNetworkMapAction('focus','p',focusButtonFixture)");
 assert.equal(run('networkMapFocus.node'),'vm');assert.equal(run('networkMapFilter.search'),'');assert.equal(run('networkMapFilter.kind'),'');
 assert.equal(run('networkMapFilter.evidence'),'configured');assert.equal(run('networkMapFilter.grouped'),true);
 await run("handleNetworkMapAction('hop','p',{dataset:{hops:'2'}})");assert.equal(run('networkMapFocus.hops'),2);
 await run("handleNetworkMapAction('hop','p',{dataset:{hops:'99'}})");assert.equal(run('networkMapFocus.hops'),2);
 run("focusNetworkMapResource('ip','p',focusButtonFixture.dataset.mapPublished)");
 await run("handleNetworkMapAction('unfocus','p',{})");
 assert.deepEqual(JSON.parse(run('JSON.stringify(networkMapFilter)')),{search:'payments',kind:'instance',evidence:'configured',grouped:true});
 assert.equal(run('networkMapFocus'),null);
 assert.equal(run("focusNetworkMapResource('vm','other',focusButtonFixture.dataset.mapPublished)"),false);
 assert.equal(run("focusNetworkMapResource('vm','p','old-publication')"),false);
 assert.equal(run("focusNetworkMapResource('missing','p',focusButtonFixture.dataset.mapPublished)"),false);
 run("state.data_directory='/two'");assert.equal(run("focusNetworkMapResource('vm','p',focusButtonFixture.dataset.mapPublished)"),false);
 run("state.data_directory='/one';location.hash='#infrastructure/other/map'");assert.equal(run("focusNetworkMapResource('vm','p',focusButtonFixture.dataset.mapPublished)"),false);
 await run("handleNetworkMapAction('unexpected','p',{})");assert.deepEqual(calls,[]);
});

test('focused controls and grouped resource actions are escaped and localized',()=>{
 const run=app(),view=fixture();view.nodes[0].name='<SCRIPT>anchor</SCRIPT>';
 run(`state={data_directory:'/one'};location.hash='#infrastructure/p/map';networkMapCache={project:'p',workspace:'/one',view:${JSON.stringify(view)}};showDialog=()=>{};`);
 for(const language of ['en','ja']){
  run(`lang='${language}';focusNetworkMapResource('vm','p',networkMapCache.view.summary.published_at);renderNetworkMapFocus(networkMapCache.view,networkMapDisplay(networkMapCache.view))`);
  const html=run("$('#map-focus-bar').innerHTML");assert.doesNotMatch(html,/<SCRIPT>/);assert.match(html,/&lt;SCRIPT&gt;/);
  for(const key of ['mapFocusBack','mapFocusHint','mapFocusHop1','mapFocusHop2']) assert.ok(html.includes(run(`t('${key}')`)));
  assert.equal(run("$('#map-grouped').disabled"),true);assert.equal(run("$('#map-grouped').checked"),false);
  run("openNetworkMapNode({label:'Group',members:['vm','ip']},networkMapCache.view)");
  const detail=run("$('#network-map-dialog-body').innerHTML");assert.equal((detail.match(/data-action="infra-map-focus"/g)||[]).length,2);
  assert.match(detail,/data-map-resource="vm"/);assert.match(detail,/data-map-resource="ip"/);
  run('clearNetworkMapFocus();renderNetworkMapFocus(networkMapCache.view,networkMapDisplay(networkMapCache.view))');
  assert.equal(run("$('#map-grouped').disabled"),false);assert.equal(run("$('#map-focus-bar').hidden"),true);
 }
});

function changesFixture() {
 const view=fixture();
 const previous='2026-11-27T12:00:00Z',current=view.summary.published_at;
 view.changes={version:1,status:'compared',previous:{published_at:previous},current:{published_at:current},inventory_comparable:true,logs_comparable:false,nodes:[
  {id:'vm',status:'changed',comparable:true,fields:['ip','public'],before:{...view.nodes[0],name:'Old <SCRIPT>name</SCRIPT>',ip:'10.0.0.2',public:false},after:{...view.nodes[0],ip:'8.8.8.8',public:true}},
  {id:'remote',status:'first_observed',comparable:false,after:view.nodes[2]},
  {id:'gone',status:'not_observed',comparable:false,before:{id:'gone',kind:'instance',name:'Previous worker',source:'inventory'}}],edges:[
  {id:'prior-link',status:'not_observed',comparable:false,before:{id:'prior-link',from:'vm',to:'gone',kind:'observed',relation:'packet',source:'vpc_flow',protocol:'tcp',port:443,role:'unknown',decision:'unknown'}}]};
 return view;
}

test('changes panel localizes coverage caveats, baseline availability and filtered before/after entries',()=>{
 const run=app();run(`var changeView=${JSON.stringify(changesFixture())}`);
 for(const language of ['en','ja']) {
  run(`lang='${language}';renderNetworkMapChanges(changeView)`);
  const html=run("$('#map-changes').innerHTML");
  for(const key of ['mapChangesCaution','mapChangesComparable','mapChangesLimited','mapChange_first_observed','mapChange_not_observed'])assert.ok(html.includes(run(`t('${key}')`)));
  assert.doesNotMatch(html,/<SCRIPT/);assert.match(html,/data-map-resource="gone"/);
  run("networkMapChangeFilter={search:'worker',type:'edge',status:'not_observed'};renderNetworkMapChanges(changeView)");
  const filtered=run("$('#map-changes').innerHTML");assert.match(filtered,/data-map-resource="prior-link"/);assert.doesNotMatch(filtered,/data-map-resource="vm"/);
  run("networkMapChangeFilter={search:'',type:'',status:''};renderNetworkMapChanges({...changeView,changes:{version:1,status:'settings_changed'}})");
  assert.ok(run("$('#map-changes').innerHTML").includes(run("t('mapChangesSettings')")));
  run('renderNetworkMapChanges({...changeView,changes:null})');assert.ok(run("$('#map-changes').innerHTML").includes(run("t('mapChangesBaseline')")));
 }
});

test('change pagination and details are local, bounded, escaped and reject stale context',async()=>{
 const calls=[],run=app(async(...args)=>calls.push(args));
 run(`state={data_directory:'/one'};location.hash='#infrastructure/p/map';networkMapCache={project:'p',workspace:'/one',view:${JSON.stringify(changesFixture())}};showDialog=()=>{};`);
 for(const language of ['en','ja']) {
  run(`lang='${language}';var changeTarget={dataset:{mapResource:'vm',mapKind:'node',mapPublished:networkMapCache.view.changes.current.published_at}};openNetworkMapChange(changeTarget)`);
  const html=run("$('#network-map-dialog-body').innerHTML");assert.match(html,/Old &lt;SCRIPT&gt;name&lt;\/SCRIPT&gt;/);assert.doesNotMatch(html,/<SCRIPT/);
  for(const key of ['mapChangesBefore','mapChangesAfter','mapChangesCaution','mapField_public','mapFocusAction'])assert.ok(html.includes(run(`esc(t('${key}'))`)),key);
  run("openNetworkMapChange({dataset:{...changeTarget.dataset,mapResource:'gone'}})");assert.doesNotMatch(run("$('#network-map-dialog-body').innerHTML"),/data-action="infra-map-focus"/);
 }
 run("$('#network-map-dialog-title').textContent='unchanged';changeTarget.dataset.mapPublished='stale';openNetworkMapChange(changeTarget)");
 assert.equal(run("$('#network-map-dialog-title').textContent"),'unchanged');
 run("networkMapCache.view.changes.nodes=Array.from({length:125},(_,i)=>({id:'n'+i,status:'first_observed',after:{name:'sample'+i}}));networkMapCache.view.changes.edges=[];renderNetworkMapChanges(networkMapCache.view)");
 assert.equal((run("$('#map-changes').innerHTML").match(/data-action="infra-map-change"/g)||[]).length,50);
 run("$('[data-action=\"infra-map-changes-next\"]').focus=()=>{}");
 await run("handleNetworkMapAction('changes-next','p',{disabled:false})");
 assert.equal(run('networkMapChangePage'),2);
 await run("handleNetworkMapAction('changes-next','p',{disabled:false})");
 assert.equal((run("$('#map-changes').innerHTML").match(/data-action="infra-map-change"/g)||[]).length,25);
 run("state.data_directory='/two'");await run("handleNetworkMapAction('changes-next','p',{disabled:false})");assert.equal(run('networkMapChangePage'),3);
 assert.deepEqual(calls,[]);
});

test('graph change markers never add absent resources or relabel link evidence',()=>{
 const run=app();run(`var changedGraph=${JSON.stringify(changesFixture())};var changedDisplay=networkMapDisplay(changedGraph,{search:'',kind:'',evidence:'',grouped:false})`);
 assert.equal(run('changedDisplay.nodes.length'),3);
 assert.equal(run("changedDisplay.nodes.some(node=>node.id==='gone')"),false);
 assert.equal(run("changedDisplay.nodes.find(node=>node.id==='vm').change"),'changed');
 const svg=run('networkMapSVG(changedDisplay)');assert.match(svg,/map-node-change/);assert.match(svg,/map-link configured/);assert.match(svg,/map-link observed/);
});
