const {test}=require('node:test');
const assert=require('node:assert/strict');
const {app}=require('../helpers/ui-test-harness.cjs');
function fixture(){return {schema:1,summary:{published_at:'2026-11-28T12:00:00Z'},nodes:[
 {id:'a',name:'api <SCRIPT>',kind:'instance',resource:'//compute/projects/example/instances/api',scope:'private',source:'inventory'},
 {id:'b',name:'worker',kind:'instance',resource:'//compute/projects/example/instances/worker',scope:'private',source:'inventory'},
 {id:'remote',name:'8.8.8.8',kind:'endpoint',ip:'8.8.8.8',public:true,scope:'public',source:'log'}],edges:[
 {id:'first',from:'a',to:'remote',kind:'observed',relation:'packet',source:'vpc_flow',protocol:'tcp',port:443,role:'request',decision:'observed',records:4,bytes:0,bytes_known:true,first_seen:'2026-11-28T11:20:00Z',last_seen:'2026-11-28T11:30:00Z'},
 {id:'second',from:'b',to:'remote',kind:'observed',relation:'packet',source:'firewall',protocol:'tcp',port:443,role:'unknown',decision:'allowed',records:3,bytes:1000,bytes_known:false,first_seen:'2026-11-28T11:00:00Z',last_seen:'2026-11-28T11:50:00Z'}]};}
function setup(run){run(`state={data_directory:'/one'};location.hash='#infrastructure/p/map';networkMapCache={project:'p',workspace:'/one',view:${JSON.stringify(fixture())}};showDialog=()=>{};var linkDisplay=networkMapDisplay(networkMapCache.view);`);}

test('grouped links retain constituent identities, time bounds and unknown byte coverage',()=>{
 const run=app();setup(run);const before=run('JSON.stringify(networkMapCache.view)');
 const edge=run('linkDisplay.edges[0]');
 assert.deepEqual(Array.from(edge.members),['first','second']);assert.equal(edge.links,2);assert.equal(edge.records,7);
 assert.equal(edge.bytes_known,false);assert.equal(edge.first_seen,'2026-11-28T11:00:00Z');assert.equal(edge.last_seen,'2026-11-28T11:50:00Z');
 for(const language of ['en','ja']){
  run(`lang='${language}';openNetworkMapLink(linkDisplay.edges[0],networkMapCache.view,linkDisplay)`);
  const html=run("$('#network-map-dialog-body').innerHTML");
  for(const key of ['mapRole_request','mapRole_unknown','mapDecision_observed','mapDecision_allowed','mapCoverageSource_vpc_flow','mapCoverageSource_firewall','mapLinkBytesUnknown','mapLinkHint'])assert.ok(html.includes(run(`esc(t('${key}'))`)),key);
  assert.match(html,/0\.00 MiB/);assert.match(html,/&lt;SCRIPT&gt;/);assert.doesNotMatch(html,/<SCRIPT>/);
 }
 assert.equal(run('JSON.stringify(networkMapCache.view)'),before);
});

test('link hit targets and keyboard controls preserve direction and evidence styling',()=>{
 const run=app();setup(run);
 const svg=run('networkMapSVG(linkDisplay)');
 assert.match(svg,/class="map-link observed" role="button" tabindex="0" aria-haspopup="dialog"/);
 assert.match(svg,/data-map-link="0"/);assert.match(svg,/class="map-link-hit"/);assert.match(svg,/vector-effect="non-scaling-stroke"/);assert.match(svg,/marker-end="url\(#map-arrow-observed\)"/);
 const first=run('networkMapCache.view.edges[0]');assert.equal(first.from,'a');assert.equal(first.to,'remote');assert.equal(first.role,'request');
 run("networkMapCache.view.edges[0].kind='configured';networkMapCache.view.edges[1].kind='inferred'");
 const mixed=run('networkMapSVG(networkMapDisplay(networkMapCache.view))');assert.match(mixed,/map-link configured/);assert.match(mixed,/map-link inferred/);
});

test('link pagination and endpoint inspection stay local and reject stale scopes',async()=>{
 const calls=[],run=app(async(...args)=>calls.push(args));setup(run);
 run("networkMapCache.view.edges=Array.from({length:125},(_,i)=>({...networkMapCache.view.edges[0],id:'edge'+i}));linkDisplay=networkMapDisplay(networkMapCache.view);openNetworkMapLink(linkDisplay.edges[0],networkMapCache.view,linkDisplay)");
 assert.equal((run("$('#network-map-dialog-body').innerHTML").match(/class="map-detail-item map-link-item"/g)||[]).length,50);
 run("$('[data-action=\"infra-map-link-next\"]').focus=()=>{}");
 await run("handleNetworkMapAction('link-next','p',{disabled:false})");assert.equal(run('networkMapLinkSelection.page'),2);
 await run("handleNetworkMapAction('link-next','p',{disabled:false})");assert.equal((run("$('#network-map-dialog-body').innerHTML").match(/class="map-detail-item map-link-item"/g)||[]).length,25);
 run("$('#network-map-dialog-title').textContent='unchanged'");
 await run("handleNetworkMapAction('link-endpoint','p',{dataset:{mapResource:'b'}})");assert.equal(run("$('#network-map-dialog-title').textContent"),'unchanged');
 await run("handleNetworkMapAction('link-endpoint','p',{dataset:{mapResource:'a'}})");assert.equal(run("$('#network-map-dialog-title').textContent"),'api <SCRIPT>');assert.equal(run('networkMapLinkSelection'),null);
 run("openNetworkMapLink(linkDisplay.edges[0],networkMapCache.view,linkDisplay);$('#network-map-dialog-title').textContent='unchanged';state.data_directory='/two'");
 await run("handleNetworkMapAction('link-endpoint','p',{dataset:{mapResource:'remote'}})");assert.equal(run("$('#network-map-dialog-title').textContent"),'unchanged');
 run("state.data_directory='/one';networkMapCache.view={...networkMapCache.view}");
 await run("handleNetworkMapAction('link-next','p',{disabled:false})");assert.equal(run('networkMapLinkContext()'),null);
 assert.deepEqual(calls,[]);
});

test('frontend-only HTTP details retain unknown backend and never invent a port or bytes',()=>{
 const run=app();setup(run);
 run("networkMapCache.view.edges=[{...networkMapCache.view.edges[0],relation:'http_frontend',protocol:'http',port:0,role:'unknown',bytes:0,bytes_known:false}];linkDisplay=networkMapDisplay(networkMapCache.view)");
 for(const language of ['en','ja']){
  run(`lang='${language}';openNetworkMapLink(linkDisplay.edges[0],networkMapCache.view,linkDisplay)`);
  const html=run("$('#network-map-dialog-body').innerHTML");assert.ok(html.includes(run("esc(t('networkMapBackendUnknown'))")));assert.ok(html.includes(run("esc(t('mapLinkBytesUnknown'))")));
  assert.doesNotMatch(html,/HTTP : 0|0\.00 MiB/);
 }
});

test('closing link details clears selection and restores focus only in the same map context',()=>{
 const run=app();setup(run);
 run("var returnedFocus=0;$('.map-link[data-map-link=\"0\"]').focus=()=>{returnedFocus++};openNetworkMapLink(linkDisplay.edges[0],networkMapCache.view,linkDisplay);$('#network-map-dialog').listeners.close();paintFrame()");
 assert.equal(run('networkMapLinkSelection'),null);assert.equal(run('returnedFocus'),1);
 run("openNetworkMapLink(linkDisplay.edges[0],networkMapCache.view,linkDisplay);$('#network-map-dialog').listeners.close();state.data_directory='/two';paintFrame()");
 assert.equal(run('returnedFocus'),1);
});
