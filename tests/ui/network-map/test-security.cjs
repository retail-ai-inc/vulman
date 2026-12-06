const {test}=require('node:test');
const assert=require('node:assert/strict');
const {app}=require('../helpers/ui-test-harness.cjs');
const published='2026-11-28T12:00:00Z';
function map(){return {schema:1,summary:{published_at:published},nodes:[{id:'a',name:'api',kind:'pod',scope:'prod',source:'inventory',resource:'//container/api'},{id:'b',name:'worker',kind:'pod',scope:'prod',source:'inventory',resource:'//container/worker'},{id:'ip',name:'8.8.8.8',kind:'endpoint',source:'log',public:true}],edges:[{from:'a',to:'ip',kind:'observed',records:2,role:'unknown'}]};}
function security(){return {schema:1,revision:'security-v1',published_at:published,matched:2,unmatched:1,findings:[{node:'a',reason:'exact_resource',finding:{id:'f1',rule:'kubernetes_exec',severity:'HIGH',confidence:'high',score:70,occurrences:1,last_seen:published}},{node:'b',reason:'exact_resource',finding:{id:'f2',rule:'secret',severity:'LOW',confidence:'high',score:40,last_seen:published}},{reason:'identity_unavailable',finding:{id:'old',rule:'secret',severity:'HIGH',confidence:'medium',score:68,last_seen:published}}]};}
function setup(run){run(`state={data_directory:'/one'};location.hash='#infrastructure/p/map';networkMapCache={project:'p',workspace:'/one',view:${JSON.stringify(map())}};networkMapSecurity={project:'p',workspace:'/one',data:${JSON.stringify(security())}};showDialog=()=>{};`);}

test('security filters use backend exact associations without propagating findings to neighbors',()=>{
 const run=app();setup(run);const before=run('JSON.stringify(networkMapSecurity.data)');
 const display=run('networkMapDisplay(networkMapCache.view)');
 assert.equal(display.nodes.find(n=>n.kind==='pod').security.length,2);
 assert.equal(display.nodes.find(n=>n.kind==='endpoint').security.length,0);
 run("networkMapSecurityFilter={severity:'HIGH',findingsOnly:true}");
 const filtered=run('networkMapDisplay(networkMapCache.view)');
 assert.equal(filtered.nodes.length,1);assert.equal(filtered.nodes[0].members[0],'a');assert.equal(filtered.edges.length,0);
 assert.equal(filtered.nodes[0].security[0].finding.score,70);
 run("networkMapSecurityFilter={severity:'',findingsOnly:true}");
 assert.equal(run('networkMapDisplay(networkMapCache.view,{search:"",kind:"",evidence:"",grouped:false}).nodes.length'),2);
 assert.equal(run('JSON.stringify(networkMapSecurity.data)'),before);
});

test('security badges and finding dialogs are accessible, escaped and localized',async()=>{
 const calls=[],run=app(async(...args)=>calls.push(args));setup(run);
 run("networkMapCache.view.nodes[0].name='<SCRIPT>api</SCRIPT>';networkMapSecurity.data.findings[0].finding.artifact={advisory:'<IMG>bad',digest:'sha256:example',package:'<SCRIPT>package</SCRIPT>'}");
 for(const language of ['en','ja']){
  run(`lang='${language}';renderNetworkMapSecurity(networkMapCache.view)`);
  const panel=run("$('#map-security').innerHTML");assert.ok(panel.includes(run("t('mapSecurityHint')")));assert.match(panel,/map-security-severity/);
  const svg=run('networkMapSVG(networkMapDisplay(networkMapCache.view))');assert.match(svg,/class="map-security-badge high" role="button" tabindex="0"/);assert.match(svg,/data-map-security-node/);assert.doesNotMatch(svg,/<SCRIPT>/);
  run("openNetworkMapSecurityList(['a'])");
  let html=run("$('#network-map-dialog-body').innerHTML");assert.match(html,/&lt;IMG&gt;bad/);assert.ok(html.includes(run("t('mapSecurityAssociation')")));
  await run("handleNetworkMapAction('security-finding','p',{dataset:{mapFinding:'f1',mapSecurityRevision:'security-v1'}})");
  html=run("$('#network-map-dialog-body').innerHTML");assert.doesNotMatch(html,/<SCRIPT>|<IMG>/);assert.match(html,/&lt;SCRIPT&gt;package/);assert.ok(html.includes(run("t('mapSecurityHistory')")));
  await run("handleNetworkMapAction('security-gaps','p',{})");
  html=run("$('#network-map-dialog-body').innerHTML");assert.ok(html.includes(run("t('mapSecurityReason_identity_unavailable')")));
 }
 run("$('#network-map-dialog-body').innerHTML='unchanged';state.data_directory='/two'");
 await run("handleNetworkMapAction('security-finding','p',{dataset:{mapFinding:'f1',mapSecurityRevision:'security-v1'}})");assert.equal(run("$('#network-map-dialog-body').innerHTML"),'unchanged');
 assert.deepEqual(calls,[]);
});

test('finding revisions refresh only the security overlay; progress polling and filters stay local',async()=>{
 const calls=[];const run=app(async(name)=>{calls.push(name);assert.equal(name,'main.Desktop.NetworkMapSecurity');return security();});setup(run);
 run(`networkMapSecurity=null;var graphDraws=0;renderNetworkMapGraph=()=>{graphDraws++};var securityProject={id:'p',revision:1,network_map:{published_at:'${published}',findings_revision:1,revision:1}};`);
 await run('loadNetworkMapSecurity(securityProject)');assert.equal(calls.length,1);
 run('securityProject.network_map.revision=2');await run('loadNetworkMap(securityProject)');await Promise.resolve();assert.equal(calls.length,1);assert.equal(run('graphDraws'),1);
 run('securityProject.network_map.findings_revision=2');await run('loadNetworkMapSecurity(securityProject)');assert.equal(calls.length,2);
 run("networkMapSecurityFilter.severity='HIGH';renderNetworkMapSecurity(networkMapCache.view)");assert.equal(calls.length,2);
 assert.ok(calls.every(name=>!name.endsWith('.NetworkMap')));
});

test('overlay responses cannot cross workspaces, publications or projects',async()=>{
 let resolve;const run=app(()=>new Promise(done=>resolve=done));setup(run);
 run(`networkMapSecurity=null;renderNetworkMapGraph=()=>{throw new Error('stale redraw')};var securityProject={id:'p',network_map:{published_at:'${published}'}};`);
 let pending=run('loadNetworkMapSecurity(securityProject)');run("state.data_directory='/two'");resolve(security());await pending;assert.equal(run('networkMapSecurity'),null);
 run("state.data_directory='/one'");pending=run('loadNetworkMapSecurity(securityProject)');run("networkMapCache.view.summary.published_at='2026-11-29T12:00:00Z'");resolve(security());await pending;assert.equal(run('networkMapSecurity'),null);
 run(`networkMapCache.view.summary.published_at='${published}'`);pending=run('loadNetworkMapSecurity(securityProject)');run("location.hash='#infrastructure/other/map'");resolve(security());await pending;assert.equal(run('networkMapSecurity'),null);
});
