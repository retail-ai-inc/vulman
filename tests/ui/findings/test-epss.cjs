const {test}=require('node:test');
const assert=require('node:assert/strict');
const {app}=require('../helpers/ui-test-harness.cjs');

test('EPSS renders zero, missing, percentile and dated stale data distinctly in both languages',()=>{
 const run=app();
 run(`var view={initialized:true,records:[{cve:'CVE-2026-10000',probability:0,percentile:0,score_date:'2020-01-01',model:'v2026.06.15',source:'FIRST EPSS'},{cve:'CVE-2026-10001',probability:0.000001,percentile:0.8,score_date:'2020-01-01',model:'model',source:'FIRST EPSS'}]};`);
 for(const language of ['en','ja']){
  run(`lang='${language}'`);
  const html=run("epssFindingsHTML(view,['CVE-2026-10000','CVE-2026-10001','CVE-2026-10002'])");
  assert.match(html,/>0%<\/dd>/);assert.match(html,/&lt;0.01%/);
  assert.ok(html.includes(run("t('epssUnavailable')")));
  assert.ok(html.includes(run("t('epssStale')")));
  assert.match(html,/2020-01-01/);assert.match(html,/FIRST EPSS/);
  assert.ok(html.includes(run("t('epssFindingHint')")));
 }
 assert.deepEqual(JSON.parse(run("JSON.stringify(epssFindingIDs({id:'GHSA-example',aliases:['CVE-2026-10000','CVE-2026-10000','prefix CVE-2026-10001','CVE-2026-10002<script>']}))")),['CVE-2026-10000']);
 assert.equal(run("epssPlaceholderHTML({rule:'secret'})"),'');
 assert.match(run("epssFindingsHTML({initialized:false,records:[]},['CVE-2026-10000'])"),/data-action="configure-epss"/);
});

test('EPSS detail loading is local, ignores stale responses, and never changes finding scores',async()=>{
 let resolve;const calls=[];
 const run=app((name,...args)=>{calls.push([name,...args]);return new Promise(done=>{resolve=done;});});
 run("state={data_directory:'workspace'};location.hash='#infrastructure/p';$('#detail-dialog').open=true;var finding={id:'image',score:80,artifact:{advisory:'CVE-2026-10000'}};");
 const pending=run('loadEPSSForFinding(finding)');
 assert.deepEqual(JSON.parse(JSON.stringify(calls)),[['main.Desktop.EPSSForCVEs',['CVE-2026-10000']]]);
 run("state.data_directory='other';$('#epss-finding').innerHTML='current workspace'");
 resolve({initialized:true,records:[{cve:'CVE-2026-10000',probability:0.99,percentile:0.99}]});await pending;
 assert.equal(run("$('#epss-finding').innerHTML"),'current workspace');
 assert.equal(run('finding.score'),80);
});

test('EPSS panels use compact database controls, independent progress, localization and escaping',()=>{
 const run=app();
 run("state={settings:{epss_update_schedule:'off'},epss_database:{running:true,phase:'importing',downloaded:2000,download_total:4000,imported:512}};");
 for(const language of ['en','ja']){
  run(`lang='${language}'`);
  const panel=run("localDatabaseSettingsHTML('epss')");
  assert.match(panel,/name="epss_update_schedule"/);
  assert.match(panel,/<option value="off" selected>/);
  assert.match(panel,/data-action="stop-epss-database"/);
  assert.equal((panel.match(/<progress /g)||[]).length,2);
  assert.ok(run("epssDatabaseStatusHTML({phase:'failed',error_message:{code:'epss_invalid_feed'}})").includes(run("t('error_epss_invalid_feed')")));
 }
 const unsafe=run(`epssFindingsHTML({initialized:true,records:[{cve:'CVE-2026-10000',probability:0.1,percentile:0.2,score_date:'<img>',source:'<script>',model:'<img>'}]},['CVE-2026-10000'])`);
 assert.doesNotMatch(unsafe,/<script|<img/);
});

test('EPSS-only polling refreshes status without reloading workspace content',()=>{
 const run=app();
 run("var base={settings:{},projects:[],version:'1'};var changed={...base,epss_database:{phase:'importing',downloaded:10,imported:512}};");
 assert.equal(run('progressSnapshot(base)===progressSnapshot(changed)'),true);
 run("state={projects:[]};location.hash='#settings';updatePollingMetrics(changed)");
 assert.equal(run('state.epss_database.imported'),512);
 assert.match(run("$('#epss-database-status').innerHTML"),/512/);
});
