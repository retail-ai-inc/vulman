const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');
const {unexpectedHTMLTag, htmlEscapingCases, findingIDs, workflowFixture} = require('../helpers/fixtures.cjs');

test('Scan code uses its own action and reports a separate workflow and activity entry', async () => {
  const run = app();
  workflowFixture(run);
  run(`
    workflow.mode = 'code';
    workflow.status = 'partial';
    workflow.project_name = project.name;
    workflow.project_id = project.id;
    state = {settings:{scanners:{trivy:true}}, projects:[{...project, scan_code:true, local_path:'/repo', assets:[], findings:[], schedule:'off', runs:[workflow]}]};
    renderProject('p');
    const target = {dataset:{action:'scan-code', id:'p'}, closest:selector => selector === '[data-action]' ? target : null};
    const calls = [];
    invoke = async (...args) => {calls.push(args);};
    refresh = async () => {};
    toast = () => {};
  `);
  const html = run(`$('#main').innerHTML`);
  assert.match(html,/data-action="edit-project" data-id="p"[^>]*><svg[^>]*aria-hidden="true"[^>]*>[^]*?<\/svg>Edit project<\/button>/);
  assert.match(html,/data-action="scan-code" data-id="p"[^>]*><svg[^>]*aria-hidden="true"[^>]*>[^]*?<\/svg>Scan code<\/button>/);
  assert.match(html,/Code scan workflow · Project One/);
  assert.match(html,/data-sync-scope="scoped"/);
  assert.match(html,/The latest code scan is incomplete/);
  assert.match(html,/Full-project assessment needed/);
  assert.match(run(`activityList([workflow])`),/Project One<\/a> · Code scan<\/strong>/);
  await run(`document.listeners.click({target})`);
  assert.deepEqual(JSON.parse(run('JSON.stringify(calls)')),[['ScanCode','p']]);
  run(`lang='ja';renderProject('p')`);
  assert.match(run(`$('#main').innerHTML`),/コードスキャンのワークフロー/);
});

test('compact sync panel shows actual steps, active source, and rate-limit wait',()=>{
  const run=app();workflowFixture(run);
  const html=run('workflowRun(project,workflow)');
  assert.match(html,/Assessment workflow · Project One/);
  assert.match(html,/0 of 3 steps finished/);
  assert.match(html,/NIST NVD · demo 1/);
  assert.match(html,/Waiting for API rate limit/);
  assert.match(html,/aria-expanded="false"/);
  assert.match(html,/Show more/);
  assert.doesNotMatch(html,/workflow-stepper/);
  assert.match(html,/<progress max="3" value="0"/);
});

test('completed code scan shows all severity counts in the compact widget and in history', () => {
  const run = app();
  workflowFixture(run);
  run(`
    workflow.mode = 'code';
    workflow.status = 'complete';
    workflow.count = 1002;
    workflow.severity_counts = {CRITICAL:1,HIGH:1000,UNKNOWN:1};
    workflow.project_name = project.name;
    workflow.project_id = project.id;
  `);
  const html = run('workflowRun(project,workflow,true)');
  assert.match(html, /Severity breakdown/);
  assert.match(html, /Critical <strong>1<\/strong>/);
  assert.match(html, /High <strong>1,000<\/strong>/);
  assert.match(html, /Medium <strong>0<\/strong>/);
  assert.match(html, /Low <strong>0<\/strong>/);
  assert.match(html, /Unrated <strong>1<\/strong>/);
  assert.doesNotMatch(html, /workflow-stepper/);
  assert.match(run('activityList([workflow])'), /High <strong>1,000<\/strong>/);
  run(`lang='ja'; workflow.severity_counts = {};`);
  assert.match(run('workflowBody(project,workflow)'), /深刻度の内訳/);
  assert.equal([...run('workflowBody(project,workflow)').matchAll(/<strong>0<\/strong>/g)].length, 5);
  run(`workflow.mode = 'auto';`);
  assert.doesNotMatch(run('workflowBody(project,workflow)'), /workflow-severity/);
  run(`workflow.mode = 'code'; workflow.status = 'partial';`);
  assert.doesNotMatch(run('workflowBody(project,workflow)'), /workflow-severity/);
});

test('older scan widgets use current scanner findings only when they match the latest completed scan', () => {
  const run = app();
  workflowFixture(run);
  run(`
    workflow.mode = 'code';
    workflow.status = 'complete';
    workflow.count = 2;
    project.runs = [workflow];
    project.findings = [{match:'cpe',severity:'CRITICAL'}, {match:'scanner',severity:'HIGH'}, {match:'scanner',severity:'UNKNOWN'}];
  `);
  const html = run('workflowBody(project,workflow)');
  assert.match(html, /Current code findings by severity/);
  assert.match(html, /Critical <strong>0<\/strong>/);
  assert.match(html, /High <strong>1<\/strong>/);
  run(`project.runs.unshift({id:'newer'});`);
  assert.match(run('workflowBody(project,workflow)'), /Severity counts are unavailable/);
  assert.doesNotMatch(run('workflowBody(project,workflow)'), /<strong>0<\/strong>/);
  run(`workflow.count = 0;`);
  assert.equal([...run('workflowBody(project,workflow)').matchAll(/<strong>0<\/strong>/g)].length, 5);
});

test('show more expands vertical steps and timestamped logs and show less shrinks them',()=>{
  const run=app();workflowFixture(run);
  run(`toggleWorkflow('run-1')`);
  let html=run('workflowBody(project,workflow)');
  assert.match(html,/Show less/);
  assert.match(html,/aria-expanded="true"/);
  assert.match(html,/workflow-stepper/);
  assert.match(html,/CVE Program/);
  assert.match(html,/Workflow run logs/);
  assert.match(html,/<ol class="workflow-logs" tabindex="0" aria-label="Workflow run logs">/);
  assert.match(html,/<time>/);
  run(`workflow.steps[0].progress.phase='page'`);
  assert.match(run('workflowBody(project,workflow)'),/Show less/);
  run(`toggleWorkflow('run-1')`);
  html=run('workflowBody(project,workflow)');
  assert.match(html,/Show more/);
  assert.doesNotMatch(html,/workflow-stepper/);
});

test('workflow details start collapsed after navigating between the project and Activity views', async () => {
  const run = app();
  workflowFixture(run);
  run(`
    workflow.status = 'complete';
    state = {projects:[{...project, assets:[], findings:[], schedule:'off', runs:[workflow]}]};
  `);
  const main = () => run(`$('#main').innerHTML`);
  const expand = () => {
    run(`toggleWorkflow('run-1'); render()`);
    assert.match(main(), /Show less/);
  };
  const expectCollapsed = () => {
    assert.match(main(), /Show more/);
    assert.doesNotMatch(main(), /Show less|Workflow run logs/);
  };
  expand();
  run(`location.hash = '#activity'; window.listeners.hashchange()`);
  expectCollapsed();
  expand();
  run(`location.hash = '#project/p'; window.listeners.hashchange()`);
  expectCollapsed();
  expand();
  run(`const tab = {dataset:{tab:'activity'}, closest:selector => selector === '[data-tab]' ? tab : null}`);
  await run(`document.listeners.click({target:tab})`);
  expectCollapsed();
});

test('workflow logs distinguish configured scanners, findings, errors, and skipped code scans', () => {
  const run = app();
  workflowFixture(run);
  run(`
    workflow.status = 'complete';
    workflow.asset_id = 'a';
    expandedRuns.add('run-1');
  `);
  assert.match(run('workflowBody(project,workflow)'),/Code scanners · Skipped for a component-only assessment/);
  run(`
    const at = workflow.started_at;
    workflow.logs.push(
      {at, step_id:'scanner', event:'scanner_configured', detail:'govulncheck,npm,composer,snyk'},
      {at, step_id:'scanner', event:'scanning', detail:'npm'},
      {at, step_id:'scanner', event:'scanner_completed', detail:'npm', findings:0},
      {at, step_id:'scanner', event:'scanner_completed', detail:'govulncheck', findings:1},
      {at, step_id:'scanner', event:'scanner_failed', detail:'composer · <failed>'},
      {at, step_id:'scanner', event:'scanner_missing_token', detail:'snyk'}
    );
  `);
  const html = run('workflowBody(project,workflow)');
  assert.match(html,/Enabled in Configuration · govulncheck, npm audit, composer audit, Snyk/);
  assert.match(html,/Starting scanner · npm audit/);
  assert.match(html,/Scanner completed · npm audit · 0 findings reported/);
  assert.match(html,/Scanner completed · govulncheck · 1 finding reported/);
  assert.match(html,/class="workflow-log-error"[^]*?Scanner failed · composer audit · &lt;failed&gt;/);
  assert.match(html,/Code scanners · Scanner requires an API token\.[^]*?Snyk/);
  run(`lang='ja'`);
  assert.match(run('workflowBody(project,workflow)'),/スキャナーが完了 · npm audit · 検出結果 0 件/);
});

test('code scan counts distinguish scanner reports, unique saves, and filtered results', () => {
  const run = app();
  workflowFixture(run);
  run(`
    workflow.mode = 'code';
    workflow.status = 'complete';
    workflow.steps = [
      {id:'scanner', kind:'scanner', status:'complete', progress:{phase:'scanning', item:'trivy', found:8}},
      {id:'save', kind:'save', status:'complete', progress:{found:4}},
    ];
    workflow.logs = ['govulncheck','trivy'].map(tool => ({at:workflow.started_at, step_id:'scanner', event:'scanner_completed', detail:tool, findings:4}));
    expandedRuns.add(workflow.id);
  `);
  const html = run('workflowBody(project,workflow)');
  assert.match(html,/Code scanners<\/strong><p>8 findings reported across scanners \(before deduplication\)/);
  assert.match(html,/Save assessment<\/strong><p>4 unique findings saved/);
  assert.match(html,/Scanner completed · Trivy · 4 findings reported/);
  assert.match(html,/Scanner completed · govulncheck · 4 findings reported/);
  assert.match(run('resultsSummary(4, 30719, 0, true)'),/Showing 4 matches \(30,719 total\)/);
  run(`workflow.steps[0].status='running';workflow.steps[0].progress.found=4`);
  assert.match(run('stepProgress(workflow.steps[0])'),/Trivy · 4 findings reported across scanners/);
  run(`lang='ja'`);
  assert.match(run('stepProgress(workflow.steps[1])'),/重複を統合した検出結果を 4 件保存しました/);
});

test('code scanner findings and workflow logs identify each repository location', () => {
  const run = app();
  workflowFixture(run);
  run(`
    const locations = ['local', 'remote'];
    workflow.logs = locations.map(scan_target => ({at:workflow.started_at, step_id:'scanner', event:'scanner_completed', detail:'trivy', scan_target, findings:1}));
    workflow.logs.push({at:workflow.started_at, step_id:'scanner', event:'scanner_target_failed', detail:'repository folder is unavailable', scan_target:'local'});
    workflow.logs.push(
      {at:workflow.started_at, step_id:'scanner', event:'scanner_cleanup_completed', scan_target:'remote', scan_repository:'github.com/owner/repo'},
      {at:workflow.started_at, step_id:'scanner', event:'scanner_cleanup_failed', scan_target:'local', detail:'<permission denied>'},
    );
    const findings = locations.map((scan_target, i) => ({id:'CVE-both', asset_id:'code:'+scan_target+':demo', scan_target, component:'demo', version:String(i+1), title:'Advisory', match:'scanner', severity:'HIGH', sources:['Trivy']}));
    state = {projects:[{...project, assets:[], findings, local_path:'/checkout'}]};
    expandedRuns.add(workflow.id);
  `);
  const logs = run('workflowBody(project,workflow)');
  assert.match(logs,/Local folder · Scanner completed · Trivy/);
  assert.match(logs,/Remote repository · Scanner completed · Trivy/);
  assert.match(logs,/class="workflow-log-error"[^]*?Local folder · Could not open scan target/);
  assert.match(logs,/<strong>Code scanners · github\.com\/owner\/repo · Temporary scan files removed<\/strong>/);
  assert.match(logs,/class="workflow-log-error"><time>[^<]+<\/time><span><strong>Code scanners · Local folder · Could not remove temporary scan files · &lt;permission denied&gt;<\/strong>/);
  const table = run(`findingsTable('p')`);
  assert.equal(findingIDs(table).length,2);
  assert.match(table,/1 · Local folder/);
  assert.match(table,/2 · Remote repository/);
  run(`filter.stack=scanLocationKey('p','local')`);
  assert.equal(findingIDs(run(`findingsTable('p')`)).length,1);
});

test('completed and failed steps advance work count without claiming a successful run',()=>{
  const run=app();workflowFixture(run);
  run(`workflow.steps[0].status='failed';workflow.steps[1].status='complete';workflow.steps[2].status='complete';workflow.status='partial'`);
  const html=run('workflowBody(project,workflow)');
  assert.match(html,/3 of 3 steps finished/);
  assert.match(html,/Partial/);
  assert.match(html,/<progress max="3" value="3"/);
  assert.equal(run(`workflowRun(project,{id:'legacy',status:'complete'})`),'');
});

test('a completed scoped workflow identifies where the earlier full-project sync was interrupted', () => {
  const run = app();
  workflowFixture(run);
  run(`
    workflow.status='complete';
    workflow.asset_id='go';
    workflow.asset_name='Go 1.26.3';
    workflow.severity='CRITICAL';
    workflow.steps.forEach(step => step.status='complete');
    const interruptedRun = {...workflow, id:'full-run', status:'interrupted', asset_id:'', asset_name:'', severity:'', steps:[
      {kind:'nvd', component:'demo 1', status:'complete'},
      {kind:'cve', status:'interrupted'},
      {kind:'save', status:'skipped'},
    ]};
    state = {projects:[{...project, assets:[], findings:[], schedule:'off', runs:[workflow, interruptedRun]}]};
    renderProject('p');
  `);
  const html = run(`$('#main').innerHTML`);
  assert.match(html, /<span class="pill interrupted full-sync-interruption">Full-project assessment interrupted during CVE Program<\/span>/);
  assert.match(html, /class="sync-workflow complete"[^>]+data-sync-scope="scoped"/);
  assert.match(html, /Go 1\.26\.3 · Critical/);
  assert.match(html, /The latest full-project assessment is incomplete/);
});

test('interrupted workflow summaries report the recorded step or explicitly say it is unavailable', () => {
  const run = app();
  workflowFixture(run);
  run(`workflow.status='interrupted'; workflow.steps[0].status='interrupted'; workflow.steps[0].component='<demo>'`);
  let html = run('workflowRun(project,workflow,true)');
  assert.match(html, /class="sync-workflow interrupted"[^>]+data-sync-scope="full"/);
  assert.match(html, /role="status">Interrupted during NIST NVD · &lt;demo&gt;\.<\/div>/);
  run(`lang='ja'`);
  assert.match(run('workflowBody(project,workflow)'), /role="status">「NIST NVD · &lt;demo&gt;」で中断しました。/);
  run(`lang='en'; workflow.steps[0].status='complete'`);
  assert.match(run('workflowBody(project,workflow)'), /role="status">Workflow interrupted\. The interrupted step is unavailable\./);
});

test('workflow localizes interface and escapes external error details',()=>{
  const run=app();workflowFixture(run);
  for (const {script, escapedScript} of htmlEscapingCases) {
    run(`lang='ja';expandedRuns.add('run-1');workflow.logs.push({at:new Date().toISOString(),event:'failed',detail:${JSON.stringify(script)}})`);
    const html=run('workflowBody(project,workflow)');
    assert.match(html,/評価ワークフロー/);
    assert.match(html,/詳細を閉じる/);
    assert.match(html,/実行ログ/);
    assert.ok(html.includes(escapedScript));
    assert.doesNotMatch(html,unexpectedHTMLTag);
  }
});

test('polling progress updates panels without resetting active filters or rebuilding the page',()=>{
  const run=app();workflowFixture(run);
  run(`state={settings:{language:'en'},projects:[{...project,syncing:true,runs:[workflow]}]};filter.search='keep this';var pageRenders=0,panelUpdates=0;render=()=>pageRenders++;localize=()=>{};updateSyncPanels=()=>panelUpdates++;var next=JSON.parse(JSON.stringify(state));next.projects[0].runs[0].steps[0].progress.phase='page';next.projects[0].runs[0].logs.push({event:'page'});applyPollingState(next)`);
  assert.equal(run('pageRenders'),0);
  assert.equal(run('panelUpdates'),1);
  assert.equal(run('filter.search'),'keep this');
  run(`next=JSON.parse(JSON.stringify(state));next.projects[0].syncing=false;next.projects[0].runs[0].status='complete';applyPollingState(next)`);
  assert.equal(run('pageRenders'),1);
});

test('project pages, global views, and Activity mount workflow controls',()=>{
  const run=app();workflowFixture(run);
  run(`state={settings:{language:'en'},projects:[{...project,assets:[],findings:[],runs:[workflow],syncing:true,schedule:'off',revision:1,assessed_revision:0}]};render()`);
  assert.match(run(`document.querySelector('#main').innerHTML`),/data-sync-run="run-1"/);
  run(`location.hash='#vulnerabilities';render()`);
  assert.match(run(`document.querySelector('.page-heading').insertedHTML`),/id="active-syncs"/);
  assert.match(run(`document.querySelector('.page-heading').insertedHTML`),/data-sync-run="run-1"/);
  run(`state.projects[0].syncing=false;workflow.status='complete';location.hash='#activity';render()`);
  assert.match(run(`document.querySelector('#main').innerHTML`),/data-sync-run="run-1"/);
});

test('project workflow can be closed only after the run finishes',()=>{
  const run=app();workflowFixture(run);
  run(`state={projects:[{...project,runs:[workflow]}]}`);
  assert.doesNotMatch(run('workflowRun(project,workflow,true)'),/data-dismiss-workflow/);
  assert.equal(run(`dismissWorkflow('p','run-1')`),false);
  for(const status of ['complete','partial','failed','interrupted']) {
    run(`workflow.status=${JSON.stringify(status)}`);
    assert.match(run('workflowRun(project,workflow,true)'),/data-dismiss-workflow="run-1"/);
  }
  assert.doesNotMatch(run('workflowRun(project,workflow)'),/data-dismiss-workflow/);
  run(`lang='ja'`);
  assert.match(run('workflowRun(project,workflow,true)'),/aria-label="評価ワークフローを閉じる"/);
});

test('closing a workflow removes only its project panel and preserves filters and history',()=>{
  const run=app();workflowFixture(run);
  run(`workflow.status='complete';state={projects:[{...project,runs:[workflow]}]};filter.search='keep this';var removed=0;document.querySelectorAll=()=>[{dataset:{syncProjectId:'p',syncRun:'run-1',workflowDismissible:'true'},remove(){removed++;}},{dataset:{syncProjectId:'p',syncRun:'run-1',workflowDismissible:'false'},remove(){throw new Error('History must remain');}}]`);
  assert.equal(run(`dismissWorkflow('p','run-1')`),true);
  assert.equal(run('removed'),1);
  assert.equal(run('filter.search'),'keep this');
  assert.equal(run('state.projects[0].runs.length'),1);
  assert.equal(run('workflowRun(project,workflow,true)'),'');
  assert.match(run('workflowRun(project,workflow)'),/data-sync-run="run-1"/);
});

test('dismissed project panel stays closed on redraw and a new run displays normally',()=>{
  const run=app();workflowFixture(run);
  run(`workflow.status='complete';state={settings:{language:'en'},projects:[{...project,assets:[],findings:[],runs:[workflow],syncing:false,schedule:'off',revision:1,assessed_revision:0}]};dismissWorkflow('p','run-1');renderProject('p')`);
  assert.doesNotMatch(run(`document.querySelector('#main').innerHTML`),/data-sync-run="run-1"/);
  run(`projectTab='techStack';renderProject('p');projectTab='vulnerabilities';renderProject('p')`);
  assert.doesNotMatch(run(`document.querySelector('#main').innerHTML`),/data-sync-run="run-1"/);
  run(`var fresh={...workflow,id:'run-2',status:'running'};state.projects[0].runs.unshift(fresh);state.projects[0].syncing=true;renderProject('p')`);
  assert.match(run(`document.querySelector('#main').innerHTML`),/data-sync-run="run-2"/);
  assert.doesNotMatch(run(`document.querySelector('#main').innerHTML`),/data-dismiss-workflow/);
});

test('workflow distinguishes assessment time from cached source freshness',()=>{
  const run=app();workflowFixture(run);
  run(`workflow.mode='local';workflow.data_checked_at='2026-01-01T01:00:00Z';workflow.steps[0].progress={phase:'stale_cache',cache_status:'stale',checked_at:workflow.data_checked_at}`);
  const html=run('workflowBody(project,workflow)');
  assert.match(html,/Reassess from local data/);
  assert.match(html,/Source data checked/);
  assert.match(html,/freshness could not be verified/);
  assert.match(html,/Stale cached data/);
});
