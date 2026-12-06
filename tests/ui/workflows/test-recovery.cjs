const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');
const {unexpectedHTMLTag, htmlEscapingCases, workflowFixture} = require('../helpers/fixtures.cjs');

test('queued workflows name required databases and expose recovery only after an update fails', () => {
  const run = app();
  workflowFixture(run);
  run(`
    workflow.status = 'queued';
    workflow.paused_at = workflow.started_at;
    workflow.database_waits = [{source:'nvd',status:'updating'},{source:'cve',status:'complete'}];
    project.syncing = true;
    project.runs = [workflow];
  `);

  let html = run('workflowBody(project, workflow)');
  assert.match(html, /will start automatically when the required updates finish/);
  assert.match(html, /NVD database and CPE dictionary/);
  assert.match(html, /CVE database/);
  assert.match(html, /data-control="cancel-queued"/);
  assert.doesNotMatch(html, /data-control="pause"|data-control="resume"|data-control="retry-databases"/);
  assert.equal(run('workflowElapsed(workflow)'), '0m 0s');
  assert.match(run('projectStatus(project)'), />Queued<\/span>/);
  assert.equal(run('canDismissWorkflow(workflow)'), false);

  run(`workflow.status = 'waiting_databases'`);
  for (const {script, escapedScript} of htmlEscapingCases) {
    run(`workflow.database_waits[0] = {source:'nvd',status:'failed',detail:${JSON.stringify('HTTP 403 ' + script)}}`);
    html = run('workflowBody(project, workflow)');
    assert.match(html, /Retry database updates/);
    assert.match(html, /data-control="use-available"/);
    assert.ok(html.includes('HTTP 403 ' + escapedScript));
    assert.doesNotMatch(html, unexpectedHTMLTag);
  }
  run(`lang = 'ja'`);
  html = run('workflowBody(project, workflow)');
  assert.match(html, /NVDデータベースとCPE辞書/);
  assert.match(html, /待機中の評価をキャンセル/);
});

test('queued workflows show separate live download and committed import progress', () => {
  const run = app();
  workflowFixture(run);
  run(`
    workflow.status = 'queued';
    workflow.database_waits = [{source:'nvd',status:'updating'},{source:'cve',status:'updating'}];
    state = {
      projects:[{...project,runs:[workflow]}],
      nvd_database:{running:true,phase:'downloading',feed:'2026',resumable:true,feeds_done:3,feeds_total:26,downloaded:1048576,download_total:4194304},
      cve_database:{running:true,phase:'importing',imported:256,import_total:1000},
    };
  `);

  let html = run('workflowBody(project, workflow)');
  assert.match(html, /Downloaded 1\.0 \/ 4\.0 MiB · 25%/);
  assert.match(html, /max="4194304" value="1048576"/);
  assert.match(html, /Current feed: NVD 2026/);
  assert.match(html, /3 of 26 feeds complete/);
  assert.match(html, /Archive entries processed: 256 \/ 1,000/);
  assert.match(html, /max="1000" value="256"/);
  assert.doesNotMatch(html, /workflow-stepper/);

  run(`state.nvd_database = {running:true,phase:'importing',feed:'dictionary',resumable:true,feeds_done:25,feeds_total:26,imported:4096,import_total:1879483}`);
  html = run('workflowBody(project, workflow)');
  assert.match(html, /Current feed: CPE dictionary/);
  assert.match(html, /Records imported: 4,096 \/ 1,879,483/);
  assert.match(html, /max="1879483" value="4096"/);

  run(`lang='ja'`);
  html = run('workflowBody(project, workflow)');
  assert.match(html, /現在のフィード: CPE辞書/);
  assert.match(html, /インポート済みレコード: 4,096 \/ 1,879,483/);
});

test('queued database progress handles unknown totals, verification, completion, and unsafe details', () => {
  const run = app();
  workflowFixture(run);
  run(`state={nvd_database:{running:true,phase:'verifying',downloaded:500,download_total:500}}`);

  let html = run(`databaseWaitProgress({source:'nvd',status:'updating'})`);
  assert.match(html, /Verifying NVD feed checksum/);
  assert.match(html, /<progress class="database-update-progress"  aria-label=/);
  assert.doesNotMatch(html, /100%|value="500"/);

  run(`state.nvd_database={running:true,phase:'importing',imported:256,import_total:0}`);
  html = run(`databaseWaitProgress({source:'nvd',status:'updating'})`);
  assert.match(html, /Records imported: 256/);
  assert.doesNotMatch(html, /max="0"|value="256"|NaN/);

  run(`state.nvd_database={running:false,phase:'complete'}`);
  html = run(`databaseWaitProgress({source:'nvd',status:'updating'})`);
  assert.match(html, /NVD update complete/);
  assert.doesNotMatch(html, /<progress/);

  for (const {script, escapedScript} of htmlEscapingCases) {
    run(`state.nvd_database={running:true,phase:'downloading',feed:${JSON.stringify(script)},downloaded:NaN,download_total:-1}`);
    html = run(`databaseWaitProgress({source:'nvd',status:'updating'})`);
    assert.match(html, /Downloaded 0\.0 MiB/);
    assert.ok(html.includes(escapedScript));
    assert.doesNotMatch(html, unexpectedHTMLTag);
    assert.doesNotMatch(html, /NaN|value="-/);
  }
});

test('database-only polling refreshes queued panels without rendering the page or replacing the request', () => {
  const run = app();
  workflowFixture(run);
  run(`
    workflow.status='queued';
    workflow.database_waits=[{source:'nvd',status:'updating'},{source:'cve',status:'updating'}];
    state={settings:{language:'en'},projects:[{...project,runs:[workflow]}]};
    expandedRuns.add(workflow.id);
    filter.search='keep my filter';
    const originalRuns=state.projects[0].runs;
    const panel={dataset:{syncProjectId:'p',syncRun:'run-1'},innerHTML:'',querySelector:()=>null};
    document.querySelectorAll=()=>[panel];
    render=()=>{throw new Error('database progress rebuilt the page');};
    applyPollingState({nvd_database:{running:true,phase:'downloading',downloaded:1048576,download_total:2097152},cve_database:{running:true,phase:'importing',imported:256,import_total:512}});
  `);
  assert.match(run('panel.innerHTML'), /Downloaded 1\.0 \/ 2\.0 MiB · 50%/);
  assert.match(run('panel.innerHTML'), /Archive entries processed: 256 \/ 512/);
  assert.equal(run('state.projects[0].runs === originalRuns'), true);
  assert.equal(run('filter.search'), 'keep my filter');
  assert.match(run('panel.innerHTML'), /Show less/);

  run(`applyPollingState({nvd_database:{running:true,phase:'importing',feed:'dictionary',imported:4096,import_total:8192},cve_database:{running:true,phase:'cleaning'}})`);
  assert.match(run('panel.innerHTML'), /Records imported: 4,096 \/ 8,192/);
  assert.match(run('panel.innerHTML'), /Cleaning previous CVE catalogue/);
});

test('queued workflow actions target the exact run and cache-only fallback requires confirmation', async () => {
  const run = app();
  workflowFixture(run);
  run(`
    var calls = [], notices = [];
    invoke = async (...args) => calls.push(args);
    refresh = async () => {};
    toast = text => notices.push(text);
    confirmAction = () => false;
  `);

  assert.equal(await run(`controlWorkflow('p','queued-id','use-available')`), false);
  assert.equal(run('calls.length'), 0);
  await run(`controlWorkflow('p','queued-id','retry-databases')`);
  await run(`controlWorkflow('p','queued-id','cancel-queued')`);
  run(`confirmAction = () => true`);
  await run(`controlWorkflow('p','queued-id','use-available')`);

  assert.deepEqual(JSON.parse(run('JSON.stringify(calls)')), [
    ['ControlRun','p','queued-id','retry-databases'],
    ['ControlRun','p','queued-id','cancel-queued'],
    ['ControlRun','p','queued-id','use-available'],
  ]);
  assert.match(run('notices[1]'), /Database updates continue independently/);
});

test('queued sync requests keep their selected scope and show a queued notification', async () => {
  const run = app();
  workflowFixture(run);
  run(`
    state = {projects:[project],settings:{language:'en'}};
    project.runs = [{id:'queued',status:'queued'}];
    var calls = [], notice;
    invoke = async (...args) => calls.push(args);
    refresh = async () => {};
    toast = text => notice = text;
  `);

  await run(`syncProject(project.id, 'component', 'refresh', 'CRITICAL')`);
  assert.match(run('notice'), /assessment queued/);
  assert.deepEqual(JSON.parse(run('JSON.stringify(calls[0][2])')), {asset_id:'component', mode:'refresh', severity:'CRITICAL'});

  run(`workflow.status = 'interrupted'; workflow.logs = [{event:'queue_interrupted'}]`);
  assert.equal(run('interruptionMessage(workflow)'), 'Application closed before queued assessment started');
});

test('workflow controls offer Pause and Stop while running and Resume while paused or pausing',()=>{
  const run=app();workflowFixture(run);
  let html=run('workflowBody(project,workflow)');
  assert.match(html,/data-control="pause"[^>]*>Pause/);assert.match(html,/data-control="stop"[^>]*>Stop/);
  for(const status of ['pausing','paused']){
    run(`workflow.status=${JSON.stringify(status)}`);html=run('workflowBody(project,workflow)');
    assert.match(html,/data-control="resume"[^>]*>Resume/);assert.match(html,/data-control="stop"/);
    assert.doesNotMatch(html,/data-control="pause"/);
    assert.match(html,status==='paused'?/This workflow is paused/:/Waiting for the current request or scanner/);
  }
  run(`workflow.status='stopping'`);html=run('workflowBody(project,workflow)');
  assert.match(html,/data-control="stop"[^>]* disabled>Stop/);
  assert.doesNotMatch(html,/data-control="pause"|data-control="resume"/);
  for(const status of ['complete','partial','failed','interrupted','stopped']){
    run(`workflow.status=${JSON.stringify(status)}`);
    assert.doesNotMatch(run('workflowBody(project,workflow)'),/data-action="control-sync"/);
  }
  run(`workflow.status='paused';lang='ja'`);
  assert.match(run('workflowBody(project,workflow)'),/>再開<\/button>/);
  assert.match(run('workflowBody(project,workflow)'),/>停止<\/button>/);
});

test('workflow control requests target the exact run and Stop needs confirmation',async()=>{
  const run=app();workflowFixture(run);
  run(`var calls=[],refreshes=0;filter.search='keep';invoke=async(...args)=>calls.push(args);refresh=async()=>refreshes++;toast=()=>{};confirmAction=()=>false`);
  assert.equal(await run(`controlWorkflow('p','run-1','stop')`),false);
  assert.equal(run('calls.length'),0);
  await run(`controlWorkflow('p','run-1','pause')`);
  await run(`controlWorkflow('p','run-1','resume')`);
  run(`confirmAction=()=>true`);await run(`controlWorkflow('p','run-1','stop')`);
  assert.deepEqual(JSON.parse(run('JSON.stringify(calls)')),[
    ['ControlRun','p','run-1','pause'],
    ['ControlRun','p','run-1','resume'],
    ['ControlRun','p','run-1','stop']
  ]);
  assert.equal(run('refreshes'),3);assert.equal(run('filter.search'),'keep');
  run(`invoke=async()=>{throw new Error('Run already finished')}`);
  await assert.rejects(run(`controlWorkflow('p','run-1','pause')`),/Run already finished/);
  assert.equal(run('refreshes'),3);
});

test('paused workflows freeze active elapsed time and remain protected; stopped runs can be closed or deleted',()=>{
  const run=app();workflowFixture(run);
  run(`workflow.status='paused';workflow.started_at='2026-11-15T10:00:00Z';workflow.paused_at='2026-11-15T10:02:00Z';workflow.paused_seconds=30`);
  assert.equal(run('workflowElapsed(workflow)'),'1m 30s');
  assert.equal(run('canDismissWorkflow(workflow)'),false);assert.equal(run('canDeleteActivity(workflow)'),false);
  assert.match(run(`projectStatus({syncing:true,runs:[workflow]})`),/Paused/);
  run(`state={projects:[{...project,assets:[],findings:[],schedule:'off',syncing:true,runs:[workflow]}]};renderProject('p')`);
  const projectHTML=run(`document.querySelector('#main').innerHTML`);
  assert.equal((projectHTML.match(/>Paused<\/span>/g)||[]).length,1);
  assert.match(projectHTML,/class="workflow-actions"><span class="pill paused">Paused<\/span><button[^>]+data-control="resume"/);
  run(`workflow.status='stopped';workflow.paused_at='0001-01-01T00:00:00Z';workflow.finished_at='2026-11-15T10:05:00Z';workflow.paused_seconds=120`);
  assert.equal(run('workflowElapsed(workflow)'),'3m 0s');
  assert.equal(run('canDismissWorkflow(workflow)'),true);assert.equal(run('canDeleteActivity(workflow)'),true);
  assert.match(run('workflowRun(project,workflow,true)'),/data-dismiss-workflow="run-1"/);
});

test('workflow controls recover their enabled state when a control request fails',async()=>{
  const run=app();workflowFixture(run);
  run(`var errorShown='';invoke=async()=>{throw new Error('Workflow already finished')};toast=message=>errorShown=message;var target={dataset:{action:'control-sync',control:'pause',id:'p',run:'run-1'},closest:selector=>selector==='[data-action]'?target:null}`);
  await run(`document.listeners.click({target})`);
  assert.equal(run('target.disabled'),false);assert.equal(run('errorShown'),'Workflow already finished');
});

test('partial workflows keep the short badge and show a localized completion message',()=>{
  const run=app();workflowFixture(run);
  run(`workflow.status='partial';workflow.steps.forEach(step=>step.status='complete')`);
  const html=run('workflowBody(project,workflow)');
  assert.match(html,/<span class="pill partial">Partial<\/span>/);
  assert.match(html,/<div class="workflow-current" role="status">Assessment completed partially<\/div>/);
  run(`lang='ja'`);
  assert.match(run('workflowBody(project,workflow)'),/role="status">評価は一部のみ完了しました<\/div>/);
});
