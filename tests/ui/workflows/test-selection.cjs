const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');
const {unexpectedHTMLTag, htmlEscapingCases, inventory, workflowFixture} = require('../helpers/fixtures.cjs');

test('sync defaults to everything and keeps a selected component on redraw', () => {
  const run = app();
  run(`var p={id:'p',assets:[{id:'a',kind:'database',name:'PostgreSQL',version:'16'}]};`);
  let html = run('syncControls(p)');
  assert.match(html, /data-action="sync"[^>]*>[^]*?Match VDBs &amp; Scan Code<\/button>/);
  assert.match(html, /data-assessment-everything[^>]*checked/);
  assert.doesNotMatch(html, /data-assessment-item[^>]*checked/);
  assert.match(html, /Database · PostgreSQL 16/);
  run(`syncSelection.p='a'`);
  assert.match(run('syncControls(p)'), /value="a" checked/);
  assert.match(run('syncControls(p)'), /data-action="sync"[^>]*>[^]*?Match VDBs<\/button>/);
  run('p.assets=[]');
  assert.doesNotMatch(run('syncControls(p)'), /data-assessment-item/);
  assert.match(run('syncControls(p)'), /data-action="sync"[^>]*disabled/);
});

test('assessment action wording follows component and local-data selections without changing request modes', () => {
  const run = app();
  inventory(run);
  run(`
    const selection={value:'shared',checked:true,dataset:{syncProject:'p'},matches:selector=>selector==='[data-sync-project]'};
    document.listeners.change({target:selection});
  `);
  assert.match(run(`$('#project-assessment-action').innerHTML`), /Match VDBs$/);
  assert.doesNotMatch(run(`componentSyncControls(state.projects[0],state.projects[0].assets[0])`), /Scan Code<\/button>/);
  run(`changeAssessmentSelection({checked:true,dataset:{syncProject:'p'},matches:selector=>selector==='[data-assessment-everything]'})`);
  assert.match(run(`$('#project-assessment-action').innerHTML`), /Match VDBs &amp; Scan Code$/);
  run(`
    const modeSelection={value:'local',dataset:{syncModeProject:'p'},matches:selector=>selector==='[data-sync-mode-project]'};
    document.listeners.change({target:modeSelection});
  `);
  assert.match(run(`$('#project-assessment-action').innerHTML`), /Match VDBs$/);
  assert.equal(run('syncModeSelection.p'), 'local');
  run(`modeSelection.value='auto';lang='ja';document.listeners.change({target:modeSelection})`);
  assert.match(run(`$('#project-assessment-action').innerHTML`), /VDB照合・コードスキャン$/);
  assert.match(run(`componentSyncControls(state.projects[0],state.projects[0].assets[0])`), />VDB照合<\/button>/);
});

test('sync selection is localized and component names are escaped', () => {
  const run=app();
  for (const {script, escapedScript} of htmlEscapingCases) {
    const html=run(`lang='ja';syncControls({id:'p',assets:[{id:'a',kind:'library',name:${JSON.stringify(script)},version:'1'}]})`);
    assert.match(html,/照合する技術スタック/);
    assert.match(html,/すべて/);
    assert.ok(html.includes(escapedScript));
    assert.doesNotMatch(html,unexpectedHTMLTag);
  }
});

test('sync requests distinguish everything from one component',async()=>{
  const run=app();
  run(`var calls=[];invoke=async(...args)=>calls.push(args);refresh=async()=>{};toast=()=>{};`);
  await run(`syncProject('p')`);
  await run(`syncProject('p','a')`);
  assert.deepEqual(JSON.parse(run('JSON.stringify(calls)')), [
    ['Sync','p',{}],
    ['Sync','p',{asset_id:'a'}]
  ]);
});

test('assessment selection scans one registered repository and restores component modes', async () => {
  const run = app();
  inventory(run);
  run(`
    const target='remote:'+'a'.repeat(64);
    state.scan_repositories={p:[{key:target,label:'github.com/owner/registered'}]};
    const project=state.projects[0];
    syncModeSelection.p='local';
    const selection={value:scanLocationKey('p',target),checked:true,dataset:{syncProject:'p'},matches:selector=>selector==='[data-sync-project]'};
    document.listeners.change({target:selection});
  `);
  assert.match(run('syncControls(project)'), /Match by tech stack &amp; repository/);
  assert.match(run('syncControls(project)'), /Code scanner · github\.com\/owner\/registered/);
  assert.match(run('syncControls(project)'), /checked[^>]*><span>Code scanner · github\.com\/owner\/registered/);
  assert.match(run('syncControls(project)'), /id="sync-mode"[^>]*disabled/);
  assert.match(run('syncControls(project)'), /value="auto" selected/);
  assert.match(run('syncControls(project)'), /data-action="sync"[^>]*>[^]*?Scan code<\/button>/);
  assert.equal(run(`$('#sync-mode').disabled`), true);
  assert.equal(run(`$('#sync-mode').value`), 'auto');
  run(`var calls=[];invoke=async(...args)=>calls.push(args);refresh=async()=>{};toast=()=>{};`);
  await run(`syncProject('p',selection.value,'local','HIGH')`);
  assert.deepEqual(JSON.parse(run('JSON.stringify(calls)')), [
    ['Sync','p',{scan_target:'remote:'+'a'.repeat(64),severity:'HIGH'}],
  ]);
  run(`selection.checked=false;document.listeners.change({target:selection});selection.value='shared';selection.checked=true;document.listeners.change({target:selection})`);
  assert.equal(run(`$('#sync-mode').disabled`), false);
  assert.equal(run(`$('#sync-mode').value`), 'local');
  run(`lang='ja'`);
  assert.match(run('syncControls(project)'), /照合する技術スタック・リポジトリ/);
  run(`delete state.scan_repositories.p;syncSelection.p=scanLocationKey('p',target)`);
  assert.doesNotMatch(run('syncControls(project)'), /value="[^\"]*remote/);
  assert.doesNotMatch(run('syncControls(project)'), /技術スタック・リポジトリ/);
});

test('repository-only workflow and activity identify the selected repository', () => {
  const run = app();
  workflowFixture(run);
  run(`Object.assign(workflow,{mode:'code',scan_target:'remote:'+'a'.repeat(64),scan_repository:'github.com/owner/<repo>',project_id:'p',project_name:'Project One'});`);
  assert.match(run('workflowRun(project,workflow)'), /github.com\/owner\/&lt;repo&gt; · All severities/);
  assert.match(run('activityList([workflow])'), /github.com\/owner\/&lt;repo&gt; ·  All severities/);
  run(`workflow.scan_target='local';workflow.scan_repository='';lang='ja';`);
  assert.match(run('workflowRun(project,workflow)'), /ローカルフォルダー · すべての深刻度/);
});

test('checkbox dropdown submits mixed multiple selection and never turns an empty selection into Everything', async () => {
  const run = app();
  inventory(run);
  run(`
    const firstTarget='remote:'+'a'.repeat(64), secondTarget='remote:'+'b'.repeat(64);
    state.scan_repositories={p:[{key:firstTarget,label:'github.com/owner/first'},{key:secondTarget,label:'github.com/owner/second'}]};
    const project=state.projects[0];
    const checkboxes=assessmentOptions(project).map(option=>({
      value:option.key,checked:false,dataset:{syncProject:'p'},
      matches:selector=>selector==='[data-sync-project]'||selector==='[data-assessment-item]',
    }));
    document.querySelectorAll=selector=>selector==='[data-assessment-item]'?checkboxes:[];
    const everything=$('[data-assessment-everything]');
    everything.dataset={syncProject:'p'};
    everything.matches=selector=>selector==='[data-assessment-everything]'||selector==='[data-sync-project]';
    function choose(key,checked=true) {
      const input=checkboxes.find(input=>input.value===key);
      input.checked=checked;
      document.listeners.change({target:input});
    }
    choose('shared');
    choose('no-findings');
  `);
  assert.equal(run(`$('#assessment-scope-summary').textContent`), '2 items selected');
  assert.equal(run('everything.checked'), false);
  assert.equal(run(`$('#sync-mode').disabled`), false);
  run(`choose(scanLocationKey('p',firstTarget));choose(scanLocationKey('p',secondTarget));`);
  assert.equal(run(`$('#assessment-scope-summary').textContent`), '4 items selected');
  assert.match(run(`$('#project-assessment-action').innerHTML`), /Match VDBs &amp; Scan Code$/);
  assert.equal(run(`$('#sync-mode').disabled`), true);
  assert.equal(run('checkboxes.filter(input=>input.checked).length'), 4);
  assert.match(run('syncControls(project)'), /4 items selected/);
  run(`var calls=[];invoke=async(...args)=>calls.push(args);refresh=async()=>{};toast=()=>{};$('#sync-severity').value='HIGH';`);
  await run(`
    const target={dataset:{action:'sync',id:'p'},closest:selector=>selector==='[data-action]'?target:null};
    document.listeners.click({target});
  `);
  assert.deepEqual(JSON.parse(run('JSON.stringify(calls)')), [
    ['Sync','p',{asset_ids:['shared','no-findings'],scan_targets:['remote:'+'a'.repeat(64),'remote:'+'b'.repeat(64)],severity:'HIGH'}],
  ]);
  run(`checkboxes.forEach(input=>choose(input.value,false));`);
  assert.equal(run(`$('#project-assessment-action').disabled`), true);
  assert.equal(run(`$('#assessment-scope-summary').textContent`), 'Select at least one item');
  assert.equal(run('everything.checked'), false);
  await assert.rejects(run(`syncProject('p',[])`), /Select at least one item/);
  assert.equal(run('calls.length'), 1);
  run(`everything.checked=true;document.listeners.change({target:everything});`);
  assert.equal(run(`$('#project-assessment-action').disabled`), false);
  assert.equal(run(`$('#assessment-scope-summary').textContent`), 'Everything');
  assert.equal(run('assessmentSelection(project)'), null);
  await run(`syncProject('p',syncSelection.p||'')`);
  assert.deepEqual(JSON.parse(run('JSON.stringify(calls[1])')), ['Sync','p',{}]);
  run(`lang='ja';choose('shared');choose('no-findings');`);
  assert.equal(run(`$('#assessment-scope-summary').textContent`), '2件を選択中');
  run(`project.syncing=true;choose('shared',false);`);
  assert.equal(run('syncSelection.p.length'), 2);
  assert.match(run('syncControls(project)'), /aria-disabled="true" tabindex="-1"/);
});

test('multiple assessment requests deduplicate items and reject stale selections', async () => {
  const run = app();
  inventory(run);
  run(`var calls=[];invoke=async(...args)=>calls.push(args);refresh=async()=>{};toast=()=>{};`);
  await run(`syncProject('p',['shared','no-findings','shared'],'local','CRITICAL')`);
  assert.deepEqual(JSON.parse(run('JSON.stringify(calls[0])')), ['Sync','p',{
    asset_ids:['shared','no-findings'],scan_targets:[],mode:'local',severity:'CRITICAL',
  }]);
  await assert.rejects(run(`syncProject('p',['shared','deleted'])`), /no longer registered/);
  assert.equal(run('calls.length'), 1);
});

test('multiple assessment history names every chosen item without marking the full project assessed', () => {
  const run = app();
  workflowFixture(run);
  run(`
    workflow.selection={assets:[{id:'a',label:'Go 1.26.3'},{id:'b',label:'<PHP> 8.3'}],repositories:[{id:'remote:first',label:'github.com/owner/first'},{id:'local',label:''}]};
    workflow.status='complete';workflow.project_id='p';workflow.project_name='Project One';
  `);
  assert.match(run('workflowRun(project,workflow)'), /data-sync-scope="scoped"/);
  assert.match(run('workflowRun(project,workflow)'), /Go 1.26.3, &lt;PHP&gt; 8.3, github.com\/owner\/first, Local folder/);
  assert.match(run('activityList([workflow])'), /Go 1.26.3, &lt;PHP&gt; 8.3, github.com\/owner\/first, Local folder/);
  assert.equal(run('latestFullRun({...project,runs:[workflow]})'), undefined);
  run(`lang='ja';workflow.mode='code';workflow.selection.assets=[];`);
  assert.match(run('workflowRun(project,workflow)'), /github.com\/owner\/first, ローカルフォルダー/);
});

test('successful component sync does not mark a project fully assessed',()=>{
  const run=app();workflowFixture(run);
  run(`
    Object.assign(workflow, {asset_id:'a', asset_name:'Go 1.26.3', status:'complete'});
    workflow.steps.forEach(step => step.status='complete');
    const scopedProject = {...project, assets:[], findings:[], schedule:'off', revision:1, assessed_revision:0, runs:[workflow]};
    state = {projects:[scopedProject]};
    renderProject('p');
  `);
  const html=run(`$('#main').innerHTML`);
  assert.match(html,/class="project-meta"><span class="pill ">Full-project assessment needed<\/span>/);
  assert.match(html,/class="workflow-actions"><span class="pill complete">Complete<\/span>/);
  run(`lang='ja'`);
  assert.match(run(`projectStatus(scopedProject)`),/プロジェクト全体の評価が必要/);
  run(`lang='en'; scopedProject.last_sync='2026-01-01'; scopedProject.assessed_revision=1`);
  assert.match(run(`projectStatus(scopedProject)`),/>Complete<\/span>/);
  const failed=run(`projectStatus({revision:1,assessed_revision:1,last_sync:'2026-01-01',runs:[{asset_id:'a',status:'complete'},{status:'partial'}]})`);
  assert.match(failed,/Partial/);
});

test('sync modes are explicit and keep the selected mode after redraw',async()=>{
  const run=app();run(`var p={id:'p',assets:[]};syncModeSelection.p='local'`);
  const html=run('syncControls(p)');
  assert.match(html,/value="local" selected>Reassess from local data/);
  assert.match(html,/Force refresh/);
  run(`var calls=[];invoke=async(_method,_id,body)=>calls.push(body);refresh=async()=>{};toast=()=>{}`);
  await run(`syncProject('p','','local')`);await run(`syncProject('p','a','refresh')`);
  assert.deepEqual(JSON.parse(run('JSON.stringify(calls)')),[{mode:'local'},{asset_id:'a',mode:'refresh'}]);
});

test('project sync controls default to all severities and preserve the selected level',()=>{
  const run=app();run(`var p={id:'p',assets:[]}`);
  let select=run('syncControls(p)').match(/<select id="sync-severity"[\s\S]*?<\/select>/)[0];
  assert.match(select,/<option value="">All severities<\/option>/);assert.doesNotMatch(select,/<option[^>]* selected/);
  run(`syncSeveritySelection.p='CRITICAL'`);select=run('syncControls(p)').match(/<select id="sync-severity"[\s\S]*?<\/select>/)[0];
  assert.match(select,/value="CRITICAL" selected>Critical/);
  assert.match(select,/value="UNKNOWN"[^>]*>Unrated/);
  run(`lang='ja'`);assert.match(run('syncControls(p)'),/評価する深刻度/);
});

test('severity sync requests combine with a tech stack and refresh mode',async()=>{
  const run=app();run(`var calls=[];invoke=async(_method,_id,body)=>calls.push(body);refresh=async()=>{};toast=()=>{}`);
  await run(`syncProject('p','a','refresh','CRITICAL')`);
  await run(`syncProject('p','','local','UNKNOWN')`);
  assert.deepEqual(JSON.parse(run('JSON.stringify(calls)')),[{asset_id:'a',mode:'refresh',severity:'CRITICAL'},{mode:'local',severity:'UNKNOWN'}]);
});

test('global sync controls offer severity selection independently of display filters',()=>{
  const run=app();run(`syncAllSeverity='HIGH';filter.severity='LOW'`);
  const html=run('syncAllControls(true)');
  assert.match(html,/id="sync-all-severity"/);assert.match(html,/value="HIGH" selected>High/);assert.match(html,/data-action="sync-all"/);
  assert.equal(run('filter.severity'),'LOW');
});

test('severity-scoped workflows identify their scope without claiming full-project completion',()=>{
  const run=app();workflowFixture(run);run(`workflow.severity='CRITICAL'`);
  assert.match(run('workflowBody(project,workflow)'),/Everything · Critical · Normal assessment/);
  const html=run(`projectStatus({revision:1,assessed_revision:0,last_sync:'0001-01-01T00:00:00Z',runs:[{severity:'CRITICAL',status:'complete'}]})`);
  assert.match(html,/Full-project assessment needed/);
  const partial=run(`projectStatus({revision:1,assessed_revision:1,last_sync:'2026-01-01',runs:[{severity:'HIGH',status:'complete'},{status:'partial'}]})`);
  assert.match(partial,/Partial/);
});
