const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app} = require('../helpers/ui-test-harness.cjs');

test('registered projects combines stack and infrastructure registrations in both languages', () => {
  const run = app();
  run("state={data_directory:'/one',projects:[{id:'s1'},{id:'s2'}]};infrastructureWorkspace='/one';infrastructureState.projects=[{id:'g1'}];infrastructureLoaded=true;");
  for (const language of ['en','ja']) {
    run(`lang='${language}'`);
    const html = run('overviewProjectMetricHTML()');
    assert.match(html, /class="metric-value">3<\/div>/);
    assert.ok(html.includes(run("esc(t('overviewProjectBreakdown').replace('{stack}',2).replace('{infrastructure}',1))")));
  }
  run('state.projects=[];infrastructureState.projects=[]');
  assert.match(run('overviewProjectMetricHTML()'), /class="metric-value">0<\/div>/);
});

test('overview count updates when asynchronous infrastructure summaries arrive or projects are removed', async () => {
  let reply;
  const run = app(() => new Promise(resolve => {reply = resolve;}));
  run("state={data_directory:'/one',projects:[{id:'s1'},{id:'s2'}]};location.hash='#overview';synchronizeInfrastructureWorkspace()");
  const initial = run('overviewProjectMetricHTML()');
  assert.match(initial, /class="metric-value">—<\/div>/);
  assert.ok(initial.includes(run("t('overviewProjectLoading')")));
  const pending = run('pollInfrastructure(true)');
  reply({projects:[{id:'g1'}],version:'v1'});
  await pending;
  assert.match(run("$('#overview-project-count').innerHTML"), /class="metric-value">3<\/div>/);
  const removed = run('pollInfrastructure(true)');
  reply({projects:[],version:'v2'});
  await removed;
  assert.match(run("$('#overview-project-count').innerHTML"), /class="metric-value">2<\/div>/);
});

test('changing workspaces clears counts and ignores an old infrastructure response', async () => {
  let reply;
  const run = app(() => new Promise(resolve => {reply = resolve;}));
  run("state={data_directory:'/one',projects:[{}]};location.hash='#overview';synchronizeInfrastructureWorkspace();infrastructureState.projects=[{},{}];infrastructureLoaded=true");
  assert.match(run('overviewProjectMetricHTML()'), /class="metric-value">3<\/div>/);
  const pending = run('pollInfrastructure(true)');
  run("state={data_directory:'/two',projects:[]};updateOverviewProjectMetric()");
  reply({projects:[{id:'old'}],version:'old'});
  await pending;
  assert.equal(run('infrastructureLoaded'),false);
  assert.equal(run('infrastructureState.projects.length'),0);
  assert.match(run("$('#overview-project-count').innerHTML"), /class="metric-value">—<\/div>/);
});
