const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');
const {workflowFixture} = require('../helpers/fixtures.cjs');

test('idle polling sends the last version and keeps findings when cache metrics change', async () => {
  const calls = [];
  const run = app(async (...args) => {
    calls.push(args);
    return {version:'4', cache_stats:{hits:12}};
  });
  run(`
    location.hash = '#settings';
    document.querySelector = () => null;
    state = {version:'4', projects:[{id:'p'}], settings:{language:'en'}, cache_stats:{hits:10}};
    var lastHits; updateCacheMetrics = stats => {lastHits = stats.hits;};
    render = () => {throw new Error('unchanged workspace was rendered again');};
  `);
  await run('pollState()');
  assert.deepEqual(calls, [['main.Desktop.StateSince','4']]);
  assert.equal(run('lastHits'), 12);
  assert.equal(run('state.projects[0].id'), 'p');
  assert.equal(run('state.settings.language'), 'en');
});

test('cache metadata polling preserves the active page and filters',()=>{
  const run=app();workflowFixture(run);
  run(`state={settings:{language:'en'},cache_stats:{entries:0,bytes:0},projects:[{...project,syncing:true,runs:[workflow]}]};var pageRenders=0,panelUpdates=0;render=()=>pageRenders++;updateSyncPanels=()=>panelUpdates++;localize=()=>{};var next=JSON.parse(JSON.stringify(state));next.cache_stats.entries=1;next.projects[0].runs[0].data_checked_at='2026-01-01T00:00:00Z';applyPollingState(next)`);
  assert.equal(run('pageRenders'),0);assert.equal(run('panelUpdates'),1);
});
