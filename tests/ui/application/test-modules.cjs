const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

if (!vm.SourceTextModule) {
  test('native ES module integration checks', () => {
    const {execFileSync} = require('node:child_process');
    execFileSync(process.execPath, ['--experimental-vm-modules', '--test', __filename], {encoding:'utf8', stdio:'pipe'});
  });
} else {
  const {nativeApp, uiRoot} = require('../helpers/ui-module-harness.cjs');
  const {bundledLocalizations} = require('../helpers/ui-test-harness.cjs');

  test('all shipped UI modules link and boot with one bridge and no leaked globals', async () => {
    const app = await nativeApp();
    const files = fs.readdirSync(uiRoot, {recursive:true}).filter(file => file.endsWith('.js')).map(file => path.join(uiRoot, file));
    assert.deepEqual([...app.modules.keys()].sort(), files.sort());
    assert.equal(app.module('shared/state.js').session.workspace.version, 'initial');
    assert.equal(app.context.document.documentElement.lang, 'en');
    assert.match(app.context.document.querySelector('#main').innerHTML, /Your projects/);
    assert.deepEqual(app.calls.map(call => call.name), ['main.Desktop.Localizations', 'main.Desktop.State']);
    assert.deepEqual(app.context.intervals.map(interval => interval.milliseconds), [2000, 2000]);
    assert.equal(typeof app.context.window.listeners.hashchange, 'function');
    assert.equal(typeof app.context.document.listeners.click, 'function');
    assert.equal(app.context.history.scrollRestoration, 'manual');
    for (const name of ['state','lang','render','invoke','networkMapDisplay']) assert.equal(app.context[name], undefined, name);
    for (const file of files) {
      const source = fs.readFileSync(file, 'utf8');
      if (!file.endsWith('/app.js') && !file.endsWith('/events.js')) assert.doesNotMatch(source, /^document\.addEventListener|^window\.addEventListener/m);
    }
  });

  test('native findings, localization and navigation use the same current state', async () => {
    const app = await nativeApp();
    const {session, findingUI} = app.module('shared/state.js');
    session.workspace.projects = [{id:'p', name:'Demo project', assets:[], runs:[], findings:[
      {id:'CVE-ONE', asset_id:'a', title:'First advisory', severity:'HIGH', component:'Demo', version:'1', match:'review', sources:['NVD']},
      {id:'CVE-TWO', asset_id:'b', title:'Second advisory', severity:'LOW', component:'Other', version:'2', match:'review', sources:['NVD']},
    ]}];
    findingUI.filter.search = 'first';
    const findings = app.module('findings/index.js');
    assert.match(findings.findingsTable(), /data-finding="CVE-ONE"/);
    assert.doesNotMatch(findings.findingsTable(), /data-finding="CVE-TWO"/);
    // Route changes still clear filters and paint vulnerability pages in two frames.
    app.context.location.hash = '#vulnerabilities/HIGH';
    app.context.window.listeners.hashchange();
    assert.equal(findingUI.filter.search, '');
    assert.equal(findingUI.filter.severity, 'HIGH');
    app.context.paintFrame();
    app.context.paintFrame();
    assert.match(app.context.document.querySelector('#main').innerHTML, /data-finding="CVE-ONE"/);
    assert.doesNotMatch(app.context.document.querySelector('#main').innerHTML, /data-finding="CVE-TWO"/);
    session.language = 'ja';
    app.module('shared/i18n.js').localize();
    assert.equal(app.context.document.documentElement.lang, 'ja');
    assert.equal(app.module('shared/i18n.js').t('projects'), bundledLocalizations.ja.messages.projects);
  });

  test('native incremental polling preserves findings and avoids a full workspace fetch', async () => {
    const app = await nativeApp();
    const {session} = app.module('shared/state.js');
    const findings = [{id:'CVE-ONE', title:'First advisory'}];
    session.workspace.projects = [{id:'p', assets:[], findings, runs:[{id:'run', status:'running', steps:[], logs:[]}]}];
    app.context.location.hash = '#vulnerabilities';
    const before = app.calls.length;
    assert.equal(app.module('polling.js').applyPollingState({base_version:'initial', version:'updated', delta:{projects:[
      {id:'p', workflows:{order:['run'], updated:[{index:0, run:{id:'run', status:'running', steps:[], logs:[{event:'page'}]}}]}},
    ]}}), true);
    assert.equal(session.workspace.version, 'updated');
    assert.equal(session.workspace.projects[0].findings, findings);
    assert.equal(session.workspace.projects[0].runs[0].logs.length, 1);
    assert.equal(app.calls.length, before);
  });

  test('native cloud connection controls retain choose-method and imported-credential behavior', async () => {
    const app = await nativeApp();
    const {cloudUI} = app.module('shared/state.js');
    cloudUI.connection = {draft_id:'draft', project:'example-project', configured:false};
    const {cloudConnectionsHTML} = app.module('authentication.js');
    const empty = cloudConnectionsHTML({}, {mode:'', project:'example-project'});
    assert.match(empty, /value="" selected/);
    assert.doesNotMatch(empty, /data-action="cloud-(?:check|clear|service-setup)"/);
    const imported = cloudConnectionsHTML({}, {mode:'imported', project:'example-project'});
    assert.match(imported, /value="imported" selected/);
    assert.match(imported, /data-action="cloud-service-setup"/);
    assert.match(imported, /data-action="cloud-check"/);
    assert.equal(app.calls.length, 2);
  });

  test('native configuration and infrastructure rules remain localized and escaped', async () => {
    const app = await nativeApp();
    const {session, infrastructureUI} = app.module('shared/state.js');
    app.module('configuration/index.js').renderSettings();
    assert.match(app.context.document.querySelector('#main').innerHTML, /id="settings-form"/);
    assert.equal(typeof app.context.document.querySelector('#settings-form').listeners.submit, 'function');
    session.language = 'ja';
    const rules = app.module('infrastructure/rules.js').infrastructureAnalysisSettingsHTML({lookback_days:7, log_sources:['audit']});
    assert.match(rules, /value="7" selected/);
    assert.match(rules, /type="checkbox"/);
    infrastructureUI.snapshot = {projects:[], findings:[], version:'test'};
    infrastructureUI.loaded = true;
    infrastructureUI.workspace = session.workspace.data_directory;
    app.context.location.hash = '#infrastructure';
    app.module('infrastructure/index.js').renderInfrastructure();
    assert.match(app.context.document.querySelector('#main').innerHTML, /#infrastructure\/new/);
    assert.ok(app.context.document.querySelector('#main').innerHTML.includes(bundledLocalizations.ja.messages.infraProjects));
  });

  test('native Network map graph, paths and dialogs share exact identities without changing inputs', async () => {
    const app = await nativeApp();
    const {session, mapUI} = app.module('shared/state.js');
    const view = {summary:{published_at:'2026-12-01T00:00:00Z'}, nodes:[
      {id:'vm', kind:'vm', name:'VM <one>', resource:'//compute.googleapis.com/projects/example/zones/zone/instances/vm'},
      {id:'ip', kind:'public_ip', name:'Public address'},
    ], edges:[{id:'configured', from:'vm', to:'ip', kind:'configured', relation:'assigned_ip', source:'inventory', records:0}]};
    const before = JSON.stringify(view);
    mapUI.filter = {search:'', kind:'', evidence:'', grouped:false};
    mapUI.cache = {project:'p', workspace:session.workspace.data_directory, view};
    app.context.location.hash = '#infrastructure/p/map';
    const graph = app.module('network-map/graph.js');
    const display = graph.networkMapDisplay(view);
    assert.equal(display.nodes.length, 2);
    assert.equal(display.edges.length, 1);
    graph.renderNetworkMapGraph();
    assert.match(app.context.document.querySelector('#network-map-content').innerHTML, /VM &lt;one&gt;/);
    assert.equal(graph.networkMapFocusContext().view, view);
    const dialog = app.context.document.querySelector('#network-map-dialog');
    dialog.showModal = () => {dialog.open = true;};
    const node = {dataset:{mapNode:String(display.nodes.findIndex(item => item.id === 'vm'))}};
    app.context.document.querySelector('.map-canvas').listeners.click({target:{closest:selector => selector === '[data-map-node]' ? node : null}});
    assert.equal(dialog.open, true);
    assert.match(app.context.document.querySelector('#network-map-dialog-body').innerHTML, /compute\.googleapis\.com/);
    await app.module('network-map/index.js').handleNetworkMapAction('info', 'p', {});
    assert.match(app.context.document.querySelector('#network-map-dialog-body').innerHTML, /map-help-section/);
    assert.equal(JSON.stringify(view), before);
    assert.equal(app.calls.length, 2);
  });
}
