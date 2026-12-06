const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');
const {scopeSearchFixture, workflowFixture} = require('../helpers/fixtures.cjs');

test('NVD catalogue progress preserves Configuration drafts and controls both datasets', async () => {
  const run = app();
  run(`
    state = {version:'1', projects:[], settings:{language:'en',sources:{},scanners:{},nvd_update_schedule:'two_hourly'},token_status:{}};
    location.hash = '#settings';
    renderSettings();
    const savedHTML = $('#main').innerHTML;
    $('#settings-form').draft = 'keep this unsaved token';
    applyPollingState({version:'1',cache_stats:{},nvd_database:{running:true,phase:'importing',records:1200,cpes:100000,imported:512,import_total:1024,feed:'2026',feeds_done:2,feeds_total:28,resumable:true}});
  `);
  assert.equal(run(`$('#main').innerHTML === savedHTML`), true);
  assert.equal(run(`$('#settings-form').draft`), 'keep this unsaved token');
  assert.match(run(`$('#nvd-database-status').innerHTML`), /NVD advisories 1,200/);
  assert.match(run(`$('#nvd-database-status').innerHTML`), /CPE dictionary entries 100,000/);
  assert.match(run(`$('#nvd-database-status').innerHTML`), /2 of 28 feeds complete/);
  assert.match(run(`$('#nvd-database-status').innerHTML`), /Records imported: 512 \/ 1,024/);
  assert.match(run(`$('#nvd-database-status').innerHTML`), /class="database-update-progress" max="1024" value="512"/);
  assert.match(run(`$('#nvd-database-status').innerHTML`), /max="28" value="2"/);
  assert.match(run(`$('#nvd-database-status').innerHTML`), /Current feed: NVD 2026/);
  assert.equal(run(`$('[data-action="update-nvd-database"]').disabled`), true);
  assert.equal(run(`$('[data-action="stop-nvd-database"]').hidden`), false);
  assert.match(run('nvdDatabaseSettingsHTML()'), /value="two_hourly" selected/);
  run(`applyPollingState({version:'1',cache_stats:{},nvd_database:{running:true,phase:'downloading',feed:'dictionary',downloaded:1048576,download_total:4194304,feeds_done:27,feeds_total:28,resumable:true}})`);
  assert.match(run(`$('#nvd-database-status').innerHTML`), /Downloaded 1\.0 \/ 4\.0 MiB · 25%/);
  assert.match(run(`$('#nvd-database-status').innerHTML`), /max="4194304" value="1048576"/);
  assert.match(run(`$('#nvd-database-status').innerHTML`), /Current feed: CPE dictionary/);
  assert.equal(run(`$('#main').innerHTML === savedHTML`), true);
  assert.equal(run(`$('#settings-form').draft`), 'keep this unsaved token');
  run(`
    const requests = [];
    var allow = false;
    confirmAction = async () => allow;
    invoke = async (...args) => {requests.push(args);return {version:'1',cache_stats:{},nvd_database:{running:false,phase:'interrupted'}};};
    var action = {dataset:{action:'rebuild-nvd-database'},closest:selector => selector === '[data-action]' ? action : null};
  `);
  await run('document.listeners.click({target:action})');
  assert.equal(run('requests.length'), 0);
  run('allow = true');
  await run('document.listeners.click({target:action})');
  assert.equal(run('requests[0][0]'), 'RebuildNVDDatabase');
  run(`action.dataset.action = 'update-nvd-database';`);
  await run('document.listeners.click({target:action})');
  assert.equal(run('requests[2][0]'), 'UpdateNVDDatabase');
  run(`action.dataset.action = 'stop-nvd-database';`);
  await run('document.listeners.click({target:action})');
  assert.equal(run('requests[4][0]'), 'StopNVDDatabaseUpdate');
  run(`updateNVDDatabaseStatus({running:false,phase:'failed',error:'<unsafe>'});lang = 'ja';`);
  assert.match(run(`$('#nvd-database-status').innerHTML`), /&lt;unsafe&gt;/);
  assert.doesNotMatch(run(`$('#nvd-database-status').innerHTML`), /<progress/);
  assert.match(run('nvdDatabaseSettingsHTML()'), /ローカル NVD データベースと CPE 辞書/);
});

test('CVE database progress updates without replacing an unsaved Configuration form', () => {
  const run = app();
  run(`
    state = {version:'1', projects:[], settings:{language:'en', sources:{}, scanners:{}, cve_update_schedule:'daily'}, token_status:{}};
    location.hash = '#settings';
    renderSettings();
    const formHTML = $('#main').innerHTML;
    $('#settings-form').draft = 'unsaved token';
    applyPollingState({version:'1', cache_stats:{}, cve_database:{running:true, phase:'importing', imported:512, import_total:2048, records:1000, bytes:1048576, resumable:true}});
  `);
  assert.equal(run(`$('#main').innerHTML === formHTML`), true);
  assert.equal(run(`$('#settings-form').draft`), 'unsaved token');
  assert.match(run(`$('#cve-database-status').innerHTML`), /Importing CVE records/);
  assert.match(run(`$('#cve-database-status').innerHTML`), /Archive entries processed: 512 \/ 2,048/);
  assert.match(run(`$('#cve-database-status').innerHTML`), /class="database-update-progress" max="2048" value="512"/);
  assert.equal(run(`$('[data-action="update-cve-database"]').disabled`), true);
  assert.equal(run(`$('[data-action="stop-cve-database"]').hidden`), false);
  assert.match(run('cveDatabaseSettingsHTML()'), /name="cve_update_schedule"[^]*?value="daily" selected/);
  run(`applyPollingState({version:'1',cache_stats:{},cve_database:{running:true,phase:'downloading',downloaded:1048576,download_total:2097152}})`);
  assert.match(run(`$('#cve-database-status').innerHTML`), /Downloaded 1\.0 \/ 2\.0 MiB · 50%/);
  assert.match(run(`$('#cve-database-status').innerHTML`), /max="2097152" value="1048576"/);
  assert.equal(run(`$('#main').innerHTML === formHTML`), true);
  assert.equal(run(`$('#settings-form').draft`), 'unsaved token');
  run(`updateCVEDatabaseStatus({phase:'cleaning',running:true});`);
  assert.match(run(`$('#cve-database-status').innerHTML`), /Cleaning previous CVE catalogue/);
  assert.match(run(`$('#cve-database-status').innerHTML`), /<progress class="database-update-progress"  aria-label=/);
  run(`updateCVEDatabaseStatus({phase:'failed',error:'<private>',running:false});`);
  assert.match(run(`$('#cve-database-status').innerHTML`), /&lt;private&gt;/);
  assert.doesNotMatch(run(`$('#cve-database-status').innerHTML`), /<progress/);
  assert.equal(run(`$('[data-action="update-cve-database"]').disabled`), false);
  run(`lang='ja';`);
  assert.match(run('cveDatabaseSettingsHTML()'), /ローカル CVE データベース/);
});

test('OSV Configuration selection and progress polling preserve drafts and localize ecosystem data', () => {
  const run = app();
  run(`
    state = {version:'1',projects:[],settings:{language:'en',sources:{},scanners:{},osv_update_schedule:'daily',osv_ecosystems:['Go']},token_status:{},osv_ecosystem_options:['Go','PyPI','<unsafe>'],osv_suggested_ecosystems:['PyPI']};
    location.hash = '#settings';
    renderSettings();
    const originalHTML = $('#main').innerHTML;
    $('#settings-form').draft = 'unsaved secret';
    applyPollingState({version:'1',cache_stats:{},osv_database:{running:true,phase:'importing',feed:'Go',feeds_done:0,feeds_total:2,resumable:true,imported:256,import_total:600,ecosystems:[{ecosystem:'Go',phase:'importing',records:0},{ecosystem:'PyPI',phase:'queued'}]}});
  `);
  assert.equal(run(`$('#main').innerHTML === originalHTML`), true);
  assert.equal(run(`$('#settings-form').draft`), 'unsaved secret');
  assert.match(run('originalHTML'), /data-osv-ecosystem value="Go" checked/);
  assert.match(run('originalHTML'), /&lt;unsafe&gt;/);
  assert.doesNotMatch(run('originalHTML'), /<unsafe>/);
  assert.match(run(`$('#osv-database-status').innerHTML`), /Records imported: 256 \/ 600/);
  assert.match(run(`$('#osv-database-status').innerHTML`), /max="600" value="256"/);
  assert.match(run(`$('#osv-database-status').innerHTML`), /0 of 2 ecosystems complete/);
  assert.equal(run(`$('[data-action="update-osv-database"]').disabled`), true);
  assert.equal(run(`$('[data-action="stop-osv-database"]').hidden`), false);
  run(`applyPollingState({version:'1',cache_stats:{},osv_database:{running:true,phase:'downloading',feed:'PyPI',downloaded:1048576,download_total:2097152}})`);
  assert.match(run(`$('#osv-database-status').innerHTML`), /Downloaded 1\.0 \/ 2\.0 MiB · 50%/);
  assert.match(run(`$('#osv-database-status').innerHTML`), /Current ecosystem: PyPI/);
  run(`lang = 'ja'`);
  assert.match(run('osvDatabaseSettingsHTML()'), /ローカルOSVデータベース/);
});

test('compact database sections keep controls and counts visible while details stay in More info', () => {
  const run = app();
  run(`
    state = {settings:{},projects:[],cve_database:{initialized:true,records:1200,path:'/example/cve.db'},nvd_database:{initialized:true,records:2300,cpes:5000,path:'/example/nvd.db'},osv_database:{initialized:true,records:3400,path:'/example/osv.db',ecosystems:[{ecosystem:'Go',records:3000,phase:'complete'}]}};
    localize = () => {};
    Object.assign($('#database-info-dialog'), {dataset:{},querySelector:selector=>document.querySelector(selector),showModal(){this.open=true;}});
  `);
  for (const source of ['cve','nvd','osv']) {
    const html = run(`localDatabaseSettingsHTML('${source}')`);
    assert.match(html, new RegExp(`data-action="database-info" data-database="${source}"`));
    assert.match(html, new RegExp(`data-action="update-${source}-database"`));
    assert.match(html, new RegExp(`data-action="rebuild-${source}-database"`));
    assert.match(html, new RegExp(`name="${source}_update_schedule"`));
    assert.doesNotMatch(html, /\/example\/|small transactions|checksum-verified|additional disk space/);
    run(`openDatabaseInfo('${source}')`);
    assert.equal(run("$('#database-info-dialog').open"), true);
    assert.doesNotMatch(run("$('#database-info-body').innerHTML"), /storage-paths|\/example\//);
    assert.match(run('storagePathsHTML()'), new RegExp(`/example/${source}\\.db`));
    assert.match(run("$('#database-info-body').innerHTML"), /atomically/);
  }
  assert.doesNotMatch(run('osvDatabaseStatusHTML(state.osv_database)'), /osv-ecosystem-status/);
  assert.match(run("$('#database-info-body').innerHTML"), /osv-ecosystem-status[^]*Go[^]*3,000/);
  run("lang='ja';openDatabaseInfo('nvd')");
  assert.match(run("$('#database-info-title').textContent"), /ローカル NVD データベースと CPE 辞書/);
});

test('database detail progress refreshes independently without replacing notes or settings drafts', () => {
  const run = app();
  run(`
    state={settings:{},nvd_database:{initialized:true,records:10,source_at:'2026-11-21T01:00:00Z',path:'/example/<nvd>.db'}};
    localize=()=>{};
    Object.assign($('#database-info-dialog'),{dataset:{},querySelector:selector=>document.querySelector(selector),showModal(){this.open=true;}});
    openDatabaseInfo('nvd');
    var originalNotes=$('#database-info-body').innerHTML;
    $('#settings-form').draft='unsaved';
    updateNVDDatabaseStatus({running:true,phase:'importing',imported:512,import_total:1024,feed:'2026',records:20,path:'/example/<nvd>.db'});
  `);
  assert.match(run('originalNotes'), /Source data checked/);
  assert.doesNotMatch(run('originalNotes'), /storage-paths|nvd&gt;\.db/);
  assert.match(run('storagePathsHTML()'), /&lt;nvd&gt;\.db/);
  assert.equal(run("$('[data-catalog-path=\"nvd\"]').textContent"), '/example/<nvd>.db');
  assert.equal(run("$('#database-info-body').innerHTML"), run('originalNotes'));
  assert.match(run("$('#database-info-status').innerHTML"), /max="1024" value="512"/);
  assert.equal(run("$('#settings-form').draft"), 'unsaved');
  const nvdStatus = run("$('#database-info-status').innerHTML");
  run("updateCVEDatabaseStatus({running:true,phase:'downloading'})");
  assert.equal(run("$('#database-info-status').innerHTML"), nvdStatus);
  run("updateNVDDatabaseStatus({phase:'failed',message:{code:'permission_denied'},error:'<error>'})");
  assert.match(run("$('#database-info-status').innerHTML"), /&lt;error&gt;/);
});

test('OSV ecosystems use a searchable dropdown with checked inputs and localized selection counts', () => {
  const run = app();
  run(`state={settings:{osv_ecosystems:['Go','PyPI']},osv_ecosystem_options:['Go','npm','PyPI'],projects:[]}`);
  const html = run('osvDatabaseSettingsHTML()');
  assert.match(html, /<details class="scope-picker" id="osv-ecosystem-picker">/);
  assert.match(html, /<summary aria-labelledby="osv-ecosystems-label osv-selection-summary">/);
  assert.match(html, /data-osv-selection-summary>2 selected/);
  assert.match(html, /class="scope-picker-menu" tabindex="0" role="region" aria-label="Downloaded ecosystems"/);
  assert.match(html, /type="search" data-scope-search aria-label="Search ecosystems…"/);
  assert.match(html, /data-scope-empty role="status" aria-live="polite" hidden>No ecosystems match this search/);
  assert.doesNotMatch(html, /osv-ecosystems-grid/);
  assert.match(html, /data-osv-ecosystem value="Go" checked/);
  assert.match(html, /data-osv-ecosystem value="PyPI" checked/);
  run(`
    document.querySelectorAll=()=>[{checked:true},{checked:true},{checked:true}];
    updateOSVEcosystemSelectionSummary();
  `);
  assert.equal(run("$('[data-osv-selection-summary]').textContent"), '3 selected');
  run(`lang='ja'`);
  const japanese = run('osvDatabaseSettingsHTML()');
  assert.match(japanese, /aria-label="ダウンロード対象のエコシステム"/);
  assert.match(japanese, /aria-label="エコシステムを検索…"/);
  assert.match(japanese, /検索条件に一致するエコシステムはありません。/);
});

test('searching OSV ecosystems preserves hidden selections when saving Configuration', async () => {
  const run = app();
  scopeSearchFixture(run, [['Go','npm','PyPI','Packagist']]);
  run(`
    state = {settings:{osv_ecosystems:['Go','PyPI']},projects:[]};
    const inputs = scopeGroups[0].rows.map(row => ({value:row.textContent, checked:['Go','PyPI'].includes(row.textContent)}));
    const queryAll = document.querySelectorAll;
    document.querySelectorAll = selector => selector === '[data-osv-ecosystem]:checked' ? inputs.filter(input => input.checked) : queryAll(selector);
    typeScopeSearch('Ｐａｃｋａｇｉｓｔ');
    const elements = {};
    for (const key of ['language','nvd_url','cve_url','osv_url','ai_provider','openai_model','claude_model']) elements[key] = {value:'value'};
    for (const key of ['nvd','cve','osv']) elements['source_'+key] = {checked:true};
    for (const {id} of scannerDefinitions()) elements['scanner_'+id] = {checked:false};
    for (const key of Object.keys(credentialLabels)) elements['token_'+key] = {value:''};
    elements.osv_update_schedule = {value:'daily'};
    elements.cache_hours = {value:'6'};
    elements.cache_max_entries = {value:'10000'};
    elements.cache_max_mib = {value:'512'};
    const form = {elements, querySelector:() => ({disabled:false}), querySelectorAll:selector => selector === '[data-osv-ecosystem]:checked' ? inputs.filter(input => input.checked) : []};
    var saved;
    invoke = async (method, body) => {assertSaveMethod = method; saved = body;};
    var assertSaveMethod;
    refresh = async () => {};
    toast = () => {};
  `);
  assert.equal(run('visibleScopeLabels().join()'), 'Packagist');
  await run('saveSettings({preventDefault(){},target:form})');
  assert.equal(run('assertSaveMethod'), 'SaveSettings');
  assert.deepEqual(JSON.parse(run('JSON.stringify(saved.osv_ecosystems)')), ['Go','PyPI']);
  assert.equal(run('saved.osv_update_schedule'), 'daily');
  run(`inputs[3].checked = true; updateOSVEcosystemSelectionSummary()`);
  assert.equal(run("$('[data-osv-selection-summary]').textContent"), '3 selected');
  await run('saveSettings({preventDefault(){},target:form})');
  assert.deepEqual(JSON.parse(run('JSON.stringify(saved.osv_ecosystems)')), ['Go','PyPI','Packagist']);
});

test('Enter in a dropdown search filters without submitting its surrounding form', () => {
  const run = app();
  scopeSearchFixture(run, [['Go','PyPI','npm']]);
  run(`
    scopePicker.open = true;
    typeScopeSearch('Go');
    var prevented = false;
    closeAssessmentPicker({type:'keydown',key:'Enter',target:scopeSearch,preventDefault(){prevented = true;}});
  `);
  assert.equal(run('prevented'), true);
  assert.equal(run('scopePicker.open'), true);
  assert.equal(run('scopeSearch.value'), 'Go');
  assert.equal(run('visibleScopeLabels().join()'), 'Go');
});

test('OSV queue cards use only their ecosystem progress and refresh without page rendering', () => {
  const run = app();
  workflowFixture(run);
  run(`
    workflow.status='queued';
    workflow.database_waits=[{source:'osv:Go',status:'updating'}];
    state={projects:[{...project,runs:[workflow]}],settings:{language:'en'}};
    const panel={dataset:{syncProjectId:'p',syncRun:'run-1'},querySelector:()=>null,innerHTML:''};
    document.querySelectorAll=()=>[panel];
    render=()=>{throw new Error('unexpected page render');};
    applyPollingState({osv_database:{running:true,phase:'downloading',feed:'PyPI',downloaded:100,download_total:200,ecosystems:[{ecosystem:'Go',phase:'complete',running:false,initialized:true},{ecosystem:'PyPI',phase:'downloading',running:true}]}});
  `);
  assert.match(run('panel.innerHTML'), /Local OSV database · Go/);
  assert.match(run('panel.innerHTML'), /OSV update complete/);
  assert.doesNotMatch(run('panel.innerHTML'), /50%|Current ecosystem: PyPI/);
});

test('OSV actions require saved selections and rebuilding confirmation', async () => {
  const run = app();
  run(`
    state={version:'1',projects:[],settings:{osv_ecosystems:['Go']}};
    const inputs=[{value:'Go',checked:true},{value:'PyPI',checked:false}];
    document.querySelectorAll=selector=>selector.includes('[data-osv-ecosystem]')?inputs.filter(input=>!selector.includes(':checked')||input.checked):[];
    var calls=[],notice,allow=false;
    toast=text=>notice=text;
    confirmAction=async()=>allow;
    invoke=async(...args)=>{calls.push(args);return {version:'1',cache_stats:{},osv_database:{running:false,phase:'complete'}};};
    var action={dataset:{action:'rebuild-osv-database'},closest:selector=>selector==='[data-action]'?action:null};
  `);
  await run('document.listeners.click({target:action})');
  assert.equal(run('calls.length'), 0);
  run('allow=true');
  await run('document.listeners.click({target:action})');
  assert.equal(run('calls[0][0]'), 'RebuildOSVDatabase');
  run(`action.dataset.action='update-osv-database'; inputs[1].checked=true; calls=[];`);
  await run('document.listeners.click({target:action})');
  assert.equal(run('calls.length'), 0);
  assert.match(run('notice'), /Save configuration/);
  run(`inputs[1].checked=false;`);
  await run('document.listeners.click({target:action})');
  assert.equal(run('calls[0][0]'), 'UpdateOSVDatabase');
  run(`action.dataset.action='stop-osv-database'; calls=[];`);
  await run('document.listeners.click({target:action})');
  assert.equal(run('calls[0][0]'), 'StopOSVDatabaseUpdate');
});

test('CVE database actions call the native bridge and rebuilding requires confirmation', async () => {
  const run = app();
  run(`
    state = {version:'1', projects:[], settings:{language:'en'}, cache_stats:{}};
    location.hash = '#settings';
    const requests = [];
    invoke = async (...args) => { requests.push(args); return {version:'1',cache_stats:{},cve_database:{running:false,phase:'interrupted'}}; };
    var allowRebuild = false;
    confirmAction = async () => allowRebuild;
    var action = {dataset:{action:'rebuild-cve-database'},closest:selector => selector === '[data-action]' ? action : null};
  `);
  await run('document.listeners.click({target:action})');
  assert.equal(run('requests.length'), 0);
  run('allowRebuild = true');
  await run('document.listeners.click({target:action})');
  assert.equal(run('requests[0][0]'), 'RebuildCVEDatabase');
  run(`action.dataset.action = 'update-cve-database';`);
  await run('document.listeners.click({target:action})');
  assert.equal(run('requests[2][0]'), 'UpdateCVEDatabase');
  run(`action.dataset.action = 'stop-cve-database';`);
  await run('document.listeners.click({target:action})');
  assert.equal(run('requests[4][0]'), 'StopCVEDatabaseUpdate');
});
