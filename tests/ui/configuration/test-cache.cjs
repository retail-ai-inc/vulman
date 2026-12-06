const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');

test('cache settings expose configurable freshness and runtime cache usage',()=>{
  const run=app();run(`state={settings:{cache_hours:12},cache_stats:{entries:5,bytes:1048576}}`);
  let html=run('cacheSettingsHTML()');
  assert.match(html,/name="cache_hours"[^>]*value="12"/);
  assert.match(html,/Cached queries and records: <strong>5/);
  assert.match(html,/1.00 MiB/);
  run(`lang='ja'`);assert.match(run('cacheSettingsHTML()'),/APIレスポンスキャッシュ/);
});

test('Advanced settings contains the cache controls and opens to reveal invalid input', () => {
  const run = app();
  run(`state={settings:{language:'en',sources:{},scanners:{},cache_hours:12},token_status:{}};renderSettings()`);
  const html = run(`$('#main').innerHTML`);
  const advanced = html.match(/<details class="settings-section advanced-settings"[^>]*>[\s\S]*?<\/details>/)?.[0];
  assert.ok(advanced);
  assert.doesNotMatch(advanced, /<details[^>]*\bopen\b/);
  assert.match(advanced, /<summary>Advanced settings<\/summary>/);
  assert.match(advanced, /<h3>API response cache<\/h3>/);
  for (const name of ['cache_hours','cache_max_entries','cache_max_mib']) {
    assert.match(advanced, new RegExp('name="' + name + '"'));
    assert.doesNotMatch(html.replace(advanced, ''), new RegExp('name="' + name + '"'));
  }
  run(`const section = {open:false}; $('#settings-form').listeners.invalid({target:{closest:() => section}})`);
  assert.equal(run('section.open'), true);
  run(`lang='ja'`);
  assert.match(run('advancedSettingsHTML()'), /詳細設定.*APIレスポンスキャッシュ/s);
});

test('cache capacity controls default to larger limits and show configured capacity',()=>{
  const run=app();run(`state={settings:{cache_hours:6},cache_stats:{}}`);
  let html=run('cacheSettingsHTML()');
  assert.match(html,/name="cache_max_entries"[^>]*value="10000"/);
  assert.match(html,/name="cache_max_mib"[^>]*value="512"/);
  assert.match(html,/10,000 entries \/ 512 MiB/);
  assert.match(html,/Maximum 8 MiB per entry/);
  run(`state.settings.cache_max_entries=25000;state.settings.cache_max_mib=1024`);
  html=run('cacheSettingsHTML()');assert.match(html,/25,000 entries \/ 1,024 MiB/);
  run(`lang='ja'`);assert.match(run('cacheSettingsHTML()'),/キャッシュ件数の上限/);
});

test('cache metrics show hit rate and evictions without an invalid empty ratio',()=>{
  const run=app();run(`state={settings:{},cache_stats:{hits:9,misses:3,evictions:7}}`);
  let html=run('cacheSettingsHTML()');
  assert.match(html,/Fresh cache hits<\/span><strong>9/);
  assert.match(html,/Cache misses<\/span><strong>3/);
  assert.match(html,/Cache hit rate<\/span><strong>75.0%/);
  assert.match(html,/Capacity evictions<\/span><strong>7/);
  run(`state.cache_stats={}`);html=run('cacheSettingsHTML()');assert.match(html,/Cache hit rate<\/span><strong>—/);assert.doesNotMatch(html,/NaN|Infinity/);
});

test('configuration saves cache settings and the GitHub credential',async()=>{
  const run=app();
  run(`state={settings:{},cache_stats:{}};var sent;invoke=async(_method,body)=>{sent=body};refresh=async()=>{};toast=()=>{};var elements={};for(const key of ['language','nvd_url','cve_url','osv_url','ai_provider','openai_model','claude_model'])elements[key]={value:'value'};for(const key of ['nvd','cve','osv'])elements['source_'+key]={checked:true};for(const key of Object.keys(scannerLabels))elements['scanner_'+key]={checked:key==='pip-audit'};for(const key of ['nvd','openai','claude','snyk'])elements['token_'+key]={value:''};elements.token_github={value:' fixture-token '};elements.cache_hours={value:'12'};elements.cache_max_entries={value:'25000'};elements.cache_max_mib={value:'1024'}`);
  run(`var submitSettings = () => saveSettings({preventDefault(){},target:{elements,querySelector(){return {disabled:false}},querySelectorAll(){return []}}});`);
  await run('submitSettings()');
  assert.equal(run('sent.cache_hours'),12);assert.equal(run('sent.cache_max_entries'),25000);assert.equal(run('sent.cache_max_mib'),1024);
  assert.equal(run('sent.tokens.github'),'fixture-token');
  assert.equal(run("sent.scanners['pip-audit']"),true);
  assert.equal(run('elements.token_github.value'), '');
  run(`location.hash = githubTokenSettingsHash; projectTokenSetup = {returnHash:'#project/p/edit'}; elements.token_github.value = 'fixture-token';`);
  await run('submitSettings()');
  assert.equal(run('location.hash'), '#project/p/edit');
});

test('Configuration refreshes cache metrics without replacing unsaved settings',()=>{
  const run=app();run(`location.hash='#settings';state={settings:{cache_max_entries:25000,cache_max_mib:1024},projects:[],cache_stats:{}};var pageRenders=0;render=()=>pageRenders++;applyPollingState({settings:{cache_max_entries:10000,cache_max_mib:512},projects:[],cache_stats:{hits:9,misses:3,evictions:7,entries:5,bytes:1048576}})`);
  assert.equal(run('pageRenders'),0);assert.equal(run('state.settings.cache_max_entries'),25000);
  assert.match(run(`document.querySelector('#cache-metrics').innerHTML`),/75.0%/);
  assert.match(run(`document.querySelector('#cache-metrics').innerHTML`),/Capacity evictions<\/span><strong>7/);
  assert.match(run(`document.querySelector('#cache-usage').innerHTML`),/1.00 MiB/);
});

test('clearing API responses requires confirmation and refreshes metrics without saving drafts', async () => {
  const run = app();
  run(`
    state={settings:{cache_hours:12},data_directory:'/workspace',version:'0:1',cache_stats:{entries:4,bytes:1024,hits:3}};
    const clearButton={disabled:false};
    const calls=[],prompts=[],notices=[];
    let allow=false;
    confirmAction=async message=>{prompts.push(message);return allow;};
    invoke=async method=>{calls.push(method);return {entries:0,bytes:0,hits:3,misses:1,evictions:2};};
    toast=message=>notices.push(message);
    refresh=()=>{throw new Error('Must preserve unsaved form fields');};
    $('#advanced-settings').open=true;
    $('#settings-form input[name="cache_hours"]').value='24';
  `);
  assert.match(run('cacheSettingsHTML()'), /type="button"[^>]*data-action="clear-api-response-cache"[^>]*>Clear API response cache/);
  assert.equal(await run('clearAPIResponseCache(clearButton)'), false);
  assert.equal(run('calls.length'), 0);
  assert.equal(run('state.cache_stats.entries'), 4);
  assert.equal(run('clearButton.disabled'), false);
  assert.match(run('prompts[0]'), /projects, findings, credentials, activity history/);
  assert.match(run('prompts[0]'), /CVE, NVD\/CPE, and OSV databases will be kept/);

  run('allow=true');
  const clearing=run('clearAPIResponseCache(clearButton)');
  assert.equal(run('clearButton.disabled'), true);
  assert.equal(await run('clearAPIResponseCache(clearButton)'), false);
  assert.equal(await clearing, true);
  assert.equal(run('JSON.stringify(calls)'), '["ClearAPIResponseCache"]');
  assert.equal(run('state.cache_stats.entries'), 0);
  assert.equal(run('state.cache_stats.hits'), 3);
  assert.match(run(`$('#cache-usage').innerHTML`), /<strong>0<\/strong>/);
  assert.equal(run(`$('#settings-form input[name="cache_hours"]').value`), '24');
  assert.equal(run('state.settings.cache_hours'), 12);
  assert.equal(run(`$('#advanced-settings').open`), true);
  assert.equal(run('notices[0]'), 'API response cache cleared.');
  assert.equal(run('clearButton.disabled'), false);
});

test('cache clear errors use localized notifications and retain existing metrics', async () => {
  const run=app();
  run(`
    lang='ja';state={settings:{},cache_stats:{entries:7}};
    const clearButton={dataset:{action:'clear-api-response-cache'},disabled:false,closest:selector=>selector==='[data-action]'?clearButton:null};
    const notices=[];
    confirmAction=async()=>true;
    invoke=async()=>{throw {cause:{code:'api_cache_clear_failed'}};};
    toast=(message,error)=>notices.push([message,error]);
  `);
  await run('document.listeners.click({target:clearButton})');
  assert.equal(run('state.cache_stats.entries'),7);
  assert.equal(run('clearButton.disabled'),false);
  assert.equal(run('notices[0][0]'),'APIレスポンスキャッシュを消去できませんでした。');
  assert.equal(run('notices[0][1]'),true);
});

test('a finished cache clear cannot overwrite metrics from another workspace', async () => {
  const run=app();
  run(`
    state={settings:{},data_directory:'/first',version:'0:1',cache_stats:{entries:3}};
    const clearButton={disabled:false};let notices=0;
    confirmAction=async()=>true;
    toast=()=>notices++;
    invoke=async()=>{
      state={...state,data_directory:'/second',version:'1:1',cache_stats:{entries:8}};
      return {entries:0,bytes:0};
    };
  `);
  assert.equal(await run('clearAPIResponseCache(clearButton)'),true);
  assert.equal(run('state.cache_stats.entries'),8);
  assert.equal(run('notices'),0);
});
