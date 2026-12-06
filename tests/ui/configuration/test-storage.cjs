const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');

test('configuration switches the data directory and shows a fallback warning', async () => {
  const requests = [];
  const run = app(async (...args) => {
    requests.push(args);
    if (args[0] === 'main.Desktop.State') {
      return {projects:[], settings:{language:'en'}, data_directory:'/default', default_data_directory:'/default',
        storage_warning:'dataDirectoryEmpty', storage_paths:{database:'/default/vulman.db', key:'/default/vulman.key'}};
    }
  });
  run(`
    location.hash = '#settings';
    state = {data_directory:'/alternate', default_data_directory:'/default'};
    const form = $('#settings-form');
    form.querySelector = () => null;
    form.querySelectorAll = () => [];
    localize = () => {};
    render = () => {$('#main').innerHTML = storageDirectoryHTML() + storagePathsHTML();};
    var warningShown;
    toast = (message, warning) => {warningShown = warning ? message : '';};
  `);
  assert.match(run('storageDirectoryHTML()'), /Use default/);
  await run(`changeDataDirectory('/empty')`);
  assert.deepEqual(requests, [['main.Desktop.ChangeDataDirectory','/empty'], ['main.Desktop.State']]);
  const html = run(`$('#main').innerHTML`);
  assert.match(html, /value="\/default"/);
  assert.match(html, /empty or missing/);
  assert.match(html, /\/default\/vulman\.db/);
  assert.match(run('warningShown'), /using the default data directory/);
});

test('Configuration groups workspace, key and catalog database paths under File & Databases',()=>{
  const run=app();
  run(`state={settings:{language:'en',sources:{},scanners:{}},token_status:{github:true,snyk:true},saved_token_status:{github:true},storage_paths:{database:'/custom data/vulman.db',key:'/custom data/vulman.key'},cve_database:{path:'/custom data/vulman-cve.db'},nvd_database:{path:'/custom data/vulman-nvd.db'},osv_database:{path:'/custom data/vulman-osv.db'}};renderSettings()`);
  const html=run(`document.querySelector('#main').innerHTML`);
  assert.match(html,/<code>\/custom data\/vulman.db<\/code>/);
  assert.match(html,/<code>\/custom data\/vulman.key<\/code>/);
  for (const source of ['cve','nvd','osv']) {
    assert.match(html, new RegExp(`<dt>${source.toUpperCase()} catalog database</dt><dd><code data-catalog-path="${source}">/custom data/vulman-${source}\\.db</code>`));
    assert.ok(html.indexOf('File &amp; Databases') < html.indexOf(`data-catalog-path="${source}"`));
    assert.ok(html.indexOf(`data-catalog-path="${source}"`) < html.indexOf('id="advanced-settings"'));
  }
  assert.match(html,/GitHub personal access token[^]*?type="password" name="token_github"/);
  assert.match(html, /<input[^>]+name="token_github"[^>]*placeholder="••••••"/);
  assert.match(html, /<input[^>]+name="token_snyk"[^>]*placeholder=""/);
  assert.equal([...html.matchAll(/data-credential-toggle=/g)].length, 5);
  assert.ok(html.indexOf('Local storage uses AES-GCM')<html.indexOf('class="storage-paths database-paths"'));
  run(`lang='ja'`);
  assert.match(run('storagePathsHTML()'),/暗号化キーファイル/);
  assert.match(run('storagePathsHTML()'),/CVE カタログデータベース/);
  assert.match(run('storagePathsHTML()'),/NVD カタログデータベース/);
  assert.match(run('storagePathsHTML()'),/OSVカタログデータベース/);
  const windowsPath=String.raw`C:\Users\Example\Vulman\vulman.db`;
  run(`state.storage_paths.database=${JSON.stringify(windowsPath)}`);
  assert.ok(run('storagePathsHTML()').includes(windowsPath));
  run(`state.storage_paths.key='/custom/<data>&/vulman.key'`);
  assert.match(run('storagePathsHTML()'),/\/custom\/&lt;data&gt;&amp;\/vulman.key/);
});
