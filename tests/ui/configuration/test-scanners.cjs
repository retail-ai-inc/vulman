const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');

test('scanner results use the reported OS and distinguish unavailable and denied tools', () => {
  const run = app();
  const summary = run(`scannerResultHTML('composer',{platform:'windows',status:'missing'})`);
  assert.match(summary, /not found on Vulman’s PATH/);
  assert.doesNotMatch(summary, /Composer-Setup|Installation guide|scanner-command/);
  const win = run(`scannerInfoHTML('composer',{platform:'windows',status:'missing'})`);
  assert.match(win,/Composer-Setup\.exe/);
  assert.doesNotMatch(win,/brew install|sudo apt/);
  const debian = run(`scannerInfoHTML('trivy',{platform:'debian',status:'missing'})`);
  assert.match(debian,/signed package repository/);
  assert.match(debian,/apt-get install trivy/);
  assert.doesNotMatch(debian,/brew install|trivy\.exe/);
  const pip = run(`scannerSettingsHTML({'pip-audit':true})`);
  assert.match(pip,/name="scanner_pip-audit" checked data-scanner-check="pip-audit"/);
  assert.match(pip, /data-action="scanner-info" data-scanner="pip-audit" aria-haspopup="dialog"/);
  assert.match(pip, /id="scanner-recheck-pip-audit"[^>]*>Check again/);
  assert.match(run(`scannerInfoHTML('pip-audit',{platform:'darwin',status:'missing'})`),/brew install pip-audit/);
  assert.match(run(`lang='ja'; scannerInfoHTML('pip-audit',{platform:'windows',status:'missing'})`),/pipx install pip-audit/);
  run(`lang='en'`);
  const denied = run(`scannerInfoHTML('npm',{platform:'darwin',status:'permission',path:'/tmp/<bin>/npm'})`);
  assert.match(denied,/denied permission/);
  assert.match(denied,/Privacy & Security/);
  assert.match(denied,/\/tmp\/&lt;bin&gt;\/npm/);
  assert.doesNotMatch(denied,/Read & execute|brew install/);
});

test('selecting a scanner probes it and unchecking clears the result', async () => {
  const calls = [];
  const run = app(async (...args) => {
    calls.push(args);
    return {platform:'darwin',status:'ready',path:'/usr/local/bin/trivy'};
  });
  run(`
    const panel = $('#scanner-status-trivy');
    Object.assign(panel, {dataset:{}, isConnected:true});
    const scanner = {dataset:{scannerCheck:'trivy'}, checked:true};
    var checking = checkScanner(scanner);
  `);
  assert.match(run('panel.textContent'), /Checking availability/);
  await run('checking');
  assert.deepEqual(calls,[['main.Desktop.CheckScanner','trivy']]);
  assert.match(run('panel.innerHTML'), /Vulman can run this tool/);
  assert.doesNotMatch(run('panel.innerHTML'), /\/usr\/local\/bin/);
  assert.match(run("scannerInfoHTML('trivy',scannerCheckResults.get('trivy'))"), /\/usr\/local\/bin\/trivy/);
  assert.equal(run("$('#scanner-recheck-trivy').disabled"), false);
  run('scanner.checked = false; checkScanner(scanner)');
  assert.equal(run('panel.hidden'), true);
  assert.equal(run('panel.textContent'), '');
  assert.equal(run("$('#scanner-recheck-trivy').hidden"), true);
  assert.equal(run("scannerCheckResults.has('trivy')"), false);
});

test('Snyk setup is available in More info before enabling and links to its credential without leaving Configuration', async () => {
  const run = app();
  const cards = run('scannerSettingsHTML({})');
  assert.match(cards, /name="scanner_snyk"\s+data-scanner-check="snyk"/);
  assert.match(cards, /data-action="scanner-info" data-scanner="snyk"/);
  assert.doesNotMatch(cards, /API credentials → Snyk token|authenticate-to-use-the-cli/);
  const setup = run("scannerInfoHTML('snyk')");
  assert.match(setup, /API credentials → Snyk token/);
  assert.match(setup, /Run configured code scanners.*Scan code/);
  assert.match(setup, /authenticate-to-use-the-cli/);
  assert.match(run(`scannerInfoHTML('snyk',{platform:'darwin',status:'missing'})`), /brew install snyk\/tap\/snyk/);
  assert.match(run(`scannerInfoHTML('snyk',{platform:'windows',status:'missing'})`), /snyk\.exe/);
  assert.match(run(`scannerInfoHTML('snyk',{platform:'debian',status:'missing'})`), /standalone Linux CLI/);
  assert.match(run(`scannerInfoHTML('snyk',{status:'ready'})`), /checks the token during a scan/);
  run(`lang='ja'; state={token_status:{}}; location.hash='#settings';`);
  assert.match(run("scannerInfoHTML('snyk')"), /Snyk トークン欄へ移動/);
  const credentials = run('credentialSettingsHTML()');
  assert.match(credentials, /id="credential-snyk"[^>]*aria-describedby="credential-snyk-hint"/);
  assert.match(credentials, /SNYK_TOKEN として Snyk CLI に渡します/);
  await run(`
    var calls = [];
    const input = $('#credential-snyk');
    Object.assign(input, {value:'draft', scrollIntoView(){ calls.push('scroll'); }, focus(){ calls.push('focus'); }});
    Object.assign($('#scanner-info-dialog'), {open:true,close(){this.open=false;calls.push('close');}});
    const snykButton = {dataset:{action:'focus-snyk-token'}};
    document.listeners.click({target:{closest:selector => selector === '[data-action]' ? snykButton : null}});
  `);
  assert.equal(run("calls.join(',')"), 'close,scroll,focus');
  assert.equal(run('location.hash'), '#settings');
  assert.equal(run('input.value'), 'draft');
});
