const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');
const {inventory, findingIDs} = require('../helpers/fixtures.cjs');

test('desktop boots the full workspace through its native bridge', async () => {
  const requests = [];
  const run = app(async (...args) => {
    requests.push(args);
    if (args[0] === 'main.Desktop.Localizations') return bundledLocalizations;
    return {projects:[], settings:{language:'en'}};
  });
  run("location.hash = '#projects'; localize = () => {}; setInterval = () => {}; fetch = () => {throw new Error('unexpected browser fetch');};");
  await run('boot()');
  assert.deepEqual(requests,[['main.Desktop.Localizations'], ['main.Desktop.State']]);
  assert.match(run("document.querySelector('#main').innerHTML"),/data-action="new-project"/);
  assert.match(run("document.querySelector('#nav').innerHTML"),/href="#settings"/);
  assert.match(run("document.querySelector('#nav').innerHTML"),/href="#vulnerabilities"/);
});

test('bundled languages populate both selectors and missing translations use English', async () => {
  const localizations = {
    ...bundledLocalizations,
    'pt-BR': {name:'Português', messages:{projects:'Projetos'}},
  };
  let language = 'ja';
  const run = app(async (method, settings) => {
    if (method === 'main.Desktop.Localizations') return localizations;
    if (method === 'main.Desktop.SaveSettings') language = settings.language;
    if (method === 'main.Desktop.State') {
      return {projects:[], settings:{language, sources:{}, scanners:{}}, token_status:{}};
    }
  });
  run(`
    location.hash = '#settings';
    document.documentElement = {};
    $('#language-select').setAttribute = () => {};
    setInterval = () => {};
  `);
  await run('boot()');
  assert.equal(run('document.documentElement.lang'), 'ja');
  assert.equal(run(`$('#language-select').value`), 'ja');
  assert.match(run(`$('#language-select').innerHTML`), /value="pt-BR" lang="pt-BR" >Português/);
  assert.match(run(`$('#main').innerHTML`), /<select name="language">[^]*?value="ja" lang="ja" selected>日本語/);
  assert.match(run(`$('#main').innerHTML`), /value="pt-BR" lang="pt-BR" >Português/);

  await run(`
    const selector = $('#language-select');
    selector.value = 'pt-BR';
    selector.listeners.change({target:selector});
  `);
  assert.equal(language, 'pt-BR');
  assert.equal(run('document.documentElement.lang'), 'pt-BR');
  assert.equal(run("t('projects')"), 'Projetos');
  assert.equal(run("t('overview')"), 'Overview');
  assert.equal(run('formatResultNumber(1001)'), '1.001');

  language = 'unavailable';
  await run('refresh()');
  assert.equal(run('document.documentElement.lang'), 'en');
});

test('switching pages resets the scroll while polling leaves it alone', () => {
  const run = app();
  run(`
    state = {projects:[], settings:{language:'en'}};
    var events = [];
    render = () => events.push(['render', location.hash]);
    window.scrollTo = (x, y) => events.push(['scroll', x, y]);
    localize = () => {};
    location.hash = '#vulnerabilities'; window.listeners.hashchange(); paintFrame(); paintFrame();
    location.hash = '#overview'; window.listeners.hashchange(); paintFrame(); paintFrame();
    location.hash = '#projects'; window.listeners.hashchange();
    applyPollingState({...state, projects:[{id:'p', assets:[], findings:[]}]});
  `);
  assert.equal(run('history.scrollRestoration'), 'manual');
  assert.deepEqual(JSON.parse(run('JSON.stringify(events)')), [
    ['scroll', 0, 0], ['render', '#vulnerabilities'],
    ['scroll', 0, 0], ['render', '#overview'],
    ['render', '#projects'], ['scroll', 0, 0],
    ['render', '#projects'],
  ]);
});

test('Overview and Vulnerabilities show a localized loading message before rendering', () => {
  const run = app();
  run(`state = {projects:[], settings:{language:'en', sources:{}}};
    location.hash = '#overview'; window.listeners.hashchange();`);
  const main = () => run(`document.querySelector('#main').innerHTML`);
  assert.match(main(), /role="status">Rendering, please wait\./);
  run(`paintFrame(); render();`);
  assert.match(main(), /Rendering, please wait\./);
  run(`paintFrame();`);
  assert.match(main(), /Security overview/);
  assert.doesNotMatch(main(), /Rendering, please wait\./);
  run(`lang = 'ja'; location.hash = '#vulnerabilities'; window.listeners.hashchange();`);
  assert.match(main(), /画面を表示しています。しばらくお待ちください。/);
  run(`paintFrame(); paintFrame();`);
  assert.match(main(), /id="finding-results"/);
});

test('leaving a loading page cancels its render', () => {
  const run = app();
  run(`state = {projects:[], settings:{language:'en', sources:{}}};
    location.hash = '#vulnerabilities'; window.listeners.hashchange(); paintFrame();
    location.hash = '#projects'; window.listeners.hashchange();
    var projectsPage = document.querySelector('#main').innerHTML;
    render = () => {throw new Error('stale page rendered');};
    paintFrame();`);
  assert.match(run('projectsPage'), /Your projects/);
  assert.equal(run(`document.querySelector('#main').innerHTML`), run('projectsPage'));
});

test('Overview severity rows open the workspace findings with the matching severity filter', () => {
  const run = app();
  inventory(run);
  run(`state.settings = {language:'en', sources:{}};
    state.projects[0].findings.push({...state.projects[0].findings[0], id:'CVE-unrated', severity:'UNKNOWN'});
    location.hash = '#overview'; renderOverview();`);
  const main = () => run(`$('#main').innerHTML`);
  const rows = [...main().matchAll(/<a class="severity-row" href="([^"]+)"><span class="severity-label">([^<]+)<\/span>[^]*?<strong>(\d+)<\/strong><\/a>/g)];
  assert.deepEqual(rows.map(row => row.slice(1)), [
    ['#vulnerabilities/CRITICAL', 'Critical', '0'], ['#vulnerabilities/HIGH', 'High', '3'],
    ['#vulnerabilities/MEDIUM', 'Medium', '1'], ['#vulnerabilities/LOW', 'Low', '1'],
    ['#vulnerabilities/UNKNOWN', 'Unrated', '1'],
  ]);
  const navigate = hash => run(`location.hash = ${JSON.stringify(hash)}; window.listeners.hashchange(); paintFrame(); paintFrame();`);
  run(`filter = {search:'old search', severity:'CRITICAL', project:'q', match:'review', stack:'old stack'}; findingsPage = 3;`);
  navigate(rows[1][1]);
  assert.match(main(), /id="severity-filter"[^]*?<option value="HIGH" selected>High<\/option>/);
  assert.deepEqual(findingIDs(main()).sort(), ['CVE-A', 'CVE-CODE', 'CVE-Q']);
  assert.match(main(), /Showing 3 matches \(6 total\)/);
  assert.equal(run('findingsPage'), 1);
  navigate(rows[4][1]);
  assert.match(main(), /<option value="UNKNOWN" selected>Unrated<\/option>/);
  assert.deepEqual(findingIDs(main()), ['CVE-unrated']);
  navigate('#vulnerabilities');
  assert.equal(findingIDs(main()).length, 6);
  navigate('#vulnerabilities/invalid');
  assert.equal(run('filter.severity'), '');
});
