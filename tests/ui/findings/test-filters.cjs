const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');
const {unexpectedHTMLTag, htmlEscapingCases, inventory, findingIDs, chooseStackFilter, repositoryFilterInventory} = require('../helpers/fixtures.cjs');

test('vulnerability pages render at most 100 findings and filter the entire sorted result set', async () => {
  const run = app();
  run(`
    location.hash = '#vulnerabilities';
    const findings = Array.from({length: 225}, (_, i) => ({id:'CVE-'+i, title:i >= 100 ? 'Match me' : 'First results', component:'Example', asset_id:'a', severity:i === 224 ? 'CRITICAL' : 'HIGH', match:'cpe', sources:['NVD']}));
    state = {projects:[{id:'p', name:'Example', findings}, {id:'q', name:'Other', findings:[{...findings[0], id:'CVE-other'}]}], settings:{language:'en'}};
    const results = document.querySelector('#finding-results');
    results.querySelector = () => null;
    results.innerHTML = findingsTable();
    const next = {dataset:{findingPage:'next'}, closest:selector=>selector==='[data-finding-page]'?next:null};
  `);
  const html = () => run('results.innerHTML');
  assert.equal(findingIDs(html()).length, 100);
  assert.equal(findingIDs(html())[0], 'CVE-224');
  assert.match(html(), /Showing 1–100 of 226 vulnerabilities/);
  assert.match(html(), /Page 1 of 3/);
  await run('document.listeners.click({target:next})');
  assert.match(html(), /Showing 101–200 of 226 vulnerabilities/);
  assert.equal(findingIDs(html()).length, 100);
  await run('document.listeners.click({target:next})');
  assert.match(html(), /Showing 201–226 of 226 vulnerabilities/);
  assert.equal(findingIDs(html()).length, 26);
  run(`bindFilters(); document.querySelector('#finding-search').listeners.input({target:{value:'match me'}}); advanceTimers(120);`);
  assert.match(html(), /Showing 1–100 of 125 matches \(226 total\)/);
  assert.equal(findingIDs(html())[0], 'CVE-224');
  assert.equal(run('findingsPage'), 1);
  assert.match(run(`findingsTable('p')`), /Showing 1–100 of 125 matches \(225 total\)/);
  run(`findingsPage = 9; state.projects[0].findings = findings.slice(0, 6); results.innerHTML = findingsTable('p');`);
  assert.equal(run('findingsPage'), 1);
  assert.match(html(), /Showing 0 matches \(6 total\)/);
});

test('repository labels follow the vulnerability filter project scope in both languages', () => {
  const run = app();
  inventory(run);
  run(`state.scan_repositories={p:[{key:'remote:'+'a'.repeat(64),label:'github.com/owner/<repo>'}]};`);
  assert.match(run('techStackFilterHTML()'), /All tech stacks &amp; repositories/);
  assert.match(run(`techStackFilterHTML('p')`), /All tech stacks &amp; repositories/);
  assert.match(run(`techStackFilterHTML('q')`), />All tech stacks<\/span>/);
  assert.match(run(`syncControls(state.projects[0])`), /github.com\/owner\/&lt;repo&gt;/);
  assert.doesNotMatch(run(`syncControls(state.projects[0])`), /<repo>/);
  run(`bindFilters();document.querySelector('#project-filter').listeners.change({target:{value:'q'}})`);
  assert.match(run(`$('#tech-stack-filter-options').innerHTML`), />All tech stacks<\/span>/);
  assert.equal(run(`$('#tech-stack-filter')['aria-label']`), 'All tech stacks');
  run(`lang='ja';filter.project='p'`);
  assert.match(run('techStackFilterHTML()'), /すべての技術スタック・リポジトリ/);
  run(`state.projects[1].local_path='/checkout'`);
  assert.match(run(`syncControls(state.projects[1])`), /コードスキャナー · ローカルフォルダー/);
});

test('both vulnerability views default to all tech stacks with correctly scoped options',()=>{
  const run=app();inventory(run);
  const local=run(`filtersHTML(false,'p')`);
  assert.match(local,/id="tech-stack-filter"/);
  assert.match(local,/data-stack-filter-all checked><span>All tech stacks<\/span>/);
  assert.match(local,/Database · PostgreSQL 16/);
  assert.doesNotMatch(local,/Project Two|demo 2/);
  assert.deepEqual(findingIDs(run(`findingsTable('p')`)).sort(),['CVE-A','CVE-CODE','CVE-M','CVE-OLD']);
  const global=run(`filtersHTML(true)`);
  assert.match(global,/Project One · OSS library · demo 1/);
  assert.match(global,/Project Two · OSS library · demo 2/);
  assert.equal(findingIDs(run(`findingsTable()`)).length,5);
});

test('tech stack filtering isolates the chosen project even with duplicate component IDs',()=>{
  const run=app();inventory(run);
  run(`filter.stack=stackKey('p','shared')`);
  assert.deepEqual(findingIDs(run(`findingsTable('p')`)),['CVE-A','CVE-M']);
  assert.deepEqual(findingIDs(run('findingsTable()')),['CVE-A','CVE-M']);
  assert.match(run('filtersHTML(true)'),/data-stack-filter-item[^>]*checked/);
  run(`filter.stack=stackKey('q','shared')`);
  assert.deepEqual(findingIDs(run('findingsTable()')),['CVE-Q']);
});

test('tech stack combines with search, severity, and match type and explains empty results',()=>{
  const run=app();inventory(run);
  run(`filter.stack=stackKey('p','shared');filter.search='first';filter.severity='HIGH';filter.match='package'`);
  assert.deepEqual(findingIDs(run(`findingsTable('p')`)),['CVE-A']);
  run(`filter.severity='LOW'`);
  assert.match(run(`findingsTable('p')`),/No findings match these filters/);
  run(`filter={search:'',severity:'',project:'',match:'',stack:stackKey('p','no-findings')}`);
  assert.match(run(`findingsTable('p')`),/No findings match these filters/);
});

test('changing project narrows the stack options and clears incompatible selections',()=>{
  const run=app();inventory(run);
  run(`filter.stack=stackKey('p','shared');bindFilters();document.querySelector('#project-filter').listeners.change({target:{value:'q'}})`);
  assert.equal(run('filter.stack'),'');
  const options=run(`document.querySelector('#tech-stack-filter-options').innerHTML`);
  assert.match(options,/Project Two · OSS library · demo 2/);
  assert.doesNotMatch(options,/Project One|PostgreSQL/);
  assert.deepEqual(findingIDs(run(`document.querySelector('#finding-results').innerHTML`)),['CVE-Q']);
  chooseStackFilter(run, run(`stackKey('q','shared')`));
  assert.deepEqual(JSON.parse(run('JSON.stringify(filter.stack)')), [run(`stackKey('q','shared')`)]);
});

test('older inventory remains filterable and unattributed scanner findings stay in the Code scanner match filter',()=>{
  const run=app();inventory(run);
  const options=run(`techStackFilterHTML('p')`);
  assert.doesNotMatch(options,/Code scanner · indirect 2/);
  assert.match(options,/Previous inventory · retired-library 0.1/);
  run(`filter.match='scanner'`);
  assert.deepEqual(findingIDs(run(`findingsTable('p')`)),['CVE-CODE']);
  run(`filter.match=''; filter.stack=stackKey('p','retired')`);
  assert.deepEqual(findingIDs(run(`findingsTable('p')`)),['CVE-OLD']);
});

test('scanner findings are grouped under registered repositories and use location-specific severity counts', () => {
  const run = app();
  inventory(run);
  run(`
    const firstRepo = 'remote:' + 'a'.repeat(64);
    const secondRepo = 'remote:' + 'b'.repeat(64);
    const unregisteredRepo = 'remote:' + 'c'.repeat(64);
    const repoLabel = 'github.com/owner/main';
    const [first, second] = state.projects;
    first.local_path = '/checkout';
    state.scan_repositories = {
      p:[{key:firstRepo,label:repoLabel},{key:secondRepo,label:'github.com/owner/empty'}],
      q:[{key:firstRepo,label:repoLabel}],
    };
    const codeFinding = (id, asset_id, component, severity, repository=repoLabel) =>
      ({id, asset_id, component, severity, title:id, match:'scanner', scan_repository:repository, sources:['Trivy']});
    first.findings.push(
      codeFinding('CVE-R1','code:'+firstRepo+':dependency-one','dependency-one','CRITICAL'),
      codeFinding('CVE-R2','code:'+firstRepo+':dependency-two','dependency-two','HIGH'),
      codeFinding('CVE-LEGACY','code:legacy-package','legacy-package','LOW'),
      codeFinding('CVE-REMOVED','code:'+unregisteredRepo+':old','old','CRITICAL','github.com/owner/removed'),
      {...codeFinding('CVE-LOCAL','code:local:dependency-three','dependency-three','MEDIUM',''), scan_target:'local'},
    );
    second.findings.push(codeFinding('CVE-OTHER-PROJECT','code:'+firstRepo+':dependency-one','dependency-one','CRITICAL'));
  `);
  const global = run('techStackFilterHTML()');
  assert.match(global, /Project One · Code scanner · github\.com\/owner\/main/);
  assert.match(global, /Project Two · Code scanner · github\.com\/owner\/main/);
  assert.match(global, /Project One · Code scanner · Local folder/);
  const local = run(`techStackFilterHTML('p')`);
  assert.equal((local.match(/Code scanner · github\.com\/owner\/main/g) || []).length, 1);
  assert.match(local, /Code scanner · github\.com\/owner\/empty/);
  assert.doesNotMatch(local, /dependency-|legacy-package|indirect|owner\/removed|Project Two/);

  run(`filter.stack=scanLocationKey('p', firstRepo);`);
  let table = run('findingsTable()');
  assert.deepEqual(findingIDs(table), ['CVE-R1','CVE-R2','CVE-LEGACY']);
  assert.match(table, /Critical <strong>1<\/strong>/);
  assert.match(table, /High <strong>1<\/strong>/);
  assert.match(table, /Medium <strong>0<\/strong>/);
  assert.match(table, /Low <strong>1<\/strong>/);
  assert.match(table, /Unrated <strong>0<\/strong>/);
  run(`filter.severity='HIGH';`);
  table = run(`findingsTable('p')`);
  assert.deepEqual(findingIDs(table), ['CVE-R2']);
  assert.match(table, /Showing 1 match /);
  assert.match(table, /Critical <strong>1<\/strong>/);
  run(`filter.search='dependency-two';`);
  assert.match(run(`findingsTable('p')`), /Critical <strong>0<\/strong>/);
  run(`filter.search=''; filter.severity=''; filter.stack=scanLocationKey('p', secondRepo);`);
  table = run(`findingsTable('p')`);
  assert.match(table, /Showing 0 matches /);
  assert.equal([...table.matchAll(/<strong>0<\/strong>/g)].length, 5);
  run(`filter.stack=scanLocationKey('p','local');`);
  assert.deepEqual(findingIDs(run(`findingsTable('p')`)), ['CVE-LOCAL']);
});

test('repositories sharing a display label keep their scanner findings separate', () => {
  const run = app();
  inventory(run);
  run(`
    const first = 'remote:' + 'a'.repeat(64), second = 'remote:' + 'b'.repeat(64);
    const label = 'github.com/owner/demo';
    state.scan_repositories = {p:[{key:first,label},{key:second,label}]};
    state.projects[0].findings = [first, second, 'legacy'].map((target, i) => ({
      id:'CVE-'+i, asset_id:'code:'+target+':demo', scan_repository:label, match:'scanner', severity:'HIGH', sources:['Trivy'],
    }));
    filter.stack = scanLocationKey('p', second);
  `);
  const options = run(`techStackFilterHTML('p')`);
  assert.match(options, /github\.com\/owner\/demo \(1\)/);
  assert.match(options, /github\.com\/owner\/demo \(2\)/);
  assert.deepEqual(findingIDs(run(`findingsTable('p')`)), ['CVE-1']);
  run(`filter.stack=[scanLocationKey('p',first),scanLocationKey('p',second)]`);
  assert.deepEqual(findingIDs(run(`findingsTable('p')`)), ['CVE-0','CVE-1']);
});

test('both vulnerability views combine multiple components and repositories without duplicate rows', () => {
  const run = app();
  repositoryFilterInventory(run);
  run(`filter.stack=[stackKey('p','shared'),scanLocationKey('p',firstRepo),scanLocationKey('p',secondRepo),scanLocationKey('p','local'),stackKey('p','shared')]`);
  const projectTable = run(`findingsTable('p')`);
  const globalTable = run('findingsTable()');
  const expected = ['CVE-A','CVE-M','CVE-R1','CVE-R2','CVE-LEGACY','CVE-LOCAL','CVE-OVERLAP'].sort();
  assert.deepEqual(findingIDs(projectTable).sort(), expected);
  assert.deepEqual(findingIDs(globalTable).sort(), expected);
  assert.match(projectTable, /Showing 7 matches \(9 total\)/);
  assert.match(globalTable, /Showing 7 matches \(11 total\)/);
  assert.match(projectTable, /Critical <strong>1<\/strong>/);
  assert.match(projectTable, /High <strong>2<\/strong>/);
  assert.match(projectTable, /Medium <strong>2<\/strong>/);
  assert.match(projectTable, /Low <strong>2<\/strong>/);
  assert.match(projectTable, /Unrated <strong>0<\/strong>/);
  assert.match(run(`techStackFilterHTML('p')`), /4 items selected/);
  assert.equal(run('techStackFilterSelection().length'), 4);
  run(`filter.stack.push(stackKey('q','shared'),scanLocationKey('q',firstRepo))`);
  assert.match(run('findingsTable()'), /Showing 9 matches \(11 total\)/);
  assert.match(run('findingsTable()'), /Critical <strong>2<\/strong>/);
  assert.match(run('findingsTable()'), /High <strong>3<\/strong>/);
  run(`filter.severity='HIGH'`);
  assert.deepEqual(findingIDs(run('findingsTable()')).sort(), ['CVE-A','CVE-R2','CVE-Q'].sort());
  assert.match(run('findingsTable()'), /Critical <strong>2<\/strong>/);
  run(`filter.search='dependency';filter.match='scanner'`);
  assert.deepEqual(findingIDs(run('findingsTable()')), ['CVE-R2']);
  assert.match(run('findingsTable()'), /High <strong>1<\/strong>/);
  assert.match(run('findingsTable()'), /Medium <strong>1<\/strong>/);
});

test('checkbox filter updates counts, keeps the menu open, and distinguishes no selection from All', () => {
  const run = app();
  repositoryFilterInventory(run);
  run(`
    bindFilters('p');
    const picker=$('#tech-stack-filter');picker.open=true;
    const checks=techStackOptions('p').map(option=>({value:option.key,checked:false}));
    document.querySelectorAll=selector=>selector==='[data-stack-filter-item]'?checks:[];
    syncSelection.p=['shared'];findingsPage=4;
  `);
  chooseStackFilter(run, run(`stackKey('p','shared')`));
  chooseStackFilter(run, run(`scanLocationKey('p',firstRepo)`));
  assert.equal(run(`$('#tech-stack-filter-summary').textContent`), '2 items selected');
  assert.equal(run(`$('[data-stack-filter-all]').checked`), false);
  assert.equal(run('checks.filter(input=>input.checked).length'), 2);
  assert.equal(run('picker.open'), true);
  assert.equal(run('findingsPage'), 1);
  assert.match(run(`$('#finding-results').innerHTML`), /Showing 5 matches \(9 total\)/);
  assert.match(run(`techStackFilterHTML('p')`), /2 items selected/);
  assert.equal(run('syncSelection.p.join()'), 'shared');
  chooseStackFilter(run, run(`stackKey('p','shared')`), false);
  chooseStackFilter(run, run(`scanLocationKey('p',firstRepo)`), false);
  assert.equal(run(`$('#tech-stack-filter-summary').textContent`), 'No items selected');
  assert.match(run(`$('#finding-results').innerHTML`), /Showing 0 matches \(9 total\)/);
  assert.equal((run(`$('#finding-results').innerHTML`).match(/<strong>0<\/strong>/g) || []).length, 5);
  assert.equal(run(`$('[data-stack-filter-all]').checked`), false);
  assert.match(run(`techStackFilterHTML('p')`), /No items selected/);
  chooseStackFilter(run, null);
  assert.equal(run(`$('[data-stack-filter-all]').checked`), true);
  assert.equal(run('techStackFilterSelection()'), null);
  assert.match(run(`$('#finding-results').innerHTML`), /Showing 9 of 9 vulnerabilities/);
  assert.equal(run('checks.filter(input=>input.checked).length'), 0);
  run(`lang='ja'`);
  chooseStackFilter(run, run(`stackKey('p','shared')`));
  chooseStackFilter(run, run(`scanLocationKey('p',firstRepo)`));
  assert.equal(run(`$('#tech-stack-filter-summary').textContent`), '2件を選択中');
  assert.match(run(`$('#finding-results').innerHTML`), /一致する結果を 5 件表示（全 9 件）/);
});

test('project filtering retains compatible multiple selections and resets All when none remain', () => {
  const run = app();
  repositoryFilterInventory(run);
  run(`filter.stack=[stackKey('p','shared'),stackKey('q','shared'),scanLocationKey('q',firstRepo)];bindFilters();`);
  run(`$('#project-filter').listeners.change({target:{value:'q'}})`);
  assert.equal(run('techStackFilterSelection().length'), 2);
  assert.match(run(`$('#tech-stack-filter-summary').textContent`), /2 items selected/);
  assert.match(run(`$('#tech-stack-filter-options').innerHTML`), /Project Two · Code scanner/);
  assert.doesNotMatch(run(`$('#tech-stack-filter-options').innerHTML`), /Project One/);
  assert.match(run(`$('#finding-results').innerHTML`), /Showing 2 matches \(11 total\)/);
  assert.equal(run(`$('#tech-stack-filter > summary')['aria-label']`), 'All tech stacks & repositories');
  run(`$('#project-filter').listeners.change({target:{value:''}})`);
  assert.equal(run('techStackFilterSelection().length'), 2);
  assert.match(run(`$('#finding-results').innerHTML`), /Showing 2 matches \(11 total\)/);
  run(`$('#project-filter').listeners.change({target:{value:'p'}})`);
  assert.equal(run('techStackFilterSelection()'), null);
  assert.match(run(`$('#finding-results').innerHTML`), /Showing 9 matches \(11 total\)/);
  assert.equal(run(`$('[data-stack-filter-all]').checked`), true);
});

test('multiple stack filters retain pagination and severity ordering for 30000 findings', () => {
  const run = app();
  repositoryFilterInventory(run);
  run(`
    state.projects[0].findings=Array.from({length:30000},(_,i)=>({
      id:'CVE-large-'+i,title:i>=29990?'Tail advisory':'Advisory',component:'demo',
      asset_id:i%3===0?'shared':'code:'+(i%3===1?firstRepo:secondRepo)+':dependency',
      match:i%3===0?'cpe':'scanner',severity:i===29998?'CRITICAL':'HIGH',sources:['NVD'],
    }));
    filter.stack=[stackKey('p','shared'),scanLocationKey('p',firstRepo)];bindFilters('p');
  `);
  const html = run(`findingsTable('p')`);
  assert.equal(findingIDs(html).length, 100);
  assert.equal(findingIDs(html)[0], 'CVE-large-29998');
  assert.match(html, /Showing 1–100 of 20,000 matches \(30,000 total\)/);
  assert.match(html, /Page 1 of 200/);
  run(`findingsPage=100`);
  chooseStackFilter(run, run(`scanLocationKey('p',firstRepo)`), false);
  assert.equal(run('findingsPage'), 1);
  assert.equal(findingIDs(run(`$('#finding-results').innerHTML`)).length, 100);
  assert.match(run(`$('#finding-results').innerHTML`), /Showing 1–100 of 10,000 matches \(30,000 total\)/);
  assert.match(run(`$('#finding-results').innerHTML`), /Critical <strong>0<\/strong>/);
});

test('stack filters localize labels and escape component and project names',()=>{
  const run=app();inventory(run);
  for (const {script, escapedScript, image, escapedImage} of htmlEscapingCases) {
    run(`lang='ja';state.projects[0].name=${JSON.stringify(script)};state.projects[0].assets[0].name=${JSON.stringify(image)}`);
    const html=run('techStackFilterHTML()');
    assert.match(html,/すべての技術スタック/);
    assert.match(html,/aria-label="すべての技術スタック"/);
    assert.ok(html.includes(escapedScript));
    assert.ok(html.includes(escapedImage));
    assert.doesNotMatch(html,unexpectedHTMLTag);
  }
});

test('result counts use project totals in its tab and all-project totals in the global view',()=>{
  const run=app();inventory(run);
  assert.match(run(`findingsTable('p')`),/Showing 4 of 4 vulnerabilities/);
  assert.match(run('findingsTable()'),/Showing 5 of 5 vulnerabilities/);
  run(`filter.stack=stackKey('p','shared')`);
  assert.match(run(`findingsTable('p')`),/Showing 2 matches \(4 total\)/);
  assert.match(run('findingsTable()'),/Showing 2 matches \(5 total\)/);
});

test('counts update on component, severity, search, and match changes including zero matches',()=>{
  const run=app();inventory(run);
  run(`bindFilters('p')`);
  chooseStackFilter(run, run(`stackKey('p','shared')`));
  assert.match(run(`document.querySelector('#finding-results').innerHTML`),/Showing 2 matches \(4 total\)/);
  run(`document.querySelector('#severity-filter').listeners.change({target:{value:'HIGH'}})`);
  assert.match(run(`document.querySelector('#finding-results').innerHTML`),/Showing 1 match \(4 total\)/);
  run(`document.querySelector('#match-filter').listeners.change({target:{value:'review'}})`);
  assert.match(run(`document.querySelector('#finding-results').innerHTML`),/Showing 0 matches \(4 total\)/);
  run(`document.querySelector('#match-filter').listeners.change({target:{value:''}});document.querySelector('#finding-search').listeners.input({target:{value:'no such advisory'}});advanceTimers(120)`);
  const empty=run(`document.querySelector('#finding-results').innerHTML`);
  assert.match(empty,/Showing 0 matches \(4 total\)/);
  assert.match(empty,/No findings match these filters/);
  run(`document.querySelector('#finding-search').listeners.input({target:{value:''}});document.querySelector('#severity-filter').listeners.change({target:{value:''}})`);
  chooseStackFilter(run, null);
  assert.match(run(`document.querySelector('#finding-results').innerHTML`),/Showing 4 of 4 vulnerabilities/);
});

test('global count retains the workspace total when the project filter changes',()=>{
  const run=app();inventory(run);
  run(`bindFilters();document.querySelector('#project-filter').listeners.change({target:{value:'q'}})`);
  assert.match(run(`document.querySelector('#finding-results').innerHTML`),/Showing 1 match \(5 total\)/);
  run(`document.querySelector('#project-filter').listeners.change({target:{value:''}})`);
  assert.match(run(`document.querySelector('#finding-results').innerHTML`),/Showing 5 of 5 vulnerabilities/);
});

test('result counts handle empty inventories, singular totals, Japanese, and refreshed data',()=>{
  const run=app();inventory(run);
  run(`lang='ja';filter.stack=stackKey('p','shared')`);
  assert.match(run(`findingsTable('p')`),/一致する結果を 2 件表示（全 4 件）/);
  run(`lang='en';filter.stack='';state.projects[0].findings.pop()`);
  assert.match(run(`findingsTable('p')`),/Showing 3 of 3 vulnerabilities/);
  assert.match(run(`findingsTable('q')`),/Showing 1 of 1 vulnerability</);
  run(`state.projects=[]`);
  const empty=run('findingsTable()');
  assert.match(empty,/Showing 0 of 0 vulnerabilities/);
  assert.match(empty,/role="status" aria-live="polite"/);
});
