const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');
const {scopeSearchFixture, inventory, chooseStackFilter, repositoryFilterInventory} = require('../helpers/fixtures.cjs');

test('selection dropdown closes with Escape or an outside click', () => {
  const run = app();
  run(`
    var focused=false;
    const picker={open:true,contains:target=>target==='inside',querySelector:()=>({focus(){focused=true;}})};
    document.querySelectorAll=()=>[picker];
    const query=document.querySelector.bind(document);
    document.querySelector=(selector,root)=>root===picker?picker.querySelector():query(selector);
    closeAssessmentPicker({type:'click',target:'inside'});
  `);
  assert.equal(run('picker.open'), true);
  run(`closeAssessmentPicker({type:'keydown',key:'Escape',target:'inside'})`);
  assert.equal(run('picker.open'), false);
  assert.equal(run('focused'), true);
  run(`picker.open=true;focused=false;closeAssessmentPicker({type:'click',target:'outside'})`);
  assert.equal(run('picker.open'), false);
  assert.equal(run('focused'), false);
});

test('selection menus stay within the window and open upward when space below is limited', () => {
  const run = app();
  run(`
    window.innerHeight=768;window.innerWidth=1024;
    let rect={top:680,bottom:718,right:600};
    const menu={scrollHeight:2000,offsetWidth:420,style:{}};
    const summary={getBoundingClientRect:()=>rect};
    const picker={open:true,querySelector:selector=>selector==='summary'?summary:menu};
    positionScopePicker(picker);
  `);
  assert.equal(run('menu.style.top'), 'auto');
  assert.equal(run('menu.style.bottom'), 'calc(100% + 7px)');
  assert.equal(run('menu.style.maxHeight'), '420px');
  assert.equal(run('menu.style.right'), '0px');
  run(`rect={top:100,bottom:140,right:1040};positionScopePicker(picker);`);
  assert.equal(run('menu.style.top'), 'calc(100% + 7px)');
  assert.equal(run('menu.style.bottom'), 'auto');
  assert.equal(run('menu.style.right'), '32px');
  run(`window.innerHeight=300;window.innerWidth=320;menu.offsetWidth=288;rect={top:70,bottom:110,right:300};positionScopePicker(picker);`);
  assert.equal(run('menu.style.maxHeight'), '167px');
  assert.equal(run('menu.style.right'), '-4px');
  run(`picker.open=false;summary.getBoundingClientRect=()=>{throw new Error('measured hidden menu');};positionScopePicker(picker);`);
});

test('selection menus reposition on resize and outer scrolling without disturbing internal scrolling', () => {
  const run = app();
  run(`
    window.innerHeight=800;window.innerWidth=1200;
    let measurements=0;
    const summary={getBoundingClientRect(){measurements++;return {top:100,bottom:138,right:600};}};
    const menu={scrollHeight:2000,offsetWidth:420,style:{}};
    const picker={open:true,querySelector:selector=>selector==='summary'?summary:menu};
    document.querySelectorAll=()=>[picker];
    positionOpenScopePickers({target:{closest:()=>menu}});
  `);
  assert.equal(run('measurements'), 0);
  run(`positionOpenScopePickers({target:{closest:()=>null}})`);
  assert.equal(run('measurements'), 1);
  run(`window.innerHeight=380;window.listeners.resize({});`);
  assert.equal(run('measurements'), 2);
  assert.equal(run('menu.style.maxHeight'), '219px');
});

test('both selection menus expose a keyboard-focusable scroll region with full item names', () => {
  const run = app();
  inventory(run);
  run(`
    state.projects[0].assets.push(...Array.from({length:150},(_,i)=>({id:'long-'+i,kind:'library',name:'org.example.'+'long-name.'.repeat(25)+i,version:'1'})));
  `);
  const pattern = /class="scope-picker-menu"[^>]*tabindex="0"[^>]*role="region"[^>]*aria-label="Components and repositories"/;
  assert.match(run('assessmentPicker(state.projects[0],t("syncScope"))'), pattern);
  assert.match(run(`techStackFilterHTML('p')`), pattern);
  assert.match(run(`techStackFilterHTML('p')`), /long-name\.149 1/);
  run(`lang='ja'`);
  assert.match(run(`techStackFilterHTML('p')`), /aria-label="コンポーネントとリポジトリ"/);
});

test('dropdown search matches names, versions, multiple terms, and Japanese without changing selection', async () => {
  const run = app();
  scopeSearchFixture(run, [
    ['Language / runtime · Go 1.26.3','Database · PostgreSQL 16','OSS library · acme/core 2.0'],
    ['Code scanner · github.com/Acme/payments','Code scanner · 日本語リポジトリ'],
  ]);
  run(`syncSelection.p=['selected-hidden-item'];filter.stack=['selected-hidden-repository'];`);
  run(`typeScopeSearch(' ＧＯ １．２６ ');`);
  assert.deepEqual(JSON.parse(run('JSON.stringify(visibleScopeLabels())')), ['Language / runtime · Go 1.26.3']);
  assert.equal(run('scopeGroups[0].hidden'), false);
  assert.equal(run('scopeGroups[1].hidden'), true);
  assert.equal(run('scopeMenu.scrollTop'), 0);
  run(`typeScopeSearch('github   ACME');`);
  assert.deepEqual(JSON.parse(run('JSON.stringify(visibleScopeLabels())')), ['Code scanner · github.com/Acme/payments']);
  run(`typeScopeSearch('日本語 リポジトリ');`);
  assert.equal(run('visibleScopeLabels().length'), 1);
  assert.match(run('visibleScopeLabels()[0]'), /日本語リポジトリ/);
  run(`typeScopeSearch('does-not-exist');`);
  assert.equal(run('visibleScopeLabels().length'), 0);
  assert.equal(run('scopeEmpty.hidden'), false);
  assert.equal(run('scopeClear.hidden'), false);
  assert.equal(run('scopeGroups.every(group=>group.hidden)'), true);
  assert.equal(run('syncSelection.p.join()'), 'selected-hidden-item');
  assert.equal(run('filter.stack.join()'), 'selected-hidden-repository');
  await run(`document.listeners.click({target:scopeClear})`);
  assert.equal(run('scopeSearch.value'), '');
  assert.equal(run('visibleScopeLabels().length'), 5);
  assert.equal(run('scopeEmpty.hidden'), true);
  assert.equal(run('scopeClear.hidden'), true);
  assert.equal(run('scopeSearch.focusCount'), 1);
  run(`typeScopeSearch('   ')`);
  assert.equal(run('visibleScopeLabels().length'), 5);
  assert.equal(run('scopeEmpty.hidden'), true);
});

test('searching assessment choices preserves hidden checked components and repositories in the request', async () => {
  const run = app();
  inventory(run);
  run(`
    const repository='remote:'+'a'.repeat(64);
    state.scan_repositories={p:[{key:repository,label:'github.com/owner/demo'}]};
    syncSelection.p=['shared',scanLocationKey('p',repository)];
    var calls=[];invoke=async(...args)=>calls.push(args);refresh=async()=>{};toast=()=>{};
  `);
  const options = JSON.parse(run('JSON.stringify(assessmentOptions(state.projects[0]))'));
  scopeSearchFixture(run, [options.filter(option => !option.target).map(option => option.label), options.filter(option => option.target).map(option => option.label)]);
  run(`typeScopeSearch('postgresql');`);
  assert.equal(run('visibleScopeLabels().length'), 1);
  assert.equal(run('syncSelection.p.length'), 2);
  assert.equal(run('calls.length'), 0);
  run(`changeAssessmentSelection({value:'no-findings',checked:true,dataset:{syncProject:'p'},matches:()=>false})`);
  assert.equal(run('syncSelection.p.length'), 3);
  await run(`syncProject('p',syncSelection.p)`);
  assert.deepEqual(JSON.parse(run('JSON.stringify(calls)')), [
    ['Sync','p',{asset_ids:['shared','no-findings'],scan_targets:['remote:'+'a'.repeat(64)]}],
  ]);
});

test('searching vulnerability filter choices preserves result counts and the active filters', () => {
  const run = app();
  repositoryFilterInventory(run);
  run(`filter.stack=[stackKey('p','shared'),scanLocationKey('p',firstRepo)];bindFilters('p');`);
  const options = JSON.parse(run(`JSON.stringify(techStackOptions('p'))`));
  scopeSearchFixture(run, [options.filter(option => !option.repository).map(option => option.label), options.filter(option => option.repository).map(option => option.label)]);
  run(`typeScopeSearch('postgresql')`);
  assert.equal(run('visibleScopeLabels().length'), 1);
  assert.match(run(`findingsTable('p')`), /Showing 5 matches \(9 total\)/);
  chooseStackFilter(run, run(`stackKey('p','no-findings')`));
  assert.equal(run('techStackFilterSelection().length'), 3);
  assert.match(run(`$('#finding-results').innerHTML`), /Showing 5 matches \(9 total\)/);
  assert.equal(run('filter.search'), '');
  run(`typeScopeSearch('no-such-repository')`);
  assert.equal(run('scopeEmpty.hidden'), false);
  assert.match(run(`findingsTable('p')`), /Showing 5 matches \(9 total\)/);
});

test('dropdown search focuses on opening, resets on closing, and stays separate from refreshed choices', () => {
  const run = app();
  inventory(run);
  scopeSearchFixture(run, [['Project One · demo','Project Two · demo'], ['Code scanner · github.com/owner/demo']]);
  run(`scopePicker.open=true;scopePickerToggled(scopePicker);typeScopeSearch('Project One');`);
  assert.equal(run('scopeSearch.focusCount'), 1);
  assert.equal(run('visibleScopeLabels().length'), 1);
  run(`scopePicker.open=false;scopePickerToggled(scopePicker);`);
  assert.equal(run('scopeSearch.value'), '');
  assert.equal(run('visibleScopeLabels().length'), 3);
  run(`
    scopePicker.open=true;scopePickerToggled(scopePicker);typeScopeSearch('Project Two');
    const query=document.querySelector.bind(document);
    document.querySelector=selector=>selector==='#tech-stack-filter [data-scope-search]'?scopeSearch:query(selector);
    bindFilters();$('#project-filter').listeners.change({target:{value:'q'}});
  `);
  assert.equal(run('scopeSearch.value'), 'Project Two');
  assert.equal(run('visibleScopeLabels().length'), 1);
  assert.match(run(`$('#tech-stack-filter-options').innerHTML`), /Project Two/);
  assert.doesNotMatch(run(`$('#tech-stack-filter-options').innerHTML`), /data-scope-search/);
});

test('both dropdown searches include localized accessible labels and empty-result messages', () => {
  const run = app();
  inventory(run);
  const assessment = run(`assessmentPicker(state.projects[0],t('syncScope'))`);
  const filter = run(`techStackFilterHTML('p')`);
  for (const html of [assessment, filter]) {
    assert.match(html, /type="search" data-scope-search aria-label="Search components and repositories…"/);
    assert.match(html, /data-action="clear-scope-search" aria-label="Clear dropdown search"/);
    assert.match(html, /data-scope-empty role="status" aria-live="polite" hidden>No components or repositories match this search/);
  }
  run(`lang='ja'`);
  assert.match(run(`techStackFilterHTML('p')`), /コンポーネント・リポジトリを検索…/);
  assert.match(run(`techStackFilterHTML('p')`), /検索条件に一致するコンポーネントやリポジトリはありません/);
});
