const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');
const {inventory, componentDialog} = require('../helpers/fixtures.cjs');

test('project folder browsing fills the path and keeps it when the dialog is cancelled', async () => {
  const requests = [];
  const selected = ['/work/my project', ''];
  const run = app(async (...args) => {requests.push(args); return selected.shift();});
  run(`
    const folder = {value:'/work', isConnected:true};
    const form = {elements:{local_path:folder}};
    const browse = {dataset:{action:'browse-local-repository'}, closest:selector => ({'[data-action]':browse, form})[selector]};
  `);
  await run(`document.listeners.click({target:browse})`);
  assert.equal(run('folder.value'), '/work/my project');
  await run(`document.listeners.click({target:browse})`);
  assert.equal(run('folder.value'), '/work/my project');
  assert.deepEqual(requests, [
    ['main.Desktop.ChooseFolder','Choose a local repository folder','/work'],
    ['main.Desktop.ChooseFolder','Choose a local repository folder','/work/my project'],
  ]);
});

test('Tech stack tab offers Add component for empty and populated projects and disables it during sync',()=>{
  const run=app();inventory(run);run(`projectTab='techStack';renderProject('p')`);
  assert.match(run(`document.querySelector('#project-tab-content').innerHTML`),/data-action="add-component" data-id="p" >\+ Add component/);
  run(`state.projects[0].assets=[];renderProject('p')`);
  const empty=run(`document.querySelector('#project-tab-content').innerHTML`);
  assert.match(empty,/data-action="add-component"/);assert.match(empty,/No components registered/);
  run(`state.projects[0].syncing=true;renderProject('p')`);
  assert.match(run(`document.querySelector('#project-tab-content').innerHTML`),/data-action="add-component" data-id="p" disabled/);
  run(`lang='ja';state.projects[0].syncing=false;renderProject('p')`);
  assert.match(run(`document.querySelector('#project-tab-content').innerHTML`),/\+ コンポーネントを追加/);
});

test('Add component opens a blank focused form without changing project inventory',()=>{
  const run=app();componentDialog(run);
  assert.equal(run(`openComponent('missing')`),false);
  run(`state.projects[0].syncing=true`);
  assert.equal(run(`openComponent('p')`),false);
  run(`state.projects[0].syncing=false`);
  assert.equal(run(`openComponent('p')`),true);
  const html=run(`document.querySelector('#component-fields').field.innerHTML`);
  assert.match(html,/data-field="name" value="" required/);
  assert.match(html,/data-field="version" value="" required/);
  assert.match(html,/data-field="ecosystem"/);assert.match(html,/data-field="cpe"/);
  assert.doesNotMatch(html,/asset-remove/);
  assert.equal(run('focused'),1);assert.equal(run('opened'),1);
  assert.equal(run(`state.projects[0].assets.length`),2);
  run(`componentDraft.assets[0].version='changed draft'`);
  assert.equal(run(`state.projects[0].assets[0].version`),'1');
});

test('disabled OSV hides ecosystem controls while retaining their values in project saves',()=>{
  const run=app();componentDialog(run);
  run(`
    state.settings={sources:{osv:false}};
    var savedAsset={id:'a',kind:'language',name:'Go',version:'1.26',ecosystem:'Go',cpe:''};
    var fields=componentFields(savedAsset);
    var hiddenEcosystem={type:'hidden',dataset:{field:'ecosystem'},value:savedAsset.ecosystem};
    fields.querySelectorAll=()=>[hiddenEcosystem];
    var form={dataset:{},elements:{name:{value:'Project'},description:{value:''},local_path:{value:''},schedule:{value:'off'},scan_code:{checked:false}},
      querySelectorAll:selector=>selector==='.asset-field'?[fields]:[]};
  `);
  const html=run('fields.innerHTML');
  assert.doesNotMatch(html, /OSV ecosystem|<select data-field="ecosystem"/);
  assert.match(html, /<input type="hidden" data-field="ecosystem" value="Go">/);
  assert.equal(run('fields.dataset.osvEnabled'),'false');
  assert.equal(run('projectFormValues(form,true).assets[0].ecosystem'),'Go');
  assert.equal(run('projectFormValues(form,true).assets[0].id'),'a');
  assert.match(run('componentFields({},false).innerHTML'), /type="hidden" data-field="ecosystem" value=""/);
  run(`state.settings.sources.osv=true;fields=componentFields(savedAsset)`);
  assert.equal(run('fields.dataset.osvEnabled'),'true');
  assert.match(run('fields.innerHTML'), /OSV ecosystem[^]*<option value="Go" selected>Go<\/option>/);
});

test('hidden and restored ecosystem values remain literal, including saved custom ecosystems',()=>{
  const run=app();componentDialog(run);
  run(`state.settings={sources:{osv:false}};var asset={ecosystem:'custom <IMG> & "ecosystem"'};`);
  const hidden=run('componentFields(asset).innerHTML');
  assert.match(hidden,/value="custom &lt;IMG&gt; &amp; &quot;ecosystem&quot;"/);
  assert.doesNotMatch(hidden,/<IMG>/);
  run(`state.settings.sources.osv=true;lang='ja'`);
  const shown=run('componentFields(asset).innerHTML');
  assert.match(shown, /<option value="custom &lt;IMG&gt; &amp; &quot;ecosystem&quot;" selected>custom &lt;IMG&gt; &amp; &quot;ecosystem&quot;<\/option>/);
  assert.doesNotMatch(shown,/<IMG>/);
});

test('saving a component appends to the captured inventory and keeps project metadata and revision',async()=>{
  const run=app();componentDialog(run);
  run(`Object.assign(state.projects[0],{description:'Description',repository:'https://example.com/repo',repository_urls:['https://example.com/repo','https://example.com/second'],local_path:'/project',schedule:'weekly',scan_code:true,revision:7});openComponent('p');var calls=[],rendered=0;document.querySelector('#component-fields').querySelectorAll=()=>[{dataset:{field:'kind'},value:'library'},{dataset:{field:'name'},value:' new/package '},{dataset:{field:'version'},value:' 2 '},{dataset:{field:'ecosystem'},value:'Go'},{dataset:{field:'cpe'},value:''}];invoke=async(...args)=>{calls.push(args);return {id:'p'}};refresh=async()=>{};render=()=>rendered++;toast=()=>{};state.projects[0].revision=8;state.projects[0].assets=[]`);
  await run(`saveComponent({preventDefault(){}})`);
  const [method, project, body]=JSON.parse(run('JSON.stringify(calls[0])'));
  assert.equal(method,'UpdateProject');assert.equal(project,'p');
  assert.equal(body.name,'Project One');assert.equal(body.description,'Description');
  assert.equal(body.repository,'https://example.com/repo');assert.equal(body.local_path,'/project');
  assert.deepEqual(body.repository_urls,['https://example.com/repo','https://example.com/second']);
  assert.equal(body.schedule,'weekly');assert.equal(body.scan_code,true);assert.equal(body.revision,7);
  assert.equal(body.assets.length,3);assert.equal(body.assets[0].id,'shared');
  assert.deepEqual(body.assets[2],{kind:'library',name:'new/package',version:'2',ecosystem:'Go',cpe:''});
  assert.equal(run('closed'),1);assert.equal(run('rendered'),1);assert.equal(run('componentDraft'),null);
  assert.equal(run('projectTab'),'techStack');assert.equal(run(`document.querySelector('#save-component').disabled`),false);
});

test('a rejected component save keeps the form and entered values available for correction',async()=>{
  const run=app();componentDialog(run);
  run(`openComponent('p');invoke=async()=>{throw new Error('Project changed; reload before saving')};refresh=async()=>{throw new Error('Must not refresh')}`);
  await run(`saveComponent({preventDefault(){}})`);
  assert.equal(run('closed'),0);assert.notEqual(run('componentDraft'),null);
  assert.equal(run(`document.querySelector('#component-error').textContent`),'Project changed; reload before saving');
  assert.equal(run(`document.querySelector('#save-component').disabled`),false);
  assert.equal(run('state.projects[0].assets.length'),2);
});

test('editing a project reads only its own component fields when the separate component dialog exists',async()=>{
  const run=app();inventory(run);
  run(`
    location.hash = '#project/p/edit';
    state.projects[0].revision = 4;
    const calls = [];
    const controls = {'button[type="submit"]':{}, '[data-project-error]':{}};
    const form = {
      dataset:{projectId:'p', revision:'3'}, isConnected:true, closest:() => null,
      elements:{name:{value:'Project One'}, description:{value:''}, local_path:{value:'/project'}, schedule:{value:'off'}, scan_code:{checked:true}},
      querySelector:selector => controls[selector],
      querySelectorAll:selector => selector === '[data-repository-url]' ? [{value:'https://example.test/first'}, {value:''}, {value:' https://example.test/second '}] : [{dataset:{id:'shared'}, querySelectorAll:() => [
        {dataset:{field:'kind'}, value:'library'}, {dataset:{field:'name'}, value:'demo'}, {dataset:{field:'version'}, value:'1'}
      ]}],
    };
    document.querySelectorAll = () => {throw new Error('Must scope component fields to the project form');};
    invoke = async (...args) => {calls.push(args); return {id:'p'};};
    refresh = async () => {};
    toast = () => {};
  `);
  await run(`saveProject({preventDefault(){},target:form})`);
  const [method, id, body] = JSON.parse(run('JSON.stringify(calls[0])'));
  assert.equal(method,'UpdateProject');
  assert.equal(id,'p');
  assert.deepEqual(body.assets,[{id:'shared',kind:'library',name:'demo',version:'1'}]);
  assert.equal(body.revision,3);
  assert.equal(body.local_path,'/project');
  assert.deepEqual(body.repository_urls,['https://example.test/first','https://example.test/second']);
  assert.equal(body.scan_code,true);
  assert.equal(run('location.hash'),'project/p');
});

test('repository URL rows can be added and removed, and legacy projects still link to their repository', async () => {
  const run = app();
  run(`
    const rows = [];
    const list = {append: row => rows.push(row)};
    let focused = '';
    document.createElement = () => {
      const row = {querySelector: () => ({focus: () => {focused = 'input';}}), remove: () => rows.splice(rows.indexOf(row), 1)};
      return row;
    };
    const form = {querySelector: selector => selector === '[data-project-repositories]' ? list : add};
    const control = (action, row) => {
      const target = {dataset:{action}, closest:selector => ({'[data-action]':target, form, '.project-repository':row})[selector]};
      return target;
    };
    const add = control('add-repository');
    add.focus = () => {focused = 'add';};
    list.append(repositoryField('https://example.test/legacy.git'));
  `);
  await run(`document.listeners.click({target:add})`);
  assert.equal(run('rows.length'),2);
  assert.equal(run('focused'),'input');
  await run(`document.listeners.click({target:control('remove-repository', rows[1])})`);
  assert.equal(run('rows.length'),1);
  assert.match(run('rows[0].innerHTML'),/https:\/\/example.test\/legacy.git/);
  assert.match(run(`projectRepositoryLinks({repository:'https://example.test/legacy.git'})`),/Open repository ↗/);
  assert.match(run(`projectRepositoryLinks({repository_urls:['https://example.test/first','https://example.test/second']})`),/Open repository 2 ↗/);
});

test('repository and component removal warnings appear only when editing a saved project', () => {
  const html = fs.readFileSync(path.join(__dirname,'../../../cmd/vulman/ui/index.html'),'utf8');
  const warnings = [...html.matchAll(/data-project-removal-warning data-t="([^"]+)" hidden>/g)].map(match => match[1]);
  assert.deepEqual(warnings, ['repositoryRemovalWarning', 'componentRemovalWarning']);

  const run = app();
  run(`
    const removalWarnings = ${JSON.stringify(warnings.map(key => ({hidden:true,dataset:{t:key}})))};
    var mountWarnings = project => {
      removalWarnings.forEach(warning => {warning.hidden=true;});
      const fieldList = {append(){}};
      const form = {
        dataset:{}, elements:Object.fromEntries([...projectTextFields,'scan_code'].map(key => [key,{}])),
        querySelector:() => fieldList, querySelectorAll:() => removalWarnings, addEventListener(){},
      };
      $('#project-form-template').content = {firstElementChild:{cloneNode:() => form}};
      repositoryField = componentFields = () => ({});
      localize = scope => scope.querySelectorAll().forEach(warning => {warning.textContent=t(warning.dataset.t);});
      mountProjectForm({replaceChildren(){}}, project);
      return JSON.stringify(removalWarnings.map(({hidden,textContent}) => ({hidden,textContent})));
    };
  `);
  const newProject = JSON.parse(run('mountWarnings()'));
  assert.ok(newProject.every(warning => warning.hidden));
  const edit = JSON.parse(run(`mountWarnings({id:'p',revision:1})`));
  assert.ok(edit.every(warning => !warning.hidden));
  assert.deepEqual(edit.map(warning => warning.textContent), warnings.map(key => bundledLocalizations.en.messages[key]));
  run(`lang='ja'`);
  const japanese = JSON.parse(run(`mountWarnings({id:'p',revision:1})`));
  assert.ok(japanese.every(warning => /削除/.test(warning.textContent)));
});

test('GitHub credential setup focuses the token and restores the project draft', async t => {
  for (const editing of [true, false]) {
    await t.test(editing ? 'edit project page' : 'new project page', async () => {
      const run = app();
      run(`
        const editing = ${editing};
        const origin = editing ? '#project/p/edit' : '#projects/new';
        location.hash = origin;
        state = {projects:[{id:'p', name:'Saved name', revision:4, assets:[]}], settings:{sources:{}, scanners:{}}, token_status:{}};
        const events = [], mounts = [];
        const token = $('#settings-form input[name="token_github"]');
        token.scrollIntoView = () => events.push('scroll to token');
        token.focus = () => events.push('focus token');
        const container = $('#project-editor');
        container.querySelector = () => ({focus: () => events.push('focus setup button')});
        mountProjectForm = (target, draft) => mounts.push(draft);
        const form = {
          dataset: editing ? {projectId:'p',revision:'3'} : {},
          elements: {name:{value:'Draft name'},description:{value:'Draft description'},local_path:{value:'/local'},schedule:{value:'weekly'},scan_code:{checked:true}},
          querySelector: () => ({disabled:false}),
          querySelectorAll: selector => selector === '[data-repository-url]' ? [{value:'https://github.com/owner/private'}, {value:''}] : [],
        };
        const control = action => ({dataset:{action}, closest(selector) {return selector === '[data-action]' ? this : selector === 'form' ? form : null;}});
      `);
      await run(`document.listeners.click({target:control('configure-github-token')})`);
      assert.equal(run('location.hash'), '#settings/github');
      run('window.listeners.hashchange()');
      assert.match(run(`$('#main').innerHTML`), /name="token_github"[^]*?Back to project form/);
      await run(`document.listeners.click({target:control('return-to-project-form')})`);
      assert.equal(run('location.hash'), run('origin'));
      run('window.listeners.hashchange()');
      assert.deepEqual(JSON.parse(run('JSON.stringify(mounts[0])')), {
        scan_code:true, name:'Draft name', description:'Draft description', local_path:'/local', schedule:'weekly',
        repository_urls:['https://github.com/owner/private', ''], assets:[], ...(editing ? {id:'p', revision:'3'} : {}),
      });
      assert.deepEqual(JSON.parse(run('JSON.stringify(events)')), ['scroll to token', 'focus token', 'focus setup button']);
    });
  }
});

test('Add project opens the shared scrollable editor and supports saving and cancelling', async () => {
  const run = app();
  inventory(run);
  run(`
    const add = {dataset:{action:'new-project'}, closest:selector => selector === '[data-action]' ? add : null};
    const inputs = {name:{value:'  New project  '}, description:{value:''}, local_path:{value:''}, schedule:{value:'weekly'}, scan_code:{checked:true}};
    const submit = {}, formError = {};
    const form = {
      dataset:{language:'en'}, elements:inputs, isConnected:true,
      querySelector:selector => ({'button[type="submit"]':submit, '[data-project-error]':formError})[selector],
      querySelectorAll:selector => selector === '[data-repository-url]' ? [{value:' https://github.com/owner/repo '}, {value:''}] : [],
    };
    const mounts = [], requests = [];
    mountProjectForm = (container, project) => mounts.push([container, project]);
    window.scrollTo = (x,y) => {window.scrolled = [x,y];};
    invoke = async (...args) => {requests.push(args); return {id:'created'};};
    refresh = async () => {};
    toast = () => {};
    location.hash = '#overview';
  `);
  await run('document.listeners.click({target:add})');
  assert.equal(run('location.hash'), '#projects/new');
  run('window.listeners.hashchange()');
  assert.match(run(`$('#main').innerHTML`), /<h1>New project<\/h1>[^]*?id="project-editor" class="panel project-editor"/);
  assert.doesNotMatch(run(`$('#main').innerHTML`), /<dialog|data-action="delete-project"/);
  assert.match(run(`$('#nav').innerHTML`), /class="nav-link active" href="#projects"/);
  assert.equal(run('JSON.stringify(window.scrolled)'), '[0,0]');
  run(`
    $('#project-editor form').dataset = form.dataset;
    applyPollingState({...state, projects:[{...state.projects[0],revision:8}]});
    render();
  `);
  assert.equal(run('mounts.length'), 1);
  assert.equal(run('state.projects[0].revision'), 8);
  run('cancelProject(form)');
  assert.equal(run('location.hash'), '#overview');

  run(`$('#project-editor form').dataset = undefined; location.hash = '#projects';`);
  await run('document.listeners.click({target:add})');
  run('window.listeners.hashchange()');
  await run('saveProject({preventDefault(){},target:form})');
  assert.deepEqual(JSON.parse(run('JSON.stringify(requests)')), [
    ['CreateProject', {name:'New project', description:'', local_path:'', schedule:'weekly', scan_code:true,
      repository_urls:['https://github.com/owner/repo'], assets:[]}],
  ]);
  assert.equal(run('location.hash'), 'project/created');
});

test('Projects list opens the editor directly and polling leaves its draft mounted', async () => {
  const run = app();
  inventory(run);
  run(`
    const edit = {dataset:{action:'edit-project', id:'p'}, closest:selector => selector === '[data-action]' ? edit : null};
    const mounts = [];
    mountProjectForm = (container, project) => mounts.push([container, project]);
    window.scrollTo = (x,y) => {window.scrolled = [x,y];};
    state.projects[1].syncing = true;
    location.hash = '#projects';
    render();
  `);
  const list = run(`$('#main').innerHTML`);
  assert.match(list, /href="#project\/p"[^]*?<\/a><button[^>]+data-action="edit-project" data-id="p"[^>]*>Edit project/);
  assert.match(list, /data-action="edit-project" data-id="q"[^>]+disabled>Edit project/);
  assert.doesNotMatch(run('projectList(state.projects)'), /data-action="edit-project"/);
  await run('document.listeners.click({target:edit})');
  assert.equal(run('location.hash'), 'project/p/edit');
  run(`location.hash = '#project/p/edit'; window.listeners.hashchange();`);
  assert.match(run(`$('#main').innerHTML`), /<h1>Edit project<\/h1><\/div>/);
  assert.doesNotMatch(run(`$('#main').innerHTML`), /<dialog/);
  assert.equal(run(`mounts[0][0] === $('#project-editor')`), true);
  assert.equal(run(`mounts[0][1].id`), 'p');
  assert.equal(run('JSON.stringify(window.scrolled)'), '[0,0]');
  run(`applyPollingState({...state, projects:[{...state.projects[0], revision:8}]});`);
  assert.equal(run('state.projects[0].revision'), 8);
  assert.equal(run('mounts.length'), 1);
});

test('Overview and Projects show the same repository URL and Critical finding counts', () => {
  const run = app();
  inventory(run);
  run(`
    const [first, second] = state.projects;
    first.repository_urls = ['https://github.com/owner/one', 'https://github.com/owner/two'];
    first.local_path = '/checkout';
    first.findings[0].severity = first.findings[2].severity = 'CRITICAL';
    first.runs = [{status:'complete', count:99}];
    second.repository = 'https://github.com/owner/legacy';
    state.settings = {language:'en', sources:{}};
    filter.severity = 'LOW';
  `);
  for (const page of ['projects', 'overview']) {
    run(`location.hash = '#${page}'; render();`);
    const summaries = run(`$('#main').innerHTML`).match(/<p class="project-list-summary">.*?<\/p>/g) || [];
    assert.equal(summaries.length, 2);
    assert.match(summaries[0], /<span>2 components<\/span><span>2 repository URLs<\/span><span class="pill critical">Critical 2<\/span>/);
    assert.match(summaries[1], /<span>1 repository URL<\/span><span class="pill ">Critical 0<\/span>/);
  }

  run(`second.repository_urls = []; second.local_path = '/checkout';`);
  assert.doesNotMatch(run('projectList([second])'), /repository URL/);
  run(`lang = 'ja'; first.findings = Array.from({length:1001}, () => ({severity:'CRITICAL'}));`);
  assert.match(run('projectList([first])'), /リポジトリ URL 2 件<\/span><span class="pill critical">緊急 1,001<\/span>/);
});

test('Edit project opens a dedicated deletion page and cancelling restores the draft', async () => {
  const run = app();
  inventory(run);
  run(`
    var mounts = [];
    mountProjectForm = (container, draft) => mounts.push(draft);
    projectFormValues = () => ({name:'Unsaved name'});
    location.hash = '#project/p/edit';
    renderProjectEditor('p');
  `);
  assert.match(run(`$('#main').innerHTML`), /delete-project-button" data-action="delete-project" data-id="p"/);
  await run(`
    const editor = $('#project-editor form');
    editor.dataset = {projectId:'p', revision:'4', language:'en'};
    editor.querySelector = () => ({disabled:false});
    const remove = {dataset:{action:'delete-project', id:'p'}, closest:selector => selector === '[data-action]' ? remove : null};
    document.listeners.click({target:remove});
  `);
  assert.equal(run('location.hash'), 'project/p/delete');
  run(`
    editor.dataset = {};
    const cancel = {dataset:{action:'cancel-project-deletion'}, closest:selector => (
      selector === '[data-action]' ? cancel : selector === 'form' ? {dataset:{projectId:'p'}} : null
    )};
  `);
  await run('document.listeners.click({target:cancel})');
  assert.equal(run('location.hash'), 'project/p/edit');
  run(`location.hash = '#project/p/edit'; window.listeners.hashchange();`);
  assert.equal(run('mounts[1].name'), 'Unsaved name');
  assert.equal(run('mounts[1].revision'), '4');
});

test('project deletion requires an exact name and handles an active assessment and request failure', async () => {
  const calls = [];
  let fail = true;
  const run = app(async (...args) => {
    calls.push(args);
    if (fail) throw new Error('Delete failed');
  });
  inventory(run);
  run(`
    location.hash = '#project/p/delete';
    state.projects[0].name = 'P <&> 型';
    var confirmForm = $('#delete-project-form');
    var input = {value:'', addEventListener(type, listener){this[type]=listener;}, focus(){ this.focused = true; }};
    var submit = {}, busy = {}, cancel = {}, error = {};
    confirmForm.dataset = {};
    confirmForm.elements = {confirmation:input};
    confirmForm.querySelector = selector => ({
      '[data-delete-project-submit]':submit, '[data-delete-project-busy]':busy,
      '[data-action="cancel-project-deletion"]':cancel, '[data-delete-project-error]':error,
    })[selector];
    toast = () => {};
    render();
    Object.assign(confirmForm.dataset,{projectId:'p',projectName:state.projects[0].name,language:'en'});
    var submitDeletion = () => confirmForm.listeners.submit({preventDefault(){},target:confirmForm});
  `);
  const html = run(`$('#main').innerHTML`);
  assert.match(html, /<h1>Delete project<\/h1>/);
  assert.match(html, /<strong>P &lt;&amp;&gt; 型<\/strong>/);
  assert.match(html, /data-delete-project-submit disabled/);
  assert.equal(run('input.focused'), true);
  run(`input.value='p <&> 型'; input.input();`);
  assert.equal(run('submit.disabled'), true);
  await run('submitDeletion()');
  assert.deepEqual(calls, []);
  run(`input.value='P <&> 型'; input.input();`);
  assert.equal(run('submit.disabled'), false);
  run(`applyPollingState({...state,projects:[{...state.projects[0],syncing:true},state.projects[1]]});`);
  assert.equal(run('submit.disabled'), true);
  assert.equal(run('busy.hidden'), false);
  await run('submitDeletion()');
  assert.deepEqual(calls, []);
  run(`applyPollingState({...state,projects:[{...state.projects[0],syncing:false},state.projects[1]]});`);
  assert.equal(run('submit.disabled'), false);
  assert.equal(run('input.value'), 'P <&> 型');
  await run('submitDeletion()');
  assert.equal(run('error.textContent'), 'Delete failed');
  assert.equal(run('submit.disabled'), false);
  fail = false;
  await run('Promise.all([submitDeletion(), submitDeletion()])');
  assert.deepEqual(calls, [
    ['main.Desktop.DeleteProject','p','P <&> 型'],
    ['main.Desktop.DeleteProject','p','P <&> 型'],
  ]);
  assert.equal(run('location.hash'), 'projects');
  assert.equal(run(`state.projects.map(p => p.id).join(',')`), 'q');
});

test('component Critical counts isolate project and asset IDs from duplicate names, scanner results, and display filters',()=>{
  const run=app();inventory(run);
  run(`state.projects[0].assets.push({id:'second-demo',kind:'library',name:'demo',version:'2'});state.projects[0].findings.push({id:'CVE-C1',asset_id:'shared',severity:'CRITICAL'},{id:'CVE-C2',asset_id:'shared',severity:'CRITICAL'},{id:'CVE-C3',asset_id:'second-demo',severity:'CRITICAL'},{id:'CVE-CS',asset_id:'code:lib',severity:'CRITICAL'});state.projects[1].findings.push({id:'CVE-CQ',asset_id:'shared',severity:'CRITICAL'});filter={search:'no results',severity:'LOW',stack:'other',project:'q',match:'scanner'};projectTab='techStack';renderProject('p')`);
  const html=run(`document.querySelector('#project-tab-content').innerHTML`);
  const counts=[...html.matchAll(/class="stack-critical-count"><span>Critical<\/span><span class="pill ([^"]*)">(\d+)<\/span>/g)].map(m=>({style:m[1],count:Number(m[2])}));
  assert.deepEqual(counts,[{style:'critical',count:2},{style:'',count:0},{style:'critical',count:1}]);
  run(`renderProject('q')`);
  assert.match(run(`document.querySelector('#project-tab-content').innerHTML`),/class="stack-critical-count"><span>Critical<\/span><span class="pill critical">1<\/span>/);
});

test('changed components show Reassessment needed and warn about retained project totals until reassessment', () => {
  const run = app();
  inventory(run);
  run(`
    const project = state.projects[0];
    project.assets[0].needs_assessment = true;
    project.assets[0].version = '2.0.0';
    project.findings.push({id:'CVE-previous',asset_id:project.assets[0].id,version:'1.0.0',severity:'CRITICAL'});
    project.assessed_revision = 0;
    projectTab = 'techStack';
    renderProject('p');
  `);
  assert.match(run(`$('#main').innerHTML`), /Saved findings and project totals may refer to previous versions/);
  assert.match(run(`componentCriticalCount(state.projects[0], state.projects[0].assets[0])`), />Reassessment needed<\/span>/);
  assert.doesNotMatch(run(`componentCriticalCount(state.projects[0], state.projects[0].assets[0])`), /class="pill critical">1/);
  assert.match(run(`projectListSummary(state.projects[0], '2 components')`), /Severity counts need refresh/);
  assert.match(run(`projectStatus(state.projects[0])`), /Inventory changed · reassessment needed/);

  run(`lang = 'ja'`);
  assert.match(run(`componentCriticalCount(state.projects[0], state.projects[0].assets[0])`), /要再評価/);
  run(`state.projects[0].assets[0].needs_assessment = false`);
  assert.doesNotMatch(run(`componentCriticalCount(state.projects[0], state.projects[0].assets[0])`), /要再評価/);
});

test('saving a version change prompts reassessment without starting a sync', async () => {
  const run = app();
  inventory(run);
  run(`
    const submit = {disabled:false}, formError = {};
    const form = {
      dataset:{projectId:'p',revision:'1'}, isConnected:true,
      querySelector:selector => ({'button[type="submit"]':submit, '[data-project-error]':formError})[selector],
    };
    const requests = [], messages = [];
    projectFormValues = () => ({assets:[{id:'a',version:'2.0.0'}]});
    invoke = async (...args) => {
      requests.push(args);
      return {id:'p',assets:[{id:'a',version:'2.0.0',needs_assessment:true}]};
    };
    refresh = async () => {};
    toast = message => messages.push(message);
    location.hash = '#project/p/edit';
  `);
  await run('saveProject({preventDefault(){},target:form})');
  assert.equal(run('requests.length'), 1);
  assert.equal(run('requests[0][0]'), 'UpdateProject');
  assert.equal(run('requests[0][2].revision'), 1);
  assert.match(run('messages[0]'), /Reassess the changed tech stack to refresh severity counts/);
  assert.equal(run('location.hash'), 'project/p');
  assert.equal(run('projectTab'), 'techStack');
  assert.equal(run('submit.disabled'), false);
});

test('component Critical counts handle missing findings, Japanese labels, and refreshed assessments',()=>{
  const run=app();inventory(run);
  run(`projectTab='techStack';delete state.projects[0].findings;renderProject('p')`);
  assert.match(run(`document.querySelector('#project-tab-content').innerHTML`),/class="stack-critical-count"><span>Critical<\/span><span class="pill ">0<\/span>/);
  run(`lang='ja';state.projects[0].findings=[{id:'CVE-C',asset_id:'shared',severity:'CRITICAL'}];renderProject('p')`);
  assert.match(run(`document.querySelector('#project-tab-content').innerHTML`),/class="stack-critical-count"><span>緊急<\/span><span class="pill critical">1<\/span>/);
  run(`state.projects[0].findings[0].severity='HIGH';renderProject('p')`);
  assert.doesNotMatch(run(`document.querySelector('#project-tab-content').innerHTML`),/class="pill critical"/);
});

test('each component defaults to all severities independently of the project selection',()=>{
  const run=app();inventory(run);run(`syncSeveritySelection.p='CRITICAL';projectTab='techStack';renderProject('p')`);
  const html=run(`document.querySelector('#project-tab-content').innerHTML`);
  const selects=[...html.matchAll(/<select data-sync-component-severity[\s\S]*?<\/select>/g)].map(m=>m[0]);
  assert.equal(selects.length,2);
  for(const select of selects){
    assert.match(select,/<option value="">All severities<\/option>/);
    assert.doesNotMatch(select,/<option[^>]* selected/);
    assert.match(select,/value="UNKNOWN"[^>]*>Unrated/);
  }
});

test('component severity changes survive redraws and stay isolated across components and projects',()=>{
  const run=app();inventory(run);
  run(`var select={value:'HIGH',dataset:{projectId:'p',assetId:'shared'},matches:selector=>selector==='[data-sync-component-severity]'};document.listeners.change({target:select});projectTab='techStack';renderProject('p')`);
  assert.match(run(`componentSyncControls(state.projects[0],state.projects[0].assets[0])`),/value="HIGH" selected>High/);
  assert.doesNotMatch(run(`componentSyncControls(state.projects[0],state.projects[0].assets[1])`),/<option[^>]* selected/);
  assert.doesNotMatch(run(`componentSyncControls(state.projects[1],state.projects[1].assets[0])`),/<option[^>]* selected/);
  run(`renderProject('q');renderProject('p')`);
  assert.match(run(`document.querySelector('#project-tab-content').innerHTML`),/value="HIGH" selected>High/);
  run(`select.value='';document.listeners.change({target:select})`);
  assert.doesNotMatch(run(`componentSyncControls(state.projects[0],state.projects[0].assets[0])`),/<option[^>]* selected/);
});

test('component Match VDBs sends that card severity and resetting to all omits the severity restriction',async()=>{
  const run=app();inventory(run);
  run(`var calls=[];invoke=async(...args)=>calls.push(args);refresh=async()=>{};toast=()=>{};syncSeveritySelection.p='HIGH';componentSyncSeveritySelection.set(stackKey('p','shared'),'CRITICAL');var target={dataset:{action:'sync-asset',id:'p',asset:'shared'},closest:selector=>selector==='[data-action]'?target:null}`);
  await run(`document.listeners.click({target})`);
  run(`componentSyncSeveritySelection.set(stackKey('p','shared'),'')`);
  await run(`document.listeners.click({target})`);
  assert.deepEqual(JSON.parse(run('JSON.stringify(calls)')),[
    ['Sync','p',{asset_id:'shared',severity:'CRITICAL'}],
    ['Sync','p',{asset_id:'shared'}]
  ]);
});

test('component severity controls localize, escape identifiers, and disable while the project syncs',()=>{
  const run=app();inventory(run);run(`lang='ja';state.projects[0].syncing=true;state.projects[0].assets[0].id='\"<asset>'`);
  const html=run(`componentSyncControls(state.projects[0],state.projects[0].assets[0])`);
  assert.match(html,/評価する深刻度/);assert.match(html,/value="">すべての深刻度/);
  assert.match(html,/data-asset-id="&quot;&lt;asset&gt;"/);
  assert.match(html,/<select[^>]+ disabled>/);assert.match(html,/<button[^>]+ disabled>/);
  assert.doesNotMatch(html,/<asset>/);
});
