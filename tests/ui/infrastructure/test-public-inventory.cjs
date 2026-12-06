const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app} = require('../helpers/ui-test-harness.cjs');

test('public inventory renders localized counts, bounded coverage and safe metadata', () => {
  const run=app();
  for(const language of ['en','ja']) {
    run(`lang='${language}';var project={id:'gcp-a',public_inventory:{status:'partial',complete:true,ipv4:3,ipv6:1,prefixes:2,reserved:1,in_use:5,checked_at:'2026-11-27T00:00:00Z',sources:[{name:'instances',status:'partial',reason:'permission_denied'}]}};`);
    const header=run('publicInventoryHeaderHTML(project)');
    for(const key of ['infraPublicExposure','infraInventoryRetainedShort','infraInventoryReason_permission_denied']) assert.ok(header.includes(run(`t('${key}')`)),key);
    const help=run("publicExposureInfoHTML('inventory',project)");
    for(const key of ['infraInventoryHint','infraInventoryRetained','infraInventoryPermissions','infraInventoryLimits'])assert.ok(help.includes(run(`t('${key}')`)),key);
    assert.ok(!header.includes(run("t('infraInventoryHint')")));
    assert.match(header,/data-info-kind="inventory"/);
    assert.match(header,/IPv4.*3/);
    const html=run("publicInventoryRowsHTML({summary:{complete:true},rows:[{address:'8.8.8.8',family:'ipv4',status:'in_use',resources:[{kind:'instance',name:'<SCRIPT>private</SCRIPT>',scope:'<img src=x>'}]}],total:26,page:1},'gcp-a')");
    assert.doesNotMatch(html,/<SCRIPT>|<img/);
    assert.match(html,/&lt;SCRIPT&gt;/);
    assert.match(html,/tabindex="0"/);
    assert.match(html,/infra-inventory-next/);
    assert.match(help,/compute\.addresses\.list/);
  }
});

test('inventory distinguishes unchecked, incomplete, retained and complete empty views', () => {
  const run=app();
  assert.ok(run("publicInventoryHeaderHTML({id:'p'})").includes('—'));
  assert.ok(run("publicInventoryRowsHTML({summary:{status:'not_checked'},rows:[]},'p')").includes(run("t('infraInventoryEmpty')")));
  assert.ok(run("publicInventoryRowsHTML({summary:{status:'interrupted',complete:false},rows:[]},'p')").includes(run("t('infraInventoryNoComplete')")));
  assert.ok(run("publicInventoryRowsHTML({summary:{status:'complete',complete:true},rows:[]},'p')").includes(run("t('infraInventoryNoMatches')")));
  assert.ok(run("publicInventoryHeaderHTML({id:'p',public_inventory:{status:'interrupted'}})").includes('infra-inventory-resume'));
  const running=run("publicInventoryHeaderHTML({id:'p',public_inventory:{status:'running'}})");
  assert.match(running,/infra-inventory-cancel/);
  assert.doesNotMatch(running,/infra-inventory-refresh/);
  assert.doesNotMatch(run("publicInventoryHeaderHTML({id:'p',public_inventory:{status:'partial'}})"),/infra-inventory-resume/);
});

test('inventory route uses project selection and escaped links', () => {
  const run=app();
  run("location.hash='#infrastructure/gcp-a/exposure'");
  assert.equal(run('infrastructureSelection()'),'gcp-a');
  const tabs=run("publicExposureTabs({id:'gcp-a\"<img>'},true)");
  assert.doesNotMatch(tabs,/<img/);
  assert.match(tabs,/\/exposure/);
  for(const exposure of [false,true]){
    const html=run(`publicExposureTabs({id:'p'},${exposure})`);
    assert.equal((html.match(/aria-current="page"/g)||[]).length,1);
    assert.equal((html.match(/<svg /g)||[]).length,3);
    assert.match(html,exposure?/aria-current="page" href="#infrastructure\/p\/exposure"/:/aria-current="page" href="#infrastructure\/p"/);
  }
});

test('inventory loads pages on revision changes and ignores responses after navigation', async () => {
  let calls=0,release;
  const run=app(async(name,...args)=>{
    assert.match(name,/PublicExposureInventory$/);
    calls++;
    if(calls===2)return new Promise(resolve=>{release=resolve;});
    return {summary:{revision:1,status:'complete',complete:true},rows:[],total:0,page:args[1]};
  });
  run("location.hash='#infrastructure/gcp-a/exposure';infrastructureWorkspace='/workspace';infrastructureState.projects=[{id:'gcp-a',public_inventory:{revision:1,status:'complete'}}];var project=infrastructureState.projects[0];");
  await run('loadPublicInventory(project)');
  await run('loadPublicInventory(project)');
  assert.equal(calls,1);
  const pending=run('loadPublicInventory(project,true)');
  run("location.hash='#infrastructure/gcp-b/exposure';$('#infra-inventory-results').innerHTML='current project';");
  release({summary:{revision:2},rows:[{address:'PRIVATE_OLD_ADDRESS'}],total:1,page:1});
  await pending;
  assert.equal(run("$('#infra-inventory-results').innerHTML"),'current project');
});

test('inventory actions refresh, resume and cancel without starting analysis or port scanning', async () => {
  const calls=[];
  const run=app(async(name,...args)=>{calls.push([name,...args]);return {};});
  run("pollInfrastructure=async()=>{};infrastructureState.projects=[{id:'gcp-a'}];var inventoryActionButton={disabled:false};");
  for(const action of ['refresh','resume','cancel'])await run(`handlePublicInventoryAction('inventory-${action}','gcp-a',inventoryActionButton)`);
  assert.equal(calls.length,3);
  assert.match(calls[0][0],/RefreshPublicExposureInventory$/);
  assert.equal(calls[0][2],false);
  assert.equal(calls[1][2],true);
  assert.match(calls[2][0],/CancelPublicExposureInventory$/);
  assert.equal(run('inventoryActionButton.disabled'),false);
});

test('inventory polling requests summaries without reloading project findings', async () => {
  const calls=[];
  const run=app(async(name,...args)=>{
    calls.push([name,...args]);
    if(name.endsWith('InfrastructureState'))return {version:'2',projects:[{id:'gcp-a',public_inventory:{revision:1,status:'complete'}}]};
    return {summary:{revision:1,status:'complete',complete:true},rows:[],page:1,total:0};
  });
  run("state={data_directory:'/workspace'};infrastructureWorkspace='/workspace';location.hash='#infrastructure/gcp-a/exposure';infrastructureState={projects:[{id:'gcp-a'}],version:'1',findings:[]};infrastructureSelected='gcp-a';");
  await run('pollInfrastructure(true)');
  const poll=calls.find(call=>call[0].endsWith('InfrastructureState'));
  assert.ok(poll);
  assert.equal(poll[2],'');
});
