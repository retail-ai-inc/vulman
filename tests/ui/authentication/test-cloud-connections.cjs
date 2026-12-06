const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app} = require('../helpers/ui-test-harness.cjs');

test('cloud setup offers only native JSON import and browser login without exposing secret fields',()=>{
  const run=app();
  run("cloudConnection={mode:'imported',configured:true,credential_kind:'service_account',principal:'reader@example.iam.gserviceaccount.com',version:'0:1',draft_id:'draft-a',project_id:'project-a'}");
  const html=run('cloudConnectionBodyHTML()');
  for(const mode of ['imported','browser']) assert.match(html,new RegExp(`value="${mode}"`));
  assert.match(html,/data-action="cloud-service-setup"/);
  assert.doesNotMatch(html,/data-action="cloud-import"/);
  assert.match(html,/Check permissions &amp; APIs/);
  assert.doesNotMatch(html,/value="adc"|detected ADC|cloud-detect/);
  assert.doesNotMatch(run('cloudSetupHelpHTML()'),/detected ADC|GOOGLE_APPLICATION_CREDENTIALS|CLOUDSDK_CONFIG/);
  assert.doesNotMatch(html,/<textarea|type="file"|name="(?:private_key|client_secret|refresh_token)"/);
  assert.doesNotMatch(html,/cloud-advanced|data-cloud-field="quota_project"|data-cloud-field="impersonate"/);
  run("cloudConnection.mode='browser';cloudConnection.oauth_configured=true");
  assert.match(run('cloudConnectionBodyHTML()'),/data-action="cloud-oauth"/);
  run("cloudConnection.mode='browser';cloudConnection.oauth_configured=false");
  assert.doesNotMatch(run('cloudConnectionBodyHTML()'),/data-action="cloud-signin" disabled/);
  assert.match(run('cloudSetupHelpHTML()'),/default browser automatically/);
  assert.doesNotMatch(run('cloudConnectionBodyHTML()'),/data-action="cloud-save"/);
  run("lang='ja'");
  assert.match(run('cloudConnectionBodyHTML()'),/OAuth クライアントシークレット JSON/);
  assert.match(run('cloudSetupHelpHTML()'),/logging.logEntries.list/);
});

test('an unselected authentication method hides import controls and missing-credential guidance',()=>{
  const run=app();
  run("cloudConnection={mode:'',configured:false,draft_id:'draft-a',project_id:'a',project:'example-project'}");
  const html=run('cloudConnectionBodyHTML()');
  assert.match(html,/<option value="" selected>Choose a method<\/option>/);
  assert.doesNotMatch(html,/data-action="cloud-import"|data-action="cloud-signin"|No credentials configured/);
  assert.doesNotMatch(html,/data-action="cloud-check"|data-action="cloud-clear"/);
  assert.doesNotMatch(html,/cloud-advanced|data-cloud-field="quota_project"|data-cloud-field="impersonate"/);
  run("lang='ja'");
  assert.match(run('cloudConnectionBodyHTML()'),/認証方法を選択/);
});

test('choosing a method and returning to the placeholder changes controls without authenticating',async()=>{
  const calls=[];
  const run=app(async(name)=>{calls.push(name);});
  run(`
    cloudConnection={mode:'',configured:false,draft_id:'draft-a',project_id:'a'};
    showDialog=dialog=>{dialog.open=true;};
    $('[data-cloud-field="mode"]').value='imported';
    cloudConnection.quota_project='quota-project';
  `);
  await run('changeCloudAuthentication()');
  assert.match(run("$('#cloud-connection-body').innerHTML"),/data-action="cloud-service-setup"/);
  assert.match(run("$('#cloud-connection-body').innerHTML"),/data-action="cloud-check"/);
  assert.match(run("$('#cloud-connection-body').innerHTML"),/data-action="cloud-clear"/);
  assert.equal(run("$('#cloud-service-account-dialog').open"),true);
  run("$('#cloud-service-account-dialog').open=false;$('[data-cloud-field=\"mode\"]').value=''");
  await run('changeCloudAuthentication()');
  assert.doesNotMatch(run("$('#cloud-connection-body').innerHTML"),/data-action="cloud-import"|data-action="cloud-check"|data-action="cloud-clear"|No credentials configured/);
  assert.equal(run('cloudConnectionInput().mode'),'');
  assert.equal(run('cloudConnectionInput().quota_project'),'quota-project');
  await run("performCloudAction('signin')");
  await run("performCloudAction('check')");
  assert.equal(calls.length,0);
});

test('service-account setup opens on selection and can be reopened without importing credentials',async()=>{
  const calls=[];
  const run=app(async(name)=>{calls.push(name);});
  browserFixture(run);
  run(`
    $('[data-cloud-field="mode"]').value='imported';
    var dialog=$('#cloud-service-account-dialog');dialog.close=()=>{dialog.open=false;dialog.listeners.close();};
    var control={closest:()=>dialog};
    var event={target:{closest:selector=>selector==='.close-dialog'?control:null}};
  `);
  await run('changeCloudAuthentication()');
  assert.equal(run('dialog.open'),true);
  const html=run("$('#cloud-service-account-body').innerHTML");
  assert.match(html,/iam-admin\/serviceaccounts\?project=example-project/);
  assert.match(html,/iam-admin\/iam\?project=example-project/);
  assert.match(html,/Logs Viewer/);
  assert.match(html,/logging\.logEntries\.list/);
  assert.match(html,/Keys → Add key → Create new key/);
  assert.doesNotMatch(html,/<input|<textarea|type="file"/);
  await run('document.listeners.click(event)');
  assert.equal(run('dialog.open'),false);
  assert.equal(run('cloudConnection.version'),'0:a:1');
  assert.match(run("$('#cloud-connection-body').innerHTML"),/<option value="" selected>Choose a method/);
  assert.doesNotMatch(run("$('#cloud-connection-body').innerHTML"),/data-action="cloud-check"|data-action="cloud-clear"/);
  run("$('[data-cloud-field=\"mode\"]').value='imported'");
  await run('changeCloudAuthentication()');
  assert.equal(run('dialog.open'),true);
  assert.equal(calls.length,0);
});

test('service-account dialog imports through the native chooser and stages credentials for Save project',async()=>{
  const calls=[];
  const run=app(async(name,...args)=>{
    calls.push([name,...args]);
    return {draft_id:'draft-a',project_id:'a',mode:'imported',version:'0:a:2',configured:true,credential_kind:'service_account',principal:'reader@example-project.iam.gserviceaccount.com'};
  });
  browserFixture(run);
  run(`
    $('[data-cloud-field="mode"]').value='imported';
    var dialog=$('#cloud-service-account-dialog');dialog.close=()=>{dialog.open=false;};
    var control={dataset:{action:'cloud-import'},closest:()=>dialog};var event={target:{closest:()=>control}};
  `);
  await run('changeCloudAuthentication()');
  await run('handleCloudClick(event)');
  assert.equal(run('dialog.open'),false);
  assert.equal(run('cloudServiceAccountSetup'),null);
  assert.equal(calls.length,1);
  assert.equal(calls[0][0],'main.Desktop.ImportCloudJSON');
  assert.equal(calls[0][1].draft_id,'draft-a');
  assert.equal(calls[0][1].project_id,'a');
  assert.equal(calls[0][1].project,'example-project');
  assert.equal(calls[0][2],'credential');
  assert.equal(run('cloudConnection.version'),'0:a:2');
  assert.match(run("$('#cloud-connection-body').innerHTML"),/reader@example-project/);
  assert.doesNotMatch(JSON.stringify(calls),/private_key|client_secret|refresh_token|SaveInfrastructureProject/);
});

test('dismissing either setup dialog restores the configured method and preserves project edits',async()=>{
  for(const method of ['imported','browser']) for(const configured of ['','imported','browser']) {
    const calls=[];
    const run=app(async(name)=>{calls.push(name);});
    browserFixture(run,false);
    run(`
      cloudConnection.mode=${JSON.stringify(configured)};cloudConnection.configured=${!!configured};
      $('[data-cloud-field="project"]').value='edited-project';
      cloudConnection.quota_project='saved-quota';
      $('[data-cloud-field="mode"]').value=${JSON.stringify(method)};
    `);
    await run('changeCloudAuthentication()');
    const selector=method==='imported'?'#cloud-service-account-dialog':'#cloud-oauth-dialog';
    assert.equal(run(`$('${selector}').open`),true);
    run(`$('${selector}').close()`);
    const html=run("$('#cloud-connection-body').innerHTML");
    assert.ok(html.includes(`<option value="${configured}" selected>`),`${method} cancellation did not restore ${configured || 'Choose a method'}`);
    assert.match(html,/value="edited-project"/);
    assert.equal(run('cloudConnectionInput().quota_project'),'saved-quota');
    if (!configured) assert.doesNotMatch(html,/data-action="cloud-check"|data-action="cloud-clear"/);
    assert.equal(run('cloudConnection.mode'),configured);
    assert.equal(run('cloudConnection.version'),'0:a:1');
    assert.equal(run('cloudServiceAccountSetup'),null);
    assert.equal(run('cloudOAuthSetup'),null);
    assert.equal(calls.length,0);
  }
});

test('cancelling either native JSON chooser restores the method without saving or signing in',async()=>{
  for(const method of ['imported','browser']) for(const configured of ['','imported','browser']) {
    const calls=[];
    const summary={draft_id:'draft-a',project_id:'a',mode:configured,configured:!!configured,version:'0:a:1',oauth_configured:false};
    const run=app(async(name,...args)=>{calls.push([name,...args]);return {...summary};});
    browserFixture(run,false);
    run(`cloudConnection=${JSON.stringify(summary)};$('[data-cloud-field="mode"]').value=${JSON.stringify(method)};$('[data-cloud-field="project"]').value='edited-project'`);
    await run('changeCloudAuthentication()');
    const selector=method==='imported'?'#cloud-service-account-dialog':'#cloud-oauth-dialog';
    const action=method==='imported'?'import':'oauth';
    run(`var control={dataset:{action:'cloud-${action}'},closest:()=>$('${selector}')};var event={target:{closest:()=>control}};`);
    await run('handleCloudClick(event)');
    assert.equal(calls.length,1);
    assert.equal(calls[0][0],'main.Desktop.ImportCloudJSON');
    assert.equal(calls[0][1].mode,method);
    assert.equal(calls[0][2],method==='imported'?'credential':'oauth_client');
    const html=run("$('#cloud-connection-body').innerHTML");
    assert.ok(html.includes(`<option value="${configured}" selected>`));
    assert.match(html,/value="edited-project"/);
    assert.equal(run('cloudConnection.version'),'0:a:1');
  }
});

test('closing an old setup dialog cannot change another project or workspace',async()=>{
  for(const method of ['imported','browser']) for(const change of ["cloudConnection.draft_id='draft-b'","state.data_directory='/other'","location.hash='#infrastructure/b/edit'"]) {
    const run=app();
    browserFixture(run,false);
    run(`$('[data-cloud-field="mode"]').value=${JSON.stringify(method)}`);
    await run('changeCloudAuthentication()');
    run(change);
    run("$('#cloud-connection-body').innerHTML='Another editor'");
    const selector=method==='imported'?'#cloud-service-account-dialog':'#cloud-oauth-dialog';
    run(`$('${selector}').close()`);
    assert.equal(run("$('#cloud-connection-body').innerHTML"),'Another editor');
  }
});

test('a delayed close event cannot reset a newly selected authentication method',async()=>{
  for(const method of ['imported','browser']) {
    const run=app();
    browserFixture(run,false);
    run(`cloudConnection.mode='';$('[data-cloud-field="mode"]').value=${JSON.stringify(method)}`);
    await run('changeCloudAuthentication()');
    const selector=method==='imported'?'#cloud-service-account-dialog':'#cloud-oauth-dialog';
    run(`$('${selector}').open=false`);
    const next=method==='imported'?'browser':'imported';
    run(`$('[data-cloud-field="mode"]').value=${JSON.stringify(next)}`);
    await run('changeCloudAuthentication()');
    run(`$('${selector}').listeners.close()`);
    assert.ok(run("$('#cloud-connection-body').innerHTML").includes(`<option value="${next}" selected>`));
    const current=next==='imported'?'#cloud-service-account-dialog':'#cloud-oauth-dialog';
    assert.equal(run(`$('${current}').open`),true);
    run(`$('${current}').close()`);
    assert.match(run("$('#cloud-connection-body').innerHTML"),/<option value="" selected>Choose a method/);
  }
});

test('service-account dialog rejects stale imports and closes when its editor is released',async()=>{
  for(const change of ["cloudConnection.draft_id='draft-b'","state.data_directory='/other'","location.hash='#infrastructure/b/edit'","$('[data-cloud-field=\"mode\"]').value='browser'"]){
    const calls=[];
    const run=app(async(name)=>{calls.push(name);});
    browserFixture(run);
    run(`
      $('[data-cloud-field="mode"]').value='imported';
      var dialog=$('#cloud-service-account-dialog');dialog.close=()=>{dialog.open=false;};
      var control={dataset:{action:'cloud-import'},closest:()=>dialog};var event={target:{closest:()=>control}};
    `);
    await run('changeCloudAuthentication()');
    run(change);
    await run('handleCloudClick(event)');
    assert.equal(run('dialog.open'),false);
    assert.equal(calls.length,0);
  }
  const calls=[];
  const run=app(async(name)=>{calls.push(name);});
  browserFixture(run);
  run(`$('[data-cloud-field="mode"]').value='imported';var dialog=$('#cloud-service-account-dialog');dialog.close=()=>{dialog.open=false;};`);
  await run('changeCloudAuthentication()');
  run('releaseCloudEditor()');
  assert.equal(run('dialog.open'),false);
  assert.equal(run('cloudServiceAccountSetup'),null);
  assert.deepEqual(calls,['main.Desktop.DiscardCloudConnection']);
});

test('service-account setup escapes project links and provides Japanese guidance',()=>{
  const run=app();
  browserFixture(run);
  run(`$('[data-cloud-field="mode"]').value='imported';$('[data-cloud-field="project"]').value='project"><IMG SRC=x>';showCloudServiceAccountSetup();`);
  const html=run("$('#cloud-service-account-body').innerHTML");
  assert.match(html,/project%22%3E%3CIMG%20SRC%3Dx%3E/);
  assert.doesNotMatch(html,/<IMG|<script/i);
  run("lang='ja';showCloudServiceAccountSetup()");
  assert.equal(run("$('#cloud-service-account-title').textContent"),'GCP サービスアカウントの設定');
  assert.match(run("$('#cloud-service-account-body').innerHTML"),/サービスアカウントを作成/);
  assert.equal(run("t('cloudServiceAccountImport')"),'サービスアカウント JSON を取り込む');
});

test('restoring a saved service account does not reopen setup or import credentials',async()=>{
  const calls=[];
  const run=app(async(name)=>{calls.push(name);return {draft_id:'draft-a',project_id:'a',mode:'imported',configured:true,credential_kind:'service_account',version:'0:a:1'};});
  browserFixture(run);
  run('cloudConnection=null;cloudScope=""');
  await run('mountCloudConnection()');
  assert.deepEqual(calls,['main.Desktop.BeginCloudConnection']);
  assert.match(run("$('#cloud-connection-body').innerHTML"),/<option value="imported" selected>/);
  assert.equal(run('cloudServiceAccountSetup'),null);
  assert.notEqual(run("$('#cloud-service-account-dialog').open"),true);
});

test('unconfigured saved defaults return to Choose a method when the editor opens',async()=>{
  const calls=[];
  const run=app(async(name)=>{calls.push(name);return {draft_id:'draft-a',project_id:'a',mode:'imported',configured:false,custom_oauth_configured:false,oauth_configured:true};});
  run("state={data_directory:'/workspace'};location.hash='#infrastructure/a/edit';$('#infra-project-form').dataset={projectId:'a'}");
  await run('mountCloudConnection()');
  const html=run("$('#cloud-connection-body').innerHTML");
  assert.match(html,/<option value="" selected>Choose a method<\/option>/);
  assert.doesNotMatch(html,/data-action="cloud-import"|No credentials configured/);
  assert.deepEqual(calls,['main.Desktop.BeginCloudConnection']);
});

test('permission reports distinguish missing and unknown grants, API state and excessive privileges',()=>{
  const run=app();
  run(`var report={project:'example-project',authenticated:true,checked_at:'2026-11-23T00:00:00Z',permissions:[
    {name:'logging.logEntries.list',feature:'logs',role:'roles/logging.viewer',status:'granted'},
    {name:'containeranalysis.occurrences.list',feature:'artifact',status:'missing',optional:true},
    {name:'compute.firewalls.get',feature:'firewall',status:'unknown'},
    {name:'resourcemanager.projects.setIamPolicy',feature:'write_access',status:'granted',write:true}],
    apis:[{name:'logging.googleapis.com',status:'disabled'},{name:'compute.googleapis.com',status:'unknown'}]};`);
  const html=run('cloudAccessReportHTML(report)');
  assert.match(html,/Granted: 1/);
  assert.match(html,/Not granted: 1/);
  assert.match(html,/Unknown: 1/);
  assert.match(html,/Some tested write permissions are granted/);
  assert.match(html,/Disabled/);
  assert.match(html,/Unknown does not mean granted/);
  assert.match(html,/console.cloud.google.com\/iam-admin\/iam\?project=example-project/);
  assert.match(html,/class="cloud-permissions-scroll"/);
  run("report.project='<SCRIPT>project</SCRIPT>';report.permissions[0].name='<IMG SRC=x>';report.apis[0].name='\" onclick=bad';report.reason='<SCRIPT>bad</SCRIPT>'");
  const unsafe=run('cloudAccessReportHTML(report)');
  assert.match(unsafe,/&lt;SCRIPT&gt;project/);
  assert.match(unsafe,/&lt;IMG SRC=x&gt;/);
  assert.doesNotMatch(unsafe,/<SCRIPT>|<IMG |href="[^\"]*" onclick=/);
});

test('native credential import passes only connection metadata across the bridge',async()=>{
  const calls=[];
  const run=app(async(name,...args)=>{calls.push([name,...args]);return {provider:'gcp',mode:'imported',version:'0:2',draft_id:'draft-a',project_id:'project-a',configured:true};});
  run(`
    state={data_directory:'/workspace'};cloudConnection={provider:'gcp',mode:'imported',version:'0:1',draft_id:'draft-a',project_id:'project-a'};
    for(const [key,value] of Object.entries({mode:'imported',project:'example-project'})) $('[data-cloud-field="'+key+'"]').value=value;
    var control={dataset:{action:'cloud-import'}};var event={target:{closest:()=>control}};
  `);
  await run('handleCloudClick(event)');
  assert.equal(calls[0][0],'main.Desktop.ImportCloudJSON');
  assert.equal(calls[0][1].version,'0:1');
  assert.equal(calls[0][1].draft_id,'draft-a');
  assert.equal(calls[0][2],'credential');
  assert.doesNotMatch(JSON.stringify(calls),/private_key|client_secret|refresh_token/);
  assert.equal(run('cloudConnection.version'),'0:2');
});

test('late cloud results cannot populate another workspace',async()=>{
  let resolve;
  const run=app(()=>new Promise(r=>{resolve=r;}));
  run("state={data_directory:'/first'};location.hash='#infrastructure/new'");
  const pending=run('mountCloudConnection()');
  run("state={data_directory:'/second'};cloudConnection=null;changingDataDirectory=true");
  resolve({provider:'gcp',mode:'imported',principal:'old-principal',version:'0:1',draft_id:'draft-a',project_id:'project-a'});
  await pending;
  assert.equal(run('cloudConnection'),null);
  assert.doesNotMatch(run("$('#cloud-connection-body').innerHTML"),/old-principal/);
});

test('removing stored cloud credentials requires confirmation',async()=>{
  let calls=0;
  const run=app(async()=>{calls++;return {};});
  run("cloudConnection={version:'0:1',draft_id:'draft-a',project_id:'project-a'};confirmAction=async()=>false;var control={dataset:{action:'cloud-clear'}};var event={target:{closest:()=>control}};");
  await run('handleCloudClick(event)');
  assert.equal(calls,0);
});

test('Configuration has no cloud editor and GCP project registration has one combined form',()=>{
  const run=app(async()=>({draft_id:'draft-a',mode:'imported'}));
  run("state={data_directory:'/workspace',settings:{language:'en',sources:{},scanners:{}},token_status:{}};renderSettings()");
  assert.doesNotMatch(run("$('#main').innerHTML"),/id="cloud-connections"|data-action="cloud-/);
  run("location.hash='#infrastructure/new';renderInfrastructureEditor()");
  const html=run("$('#main').innerHTML");
  assert.match(html,/Add GCP project/);
  assert.equal((html.match(/id="cloud-connections"/g)||[]).length,1);
  assert.equal((html.match(/name="cloud_project"/g)||[]).length,1);
  assert.doesNotMatch(html,/name="scc_location"/);
  assert.equal((html.match(/type="submit"/g)||[]).length,1);
  assert.doesNotMatch(html,/cloud-save|infra-configure-gcp|#settings\/gcp/);
  run("lang='ja'");
  assert.equal(run("t('infraAdd')"),'GCP プロジェクトを追加');
});

test('Save project commits project settings and scoped connection metadata in a single request',async()=>{
  const calls=[];
  const run=app(async(name,...args)=>{calls.push([name,...args]);return {id:'project-a'};});
  run(`
    state={data_directory:'/workspace'};toast=()=>{};
    cloudConnection={draft_id:'draft-a',project_id:'project-a',version:'1:draft-a:3',quota_project:'billing-project',impersonate:'reader@example-project.iam.gserviceaccount.com'};
    var form=$('#infra-project-form');form.dataset={projectId:'project-a',revision:'4'};form.elements={};form.querySelector=()=>({disabled:false});
    globalThis.FormData=class {get(name){return {name:'Production',cloud_project:'example-project',lookback_days:'7',max_events:'1000',max_mib:'4',max_minutes:'1'}[name] || null;}getAll(){return ['audit'];}};
    for(const [key,value] of Object.entries({project:'example-project',mode:'imported'})) $('[data-cloud-field="'+key+'"]').value=value;
  `);
  await run('saveInfrastructureProject({preventDefault(){},currentTarget:form})');
  assert.equal(calls.length,1);
  const [name,id,project,connection]=calls[0];
  assert.equal(name,'main.Desktop.SaveInfrastructureProjectWithConnection');
  assert.equal(id,'project-a');
  assert.equal(project.revision,4);
  assert.equal(project.cloud_project,connection.project);
  assert.equal(connection.project_id,id);
  assert.equal(connection.draft_id,'draft-a');
  assert.equal(Object.hasOwn(connection,'scc_location'),false);
  assert.equal(connection.version,'1:draft-a:3');
  assert.equal(connection.quota_project,'billing-project');
  assert.equal(connection.impersonate,'reader@example-project.iam.gserviceaccount.com');
  assert.doesNotMatch(JSON.stringify(calls),/private_key|client_secret|refresh_token/);
});

test('leaving an editor discards its staged credentials and late imports cannot populate another project',async()=>{
  const calls=[];let complete;
  const run=app((name,...args)=>{calls.push([name,...args]);return name.endsWith('.ImportCloudJSON')?new Promise(resolve=>{complete=resolve;}):Promise.resolve();});
  run(`
    state={data_directory:'/workspace'};location.hash='#infrastructure/a/edit';
    cloudConnection={draft_id:'draft-a',project_id:'a',version:'0:a:1'};
    $('#infra-project-form').dataset={projectId:'a'};
    $('[data-cloud-field="mode"]').value='imported';
    $('[data-cloud-field="project"]').value='example-project';
    var control={dataset:{action:'cloud-import'}};var event={target:{closest:()=>control}};
  `);
  const pending=run('handleCloudClick(event)');
  run("releaseCloudEditor();location.hash='#infrastructure/b/edit';$('#infra-project-form').dataset={projectId:'b'};cloudConnection={draft_id:'draft-b',project_id:'b',version:'0:b:1'};$('#cloud-connection-body').innerHTML='Project B'");
  complete({draft_id:'draft-a',principal:'reader-for-project-a',version:'0:a:2'});
  await pending;
  assert.equal(run('cloudConnection.draft_id'),'draft-b');
  assert.equal(run("$('#cloud-connection-body').innerHTML"),'Project B');
  assert.ok(calls.some(([name,id])=>name.endsWith('.DiscardCloudConnection')&&id==='draft-a'));
});

test('clear confirmation cannot clear a project selected after the confirmation opened',async()=>{
  const calls=[];
  const run=app(async(name)=>{calls.push(name);return {};});
  run("cloudConnection={draft_id:'draft-a',project_id:'a',version:'0:a:1'};location.hash='#infrastructure/a/edit';var control={dataset:{action:'cloud-clear'}};var event={target:{closest:()=>control}};");
  run('confirmAction=()=>new Promise(resolve=>{globalThis.finishConfirmation=resolve;})');
  const pending=run('handleCloudClick(event)');
  run("cloudConnection={draft_id:'draft-b',project_id:'b'};location.hash='#infrastructure/b/edit';finishConfirmation(true)");
  await pending;
  assert.equal(calls.length,0);
});

function browserFixture(run,ready=true) {
  run(`
    state={data_directory:'/workspace'};location.hash='#infrastructure/a/edit';
    showDialog=dialog=>{dialog.open=true;};
    for(const selector of ['#cloud-service-account-dialog','#cloud-oauth-dialog']) {
      const dialog=$(selector);dialog.close=()=>{dialog.open=false;dialog.listeners.close();};
    }
    cloudConnection={provider:'gcp',mode:'imported',draft_id:'draft-a',project_id:'a',version:'0:a:1',oauth_configured:${ready}};
    $('#infra-project-form').dataset={projectId:'a'};
    $('#infra-project-form').elements={};
    for(const [key,value] of Object.entries({project:'example-project',mode:'browser'})) $('[data-cloud-field="'+key+'"]').value=value;
  `);
}

test('selecting Google sign-in starts browser authorization directly without a JSON import',async()=>{
  const calls=[];
  const run=app(async(name,input)=>{calls.push([name,input]);return {provider:'gcp',mode:'browser',draft_id:'draft-a',project_id:'a',version:'0:a:2',oauth_configured:true,configured:true,credential_kind:'authorized_user'};});
  browserFixture(run);
  await run('changeCloudAuthentication()');
  assert.equal(calls.length,1);
  assert.equal(calls[0][0],'main.Desktop.SignInGCP');
  assert.equal(calls[0][1].draft_id,'draft-a');
  assert.equal(calls[0][1].mode,'browser');
  assert.match(run("$('#cloud-connection-body').innerHTML"),/Connected with Google|Sign in again/);
  assert.equal(run('cloudBusy'),null);
});

test('an unconfigured build opens guidance instead of a disabled sign-in button',async()=>{
  const calls=[];
  const run=app(async(name)=>{calls.push(name);});
  browserFixture(run,false);
  run('showDialog=dialog=>{dialog.open=true;}');
  await run('changeCloudAuthentication()');
  assert.equal(calls.length,0);
  assert.equal(run("$('#cloud-oauth-dialog').open"),true);
  assert.match(run("$('#cloud-oauth-body').innerHTML"),/Desktop app|opens automatically/);
  assert.doesNotMatch(run("$('#cloud-connection-body').innerHTML"),/data-action="cloud-signin" disabled/);
  run("lang='ja';showCloudOAuthSetup()");
  assert.match(run("$('#cloud-oauth-title').textContent"),/Google OAuth クライアント ID/);
});

test('optional client import immediately continues into Google authorization with the new draft version',async()=>{
  const calls=[];
  const run=app(async(name,...args)=>{
    calls.push([name,...args]);
    return {mode:name.endsWith('.SignInGCP')?'browser':'imported',draft_id:'draft-a',project_id:'a',version:name.endsWith('.SignInGCP')?'0:a:3':'0:a:2',oauth_configured:true,custom_oauth_configured:true};
  });
  browserFixture(run,false);
  await run("performCloudAction('oauth')");
  assert.equal(calls.length,2);
  assert.equal(calls[0][0],'main.Desktop.ImportCloudJSON');
  assert.equal(calls[0][2],'oauth_client');
  assert.equal(calls[1][0],'main.Desktop.SignInGCP');
  assert.equal(calls[1][1].version,'0:a:2');
  assert.equal(calls[1][1].mode,'browser');
});

test('cancelled OAuth file selection leaves the project unchanged and does not open a browser',async()=>{
  const calls=[];
  const run=app(async(name)=>{calls.push(name);return {draft_id:'draft-a',project_id:'a',version:'0:a:1',oauth_configured:false};});
  browserFixture(run,false);
  await run("performCloudAction('oauth')");
  assert.deepEqual(calls,['main.Desktop.ImportCloudJSON']);
  assert.equal(run('cloudConnection.version'),'0:a:1');
});

test('restoring a saved browser connection does not launch authorization automatically',async()=>{
  const calls=[];
  const run=app(async(name)=>{calls.push(name);return {draft_id:'draft-a',project_id:'a',mode:'browser',configured:true,oauth_configured:true,version:'0:a:1'};});
  browserFixture(run);
  run('cloudConnection=null;cloudScope=""');
  await run('mountCloudConnection()');
  assert.deepEqual(calls,['main.Desktop.BeginCloudConnection']);
  assert.match(run("$('#cloud-connection-body').innerHTML"),/<option value="browser" selected>/);
});

test('Google authorization starts once and late results cannot replace another project',async()=>{
  const calls=[];let finish;
  const run=app((name)=>{calls.push(name);return name.endsWith('.SignInGCP')?new Promise(resolve=>{finish=resolve;}):Promise.resolve();});
  browserFixture(run);
  const pending=run('changeCloudAuthentication()');
  await run('changeCloudAuthentication()');
  assert.equal(calls.filter(name=>name.endsWith('.SignInGCP')).length,1);
  run("releaseCloudEditor();location.hash='#infrastructure/b/edit';cloudConnection={draft_id:'draft-b',project_id:'b',version:'0:b:1'};$('#cloud-connection-body').innerHTML='Project B'");
  finish({draft_id:'draft-a',project_id:'a',mode:'browser',version:'0:a:2'});
  await pending;
  assert.equal(run('cloudConnection.draft_id'),'draft-b');
  assert.equal(run("$('#cloud-connection-body').innerHTML"),'Project B');
});

test('pending Google sign-in leaves the editor usable and cancellation does not wait for the login result',async()=>{
  let finish;
  const calls=[];
  const saved={provider:'gcp',mode:'browser',draft_id:'draft-a',project_id:'a',version:'0:a:1',oauth_configured:true,configured:true,credential_kind:'authorized_user'};
  const run=app((name)=>{calls.push(name);return name.endsWith('.SignInGCP')?new Promise(resolve=>{finish=resolve;}):Promise.resolve(saved);});
  browserFixture(run);
  run(`cloudConnection=${JSON.stringify(saved)}`);
  const pending=run("performCloudAction('signin')");
  const html=run("$('#cloud-connection-body').innerHTML");
  assert.doesNotMatch(html,/<input[^>]+disabled|<select[^>]+disabled|data-action="cloud-signin" disabled/);
  assert.match(html,/5:00 remaining/);
  assert.match(html,/If you closed it, cancel or sign in again/);
  assert.equal(run("$('#infra-project-form button[type=\"submit\"]').disabled"),false);
  await run('cancelCloudSetup()');
  assert.equal(run('cloudBusy'),null);
  assert.equal(run('cloudConnection.version'),'0:a:1');
  finish({...saved,version:'late-result'});
  await pending;
  assert.equal(run('cloudConnection.version'),'0:a:1');
  assert.deepEqual(calls,['main.Desktop.SignInGCP','main.Desktop.CancelCloudSetup']);
});

test('retry cancels the old sign-in before starting a new attempt and ignores its late result',async()=>{
  const pending=[];const calls=[];
  const saved={mode:'browser',draft_id:'draft-a',project_id:'a',version:'0:a:1',oauth_configured:true,configured:true};
  const run=app((name)=>{calls.push(name);return name.endsWith('.SignInGCP')?new Promise(resolve=>pending.push(resolve)):Promise.resolve(saved);});
  browserFixture(run);
  run(`cloudConnection=${JSON.stringify(saved)};var control={dataset:{action:'cloud-signin'}};var event={target:{closest:()=>control}};`);
  const first=run('handleCloudClick(event)');
  const second=run('handleCloudClick(event)');
  await new Promise(resolve=>setImmediate(resolve));
  assert.deepEqual(calls,['main.Desktop.SignInGCP','main.Desktop.CancelCloudSetup','main.Desktop.SignInGCP']);
  pending[0]({...saved,version:'old-attempt'});
  await first;
  assert.notEqual(run('cloudBusy'),null);
  assert.equal(run('cloudConnection.version'),'0:a:1');
  run("$('[data-cloud-field=\"project\"]').value='edited-project'");
  pending[1]({...saved,version:'0:a:2'});
  await second;
  assert.equal(run('cloudBusy'),null);
  assert.equal(run('cloudConnection.version'),'0:a:2');
  assert.match(run("$('#cloud-connection-body').innerHTML"),/value="edited-project"/);
});

test('abandoned browser login expires with a clear message and keeps the existing connection',async()=>{
  let finish;
  const calls=[];
  const saved={mode:'browser',draft_id:'draft-a',project_id:'a',version:'0:a:1',oauth_configured:true,configured:true};
  const run=app((name)=>{calls.push(name);return name.endsWith('.SignInGCP')?new Promise(resolve=>{finish=resolve;}):Promise.resolve(saved);});
  browserFixture(run);
  run(`cloudConnection=${JSON.stringify(saved)};var clockNow=0;Date.now=()=>clockNow;`);
  const pending=run("performCloudAction('signin')");
  run('clockNow=1000;advanceTimers(1000)');
  assert.match(run("$('[data-cloud-signin-status]').textContent"),/4:59 remaining/);
  run('clockNow=300000;advanceTimers(1000)');
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(run('cloudBusy'),null);
  assert.match(run("$('#cloud-error').textContent"),/timed out.*previous connection was kept/);
  assert.equal(run('cloudConnection.version'),'0:a:1');
  finish({...saved,version:'late-result'});
  await pending;
  assert.equal(run('cloudConnection.version'),'0:a:1');
  assert.deepEqual(calls,['main.Desktop.SignInGCP','main.Desktop.CancelCloudSetup']);
});

test('saving while sign-in is pending cancels it first and uses the acknowledged connection version',async()=>{
  let finish;
  const calls=[];
  const saved={mode:'browser',draft_id:'draft-a',project_id:'a',version:'0:a:2',oauth_configured:true,configured:true};
  const run=app((name,...args)=>{
    calls.push([name,...args]);
    return name.endsWith('.SignInGCP')?new Promise(resolve=>{finish=resolve;}):Promise.resolve(name.endsWith('.CancelCloudSetup')?saved:{id:'a'});
  });
  browserFixture(run);
  run(`
    toast=()=>{};cloudConnection={...${JSON.stringify(saved)},version:'0:a:1'};
    var form=$('#infra-project-form');form.dataset.revision='4';form.querySelector=()=>({disabled:false});
    globalThis.FormData=class {get(name){return {name:'Production',cloud_project:'example-project',lookback_days:'7',max_events:'1000',max_mib:'4',max_minutes:'1'}[name] || null;}getAll(){return ['audit'];}};
  `);
  const pending=run("performCloudAction('signin')");
  await run('saveInfrastructureProject({preventDefault(){},currentTarget:form})');
  assert.deepEqual(calls.map(call=>call[0]),['main.Desktop.SignInGCP','main.Desktop.CancelCloudSetup','main.Desktop.SaveInfrastructureProjectWithConnection']);
  assert.equal(calls[2][3].version,'0:a:2');
  finish({...saved,version:'late-result'});
  await pending;
  assert.equal(run('cloudConnection.version'),'0:a:2');
});

test('switching authentication cancels a pending Google login before opening service-account setup',async()=>{
  let finish;
  const saved={mode:'',draft_id:'draft-a',project_id:'a',version:'0:a:1',oauth_configured:true};
  const run=app(name=>name.endsWith('.SignInGCP')?new Promise(resolve=>{finish=resolve;}):Promise.resolve(saved));
  browserFixture(run);
  run(`cloudConnection=${JSON.stringify(saved)}`);
  const pending=run("performCloudAction('signin')");
  run("$('[data-cloud-field=\"mode\"]').value='imported'");
  await run('changeCloudAuthentication()');
  assert.equal(run('cloudBusy'),null);
  assert.equal(run("$('#cloud-service-account-dialog').open"),true);
  finish({...saved,mode:'browser',version:'late-result'});
  await pending;
  assert.equal(run('cloudConnection.version'),'0:a:1');
});

test('a stale OAuth setup dialog cannot start authorization for a different project',async()=>{
  const calls=[];
  const run=app(async(name)=>{calls.push(name);});
  browserFixture(run,false);
  run(`
    cloudOAuthSetup={draftID:'old-draft',workspace:'/workspace',hash:location.hash};
    var control={dataset:{action:'cloud-oauth'},closest:()=>$('#cloud-oauth-dialog')};
    var event={target:{closest:()=>control}};
  `);
  await run('handleCloudClick(event)');
  assert.equal(calls.length,0);
});
