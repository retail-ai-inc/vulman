const {test}=require('node:test');
const assert=require('node:assert/strict');
const {app}=require('../helpers/ui-test-harness.cjs');

function fixture(run) {
  run(`state={data_directory:'/workspace'};location.hash='#infrastructure/p';
    var project={id:'p',cloud_project:'example-project',revision:2,lookback_days:3};
    project.network_logging={project:'example-project',project_revision:2,checked_at:new Date().toISOString(),from:new Date(Date.now()-3*86400000).toISOString(),to:new Date().toISOString(),
      vpc_flow:{configuration:'disabled',inspected:49,enabled:0,disabled:49,logs:'none'},firewall:{configuration:'disabled',inspected:15,enabled:0,disabled:15,logs:'none'}};
    infrastructureState.projects=[project];`);
}

test('network logging rows show checked configuration and log availability separately in both languages',()=>{
  const run=app();fixture(run);
  const html=run('networkLoggingPanelHTML(project)');
  assert.match(html,/VPC Flow Logs/);assert.match(html,/Firewall Rules Logging/);
  assert.equal((html.match(/Logging disabled/g)||[]).length,2);
  assert.equal((html.match(/No logs in checked period/g)||[]).length,2);
  assert.match(html,/0 of 49/);assert.match(html,/0 of 15/);
  assert.match(html,/data-action="infra-network-check"/);
  assert.ok(html.indexOf('infra-network-check')<html.indexOf('infra-network-help'));
  run("project.network_logging.vpc_flow.configuration='enabled';project.network_logging.vpc_flow.enabled=1;project.network_logging.vpc_flow.inspected=1;project.network_logging.vpc_flow.disabled=0");
  const enabled=run('networkLoggingPanelHTML(project)');
  assert.match(enabled,/Logging enabled/);assert.match(enabled,/No logs in checked period/);
  run("lang='ja'");
  assert.match(run('networkLoggingPanelHTML(project)'),/ログ有効/);
  assert.match(run('networkLoggingPanelHTML(project)'),/確認期間にログなし/);
});

test('unknown access remains unknown when saved results need rechecking',()=>{
  const run=app();fixture(run);
  run("project.network_logging.vpc_flow={configuration:'unknown',partial:true,reason:'permission_denied',logs:'unknown'};project.network_logging.firewall=project.network_logging.vpc_flow");
  const html=run('networkLoggingPanelHTML(project)');
  assert.match(html,/Could not fully check/);assert.match(html,/Access was denied/);
  assert.doesNotMatch(html,/Logging disabled|No logs in checked period/);
  run('project.revision=3');
  const stale=run('networkLoggingPanelHTML(project)');
  assert.match(stale,/Check again for current settings/);
  assert.match(stale,/Access was denied|Could not fully check/);
  assert.doesNotMatch(stale,/Logging disabled|No logs in checked period/);
});

test('setup guidance is localized, read-only, linked, and does not require a saved project',()=>{
  const run=app();fixture(run);
  const html=run('networkLoggingHelpHTML(project)');
  assert.match(html,/Configure logs/);assert.match(html,/nonzero sampling rate/);
  assert.match(html,/Vulman never enables APIs or logging/);
  assert.match(html,/console.cloud.google.com\/home\/dashboard\?project=example-project/);
  assert.match(html,/docs.cloud.google.com\/vpc\/docs\/using-flow-logs/);
  assert.match(html,/docs.cloud.google.com\/firewall\/docs\/manage-vpc-firewall-rules-logging/);
  assert.match(run('networkLoggingPanelHTML(undefined,true)'),/Save|save/);
  run("lang='ja'");
  assert.match(run('networkLoggingHelpHTML(project)'),/管理者/);
  assert.match(run('networkLoggingHelpHTML(project)'),/Vulman は API やログの有効化/);
});

test('project names, errors and readiness metadata remain escaped',()=>{
  const run=app();fixture(run);
  run(`project.id='" onclick="bad';project.network_logging.vpc_flow.reason='<SCRIPT>bad</SCRIPT>';networkLoggingErrors.set(networkLoggingKey(project.id),'<IMG SRC=x>');`);
  const html=run('networkLoggingPanelHTML(project)');
  assert.doesNotMatch(html,/<SCRIPT>|<IMG|data-id="" onclick=/);
  assert.match(html,/&lt;IMG SRC=x&gt;/);
  const help=run("networkLoggingHelpHTML({cloud_project:'\" onclick=bad'})");
  assert.doesNotMatch(help,/href="[^"]*" onclick=/);
});

test('check status uses saved project ID and ignores responses after a workspace change',async()=>{
  let resolve;const calls=[];
  const run=app((name,...args)=>{calls.push([name,...args]);return new Promise(r=>{resolve=r;});});fixture(run);
  run('project.network_logging=null;renderNetworkLoggingPanel=()=>{};networkLoggingEditorReady=()=>true');
  const pending=run("checkNetworkLogging('p')");
  assert.deepEqual(calls,[['main.Desktop.CheckInfrastructureNetworkLogging','p']]);
  run("state.data_directory='/different-workspace'");
  resolve({project:'example-project',project_revision:2,checked_at:new Date().toISOString()});
  await pending;
  assert.equal(run('project.network_logging'),null);
});

test('duplicate checks are suppressed and cancellation does not start an analysis',async()=>{
  let resolve;const calls=[];
  const run=app((name,...args)=>{calls.push([name,...args]);return name.endsWith('CheckInfrastructureNetworkLogging')?new Promise(r=>{resolve=r;}):Promise.resolve();});fixture(run);
  run('renderNetworkLoggingPanel=()=>{};networkLoggingEditorReady=()=>true');
  const pending=run("checkNetworkLogging('p')");
  await run("checkNetworkLogging('p')");
  await run("cancelNetworkLogging('p')");
  resolve({project:'example-project',project_revision:2});await pending;
  assert.deepEqual(calls.map(([name])=>name),['main.Desktop.CheckInfrastructureNetworkLogging','main.Desktop.CancelInfrastructureNetworkLogging']);
  assert.equal(run('networkLoggingOperations.size'),0);
});

test('TCP readiness keeps enabled flow logs separate from disabled connection events',()=>{
  const run=app();fixture(run);
  run("project.network_logging.vpc_flow.configuration='enabled';project.network_logging.tcp_connection={configuration:'disabled',inspected:6,enabled:0,disabled:6,logs:'none'}");
  const html=run('networkLoggingPanelHTML(project)');
  assert.match(html,/TCP connection logging disabled/);
  assert.match(html,/0 of 6 Network Management/);
  assert.match(html,/No initiation events in checked period/);
  assert.match(html,/data-action="infra-network-tcp-help" data-id="p"/);
  run("lang='ja'");
  assert.match(run('networkLoggingPanelHTML(project)'),/TCP 接続ログ無効/);
  run('project.revision=3');
  assert.match(run('networkLoggingPanelHTML(project)'),/TCP 接続ログ無効/);
  assert.ok(run('networkLoggingPanelHTML(project)').includes(run("t('networkLoggingStale')")));
});

test('TCP guidance explains the separate switch, legacy limitations, and fresh connections in both languages',()=>{
  const run=app();fixture(run);
  for(const language of ['en','ja']) {
    run(`lang='${language}'`);
    const html=run('networkTCPHelpHTML(project)');
    assert.match(html,/Connection logging|connection logging/);
    assert.match(html,/Compute Engine/);
    assert.match(html,/Network Management/);
    assert.match(html,/connection_direction/);
    assert.match(html,/https:\/\/console.cloud.google.com\/networking\/vpc-flow-logs\?project=example-project/);
    assert.match(html,/docs.cloud.google.com\/vpc\/docs\/using-flow-logs/);
    assert.ok(html.includes(run("t('networkTCPStep4')")));
    assert.ok(html.includes(run("t('networkLoggingReadOnly')")));
  }
});

test('TCP help opens from workflow gaps and readiness without an API operation',async()=>{
  const calls=[];
  const run=app((...args)=>{calls.push(args);return Promise.resolve();});fixture(run);
  run("showDialog=()=>{};var click={target:{closest:()=>({dataset:{action:'infra-network-tcp-help',id:'p'}})}};");
  const progress=run("infrastructureWindowProgressHTML({rules:'infra-6',status:'complete',network_parsed:10,network_unknown:10},project)");
  assert.match(progress,/data-action="infra-network-tcp-help" data-id="p"/);
  await run('handleInfrastructureClick(click)');
  assert.equal(run("$('#database-info-title').textContent"),'TCP connection logging');
  assert.match(run("$('#database-info-body').innerHTML"),/example-project/);
  assert.deepEqual(calls,[]);
});

test('old and unknown TCP reports never imply disabled logging and untrusted values are escaped',()=>{
  const run=app();fixture(run);
  assert.doesNotMatch(run('networkLoggingPanelHTML(project)'),/TCP connection logging disabled/);
  run("project.network_logging.tcp_connection={configuration:'unknown',partial:true,reason:'permission_denied',logs:'unknown'}");
  const unknown=run('networkLoggingPanelHTML(project)');
  assert.match(unknown,/TCP setting unknown/);
  assert.doesNotMatch(unknown,/TCP connection logging disabled/);
  const unsafe=run("networkTCPLoggingRowHTML({configuration:'<SCRIPT>x</SCRIPT>',reason:'<IMG SRC=x>',logs:'<SCRIPT>x</SCRIPT>'},'\" onclick=bad')");
  assert.doesNotMatch(unsafe,/<SCRIPT>|<IMG|data-id="" onclick=/);
  assert.match(unsafe,/&lt;IMG SRC=x&gt;/);
});

function visiblePanel(run) {
  fixture(run);
  // Model an actual saved-project page: no editor form exists in the DOM.
  run(`var query=document.querySelector.bind(document);
    document.querySelector=selector=>selector==='#infra-project-form'?null:query(selector);
    $('#infra-network-logging').dataset={project:'p'};`);
}

test('Check status click visibly starts, completes unchanged, and refreshes a seconds-precision timestamp',async()=>{
  let resolve;const calls=[];
  const run=app((name,...args)=>{calls.push([name,...args]);return new Promise(done=>{resolve=done;});});
  visiblePanel(run);
  run(`var result=JSON.parse(JSON.stringify(project.network_logging));var checkedAt=new Date();checkedAt.setUTCSeconds(23);result.checked_at=checkedAt.toISOString();
    var click={target:{closest:()=>({dataset:{action:'infra-network-check',id:'p'}})}};`);
  const pending=run('handleInfrastructureClick(click)');
  const busy=run("$('#infra-network-logging').outerHTML");
  assert.match(busy,/aria-busy="true"/);
  assert.match(busy,/network-logging-checking[^>]*disabled|disabled[^>]*network-logging-checking/);
  assert.match(busy,/Checking…/);
  assert.match(busy,/data-action="infra-network-cancel"/);
  assert.match(busy,/Checking network logging with read-only access/);
  await run("checkNetworkLogging('p')");
  assert.equal(calls.length,1);
  resolve(JSON.parse(run('JSON.stringify(result)')));await pending;
  const done=run("$('#infra-network-logging').outerHTML");
  assert.match(done,/aria-busy="false"/);
  assert.match(done,/Check complete · no changes/);
  assert.match(done,/data-action="infra-network-check"/);
  assert.doesNotMatch(done,/network-logging-checking|infra-network-cancel/);
  assert.ok(done.includes(run('networkLoggingCheckedTime(result.checked_at)')));
  assert.match(run('networkLoggingCheckedTime(result.checked_at)'),/:23/);
  assert.equal(run("$('#toast').textContent"),'Check complete · no changes');
  assert.equal(run('project.network_logging.checked_at'),run('result.checked_at'));
  assert.deepEqual(calls,[['main.Desktop.CheckInfrastructureNetworkLogging','p']]);
});

test('changed network status and cancelled checks have localized visible outcomes and retain earlier results',async()=>{
  for(const language of ['en','ja']) {
    let resolve;
    const run=app(name=>name.endsWith('CheckInfrastructureNetworkLogging')?new Promise(done=>{resolve=done;}):Promise.resolve());
    visiblePanel(run);run(`lang='${language}'`);
    const pending=run("checkNetworkLogging('p')");
    const report=JSON.parse(run('JSON.stringify(project.network_logging)'));
    report.vpc_flow.configuration='enabled';report.vpc_flow.enabled=1;
    resolve(report);await pending;
    assert.ok(run("$('#infra-network-logging').outerHTML").includes(run("t('networkLoggingUpdated')")));
    assert.equal(run('project.network_logging.vpc_flow.enabled'),1);
    const cancelled=run("checkNetworkLogging('p')");
    await run("cancelNetworkLogging('p')");
    resolve({...report,vpc_flow:{configuration:'disabled',enabled:0}});await cancelled;
    assert.ok(run("$('#infra-network-logging').outerHTML").includes(run("t('networkLoggingCancelled')")));
    assert.equal(run('project.network_logging.vpc_flow.enabled'),1);
    assert.equal(run('networkLoggingOperations.size'),0);
  }
});

test('failed and stale network check responses show an error without replacing earlier results',async()=>{
  for(const outcome of ['error','mismatch','invalid']) {
    const run=app(async()=>{
      if(outcome==='error')throw new Error('<IMG SRC=x>');
      return {project:outcome==='mismatch'?'another-project':'example-project',project_revision:2,checked_at:'invalid'};
    });visiblePanel(run);
    run('var savedReport=project.network_logging');
    await run("checkNetworkLogging('p')");
    const html=run("$('#infra-network-logging').outerHTML");
    assert.match(html,/role="alert"/);
    assert.doesNotMatch(html,/<IMG|Network status updated|Check complete/);
    assert.equal(run('project.network_logging===savedReport'),true);
    assert.equal(run('networkLoggingOperations.size'),0);
  }
});

test('network status checks explain unsaved editor settings instead of silently returning',async()=>{
  const calls=[];const run=app(async name=>{calls.push(name);});fixture(run);
  run("networkLoggingEditorReady=()=>false;$('#infra-network-logging').dataset={project:'p'}");
  await run("checkNetworkLogging('p')");
  assert.equal(calls.length,0);
  assert.ok(run("$('#infra-network-logging').outerHTML").includes(run("t('networkLoggingSaveFirst')")));
  assert.match(run("$('#infra-network-logging').outerHTML"),/role="alert"/);
});

test('network logging appears only in the existing project editor with its compact design',()=>{
  const run=app(async()=>({draft_id:'draft-a',mode:''}));fixture(run);
  run(`infrastructureWorkspace='/workspace';infrastructureLoaded=true;infrastructureSelected='p';
    project.name='Example';project.sources=['audit'];project.max_events=10000;project.max_mib=64;
    project.max_minutes=10;project.max_verifications=200;
    var query=document.querySelector.bind(document);
    document.querySelector=selector=>['#infra-project-form','#infra-load-status'].includes(selector)?null:query(selector);
    renderInfrastructure();`);
  assert.doesNotMatch(run("$('#main').innerHTML"),/id="infra-network-logging"|data-action="infra-network-check"/);
  run("document.querySelector=query;location.hash='#infrastructure/p/edit';renderInfrastructureEditor(project)");
  const edit=run("$('#main').innerHTML");
  assert.equal((edit.match(/id="infra-network-logging"/g)||[]).length,1);
  assert.match(edit,/class="network-logging-panel"/);
  assert.match(edit,/network-logging-rows/);
  run("location.hash='#infrastructure/new';renderInfrastructureEditor()");
  assert.doesNotMatch(run("$('#main').innerHTML"),/id="infra-network-logging"/);
});

test('last checked statuses stay visible after reopening an old or edited project and while credentials load',()=>{
  const run=app();fixture(run);
  run(`project.network_logging.tcp_connection={configuration:'enabled',enabled:2,disabled:0,inspected:2,logs:'present'};
    project.network_logging.checked_at='2026-01-01T00:00:00Z';
    project.network_logging.from='2025-12-31T00:00:00Z';project.network_logging.to='2026-01-01T00:00:00Z';
    project=JSON.parse(JSON.stringify(project));project.revision=3;networkLoggingEditorReady=()=>false;`);
  for(const language of ['en','ja']) {
    run(`lang='${language}'`);
    const html=run('networkLoggingPanelHTML(project,true)');
    assert.match(html,/0 of 49|49 リソースのうち 0 リソース/);
    assert.ok(html.includes(run("t('networkTCPConfig_enabled')")));
    assert.ok(html.includes(run("t('networkLoggingStale')")));
    assert.ok(html.includes(run("t('networkLoggingChecked')")));
    assert.ok(html.includes(run("t('networkLoggingSaveFirst')")));
    assert.doesNotMatch(html,/Not checked|未確認/);
    run("project.network_logging.project='different-project'");
    const different=run('networkLoggingPanelHTML(project,true)');
    assert.ok(different.includes(run("t('networkLoggingConfig_not_checked')")));
    assert.doesNotMatch(different,/0 of 49|49 リソースのうち 0 リソース/);
    run("project.network_logging.project='example-project'");
  }
});

test('editor input refreshes use the newest saved report rather than the captured project snapshot',()=>{
  const run=app();fixture(run);
  run(`$('#infra-network-logging').dataset={project:'p'};
    networkLoggingEditorReady=()=>true;
    var latest=JSON.parse(JSON.stringify(project));
    latest.network_logging.vpc_flow={configuration:'enabled',inspected:3,enabled:3,disabled:0,logs:'present'};
    infrastructureState.projects=[latest];renderNetworkLoggingPanel(project);`);
  const html=run("$('#infra-network-logging').outerHTML");
  assert.match(html,/3 of 3/);
  assert.doesNotMatch(html,/0 of 49/);
});

test('editor polling restores saved network status without replacing unsaved form fields or cloud drafts',async()=>{
  const run=app(async()=>({version:'saved',projects:[{id:'p',cloud_project:'example-project',revision:2,lookback_days:3,
    network_logging:{project:'example-project',project_revision:2,checked_at:new Date().toISOString(),
      vpc_flow:{configuration:'enabled',inspected:3,enabled:3,disabled:0,logs:'present'}}}]}));
  fixture(run);
  run(`location.hash='#infrastructure/p/edit';infrastructureWorkspace='/workspace';infrastructureSelected='p';infrastructureLoaded=true;
    $('#infra-network-logging').dataset={project:'p'};$('#infra-project-form').unsaved='keep this';
    cloudConnection={draft_id:'keep-draft'};networkLoggingEditorReady=()=>true;
    infrastructureWidgetHTML=()=>'';var renders=0;renderInfrastructure=()=>renders++;
    var query=document.querySelector.bind(document);
    document.querySelector=selector=>selector==='#infra-load-status'?null:query(selector);`);
  await run('pollInfrastructure(true)');
  assert.match(run("$('#infra-network-logging').outerHTML"),/3 of 3/);
  assert.equal(run("$('#infra-project-form').unsaved"),'keep this');
  assert.equal(run('cloudConnection.draft_id'),'keep-draft');
  assert.equal(run('renders'),0);
});
