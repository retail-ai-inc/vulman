const {test}=require('node:test');
const assert=require('node:assert/strict');
const {app}=require('../helpers/ui-test-harness.cjs');

test('TCP scan settings are localized and require explicit authorization',()=>{
  const run=app();
  for(const language of ['en','ja']) {
    run(`lang='${language}';var options={settings:{ports:'22,80,443,8000-8100',concurrency:8,rate:10,timeout_ms:1000,max_minutes:10},addresses:['8.8.8.8'],inventory_checked_at:'2026-11-27T00:00:00Z'};`);
    const html=run('tcpScanDialogHTML(options)');
    assert.match(html,/name="confirmed" required/);
    assert.doesNotMatch(html,/name="confirmed"[^>]*checked/);
    for(const key of ['tcpScanDisclosure','tcpScanConsent','tcpScanLimits','tcpScanInventoryDate'])assert.ok(html.includes(run(`t('${key}')`)),key);
    assert.match(html,/name="concurrency" min="1" max="32"/);
    assert.match(html,/name="rate" min="1" max="100"/);
    assert.match(html,/name="timeout_ms" min="250" max="5000"/);
    assert.match(html,/name="max_minutes" min="1" max="30"/);
    const resume=run('tcpScanDialogHTML({...options,resume:true})');
    assert.match(resume,/readonly/);
    assert.doesNotMatch(resume,/id="tcp-target-search"/);
    assert.doesNotMatch(resume,/name="confirmed"[^>]*checked/);
  }
});

test('TCP result view distinguishes uncertainty and preserves old completed results',()=>{
  const run=app();
  run("var project={id:'p',public_inventory:{complete:true,status:'complete'},tcp_scan:{can_resume:true,stale:true,current:{status:'interrupted',reason:'limit',processed:2,total:4,timeout:1,errors:1},completed:{finished_at:'2026-11-27T00:00:00Z',settings:{ports:'80-83'}}}};");
  for(const language of ['en','ja']) {
    run(`lang='${language}'`);
    const html=run('tcpScanHeaderHTML(project)');
    for(const key of ['tcpScanShortHint','tcpScanRetainedShort','tcpScanStaleShort','tcpScanReason_limit'])assert.ok(html.includes(run(`t('${key}')`)),key);
    assert.match(html,/infra-tcp-resume/);
    assert.ok(!html.includes(run("t('tcpScanHint')")));
    assert.ok(run("publicExposureInfoHTML('tcp',project)").includes(run("t('tcpScanHint')")));
    assert.match(html,/data-info-kind="tcp"/);
    const rows=run("tcpScanRowsHTML({rows:[{address:'<script>x</script>',open_ports:[],processed:4,total:4,closed:0,timeout:3,errors:1}],total:1,page:1},'p')");
    assert.doesNotMatch(rows,/<script>/);
    assert.match(rows,/&lt;script&gt;/);
    assert.ok(rows.includes(run("t('tcpScanNoOpen')")));
    assert.ok(rows.includes(run("t('tcpScanInconclusive')")));
  }
  run("project.tcp_scan.current.status='running'");
  assert.match(run('tcpScanHeaderHTML(project)'),/infra-tcp-cancel/);
  assert.doesNotMatch(run('tcpScanHeaderHTML(project)'),/infra-tcp-new/);
  assert.match(run('publicInventoryHeaderHTML(project)'),/infra-inventory-refresh[^>]*disabled/);
});

test('TCP open port lists stay compact and escape untrusted targets',()=>{
  const run=app();
  assert.equal(run("tcpPortRanges([22,80,81,82,443]).join(', ')"),'22, 80-82, 443');
  assert.equal(run("tcpPortRanges(Array.from({length:65535},(_,index)=>index+1)).join(', ')"),'1-65535');
  assert.doesNotMatch(run("tcpScanRowsHTML({rows:[{address:'\"<img src=x>',open_ports:[22,443],processed:2,total:2,closed:0,timeout:0,errors:0}],total:1,page:1},'p')"),/<img/);
});

test('opening TCP settings never starts a scan or selects IPs automatically',async()=>{
  const calls=[];
  const run=app(async(name,...args)=>{calls.push([name,...args]);return {resume:false,settings:{ports:'443',concurrency:1,rate:1,timeout_ms:1000,max_minutes:1},addresses:['8.8.8.8'],inventory_revision:7};});
  run("showDialog=()=>{};infrastructureWorkspace='/workspace';location.hash='#infrastructure/p/exposure';");
  await run("openTCPScan('p',false)");
  assert.equal(calls.length,1);
  assert.match(calls[0][0],/PublicTCPScanOptions$/);
  assert.equal(run('tcpScanDraft.addresses.size'),0);
  assert.doesNotMatch(run("$('#tcp-targets').innerHTML"),/checked/);
});

test('TCP submission validates consent and sends the frozen inventory revision',async()=>{
  const calls=[];
  const run=app(async(name,...args)=>{calls.push([name,...args]);return {};});
  run(`infrastructureWorkspace='/workspace';location.hash='#infrastructure/p/exposure';
    tcpScanDraft={id:'p',resume:false,workspace:'/workspace',hash:location.hash,options:{inventory_revision:7},addresses:new Set(['8.8.8.8'])};
    var tcpValues={confirmed:{checked:false},ports:{value:'80,443'},concurrency:{value:'4'},rate:{value:'10'},timeout_ms:{value:'1000'},max_minutes:{value:'5'}};
    var tcpEvent={preventDefault(){},target:{elements:{namedItem:name=>tcpValues[name]}}};
    $('#tcp-scan-dialog').close=()=>{};pollInfrastructure=async()=>{};`);
  await run('submitTCPScan(tcpEvent)');
  assert.equal(calls.length,0);
  run('tcpValues.confirmed.checked=true');
  await run('submitTCPScan(tcpEvent)');
  assert.equal(calls.length,1);
  assert.match(calls[0][0],/StartPublicTCPScan$/);
  assert.equal(calls[0][2].confirmed,true);
  assert.equal(calls[0][2].inventory_revision,7);
  assert.equal(calls[0][2].settings.concurrency,4);
  assert.deepEqual([...calls[0][2].addresses],['8.8.8.8']);
});

test('TCP target search renders at most 128 choices and keeps selections',()=>{
  const run=app();
  run("tcpScanDraft={options:{addresses:Array.from({length:5000},(_,index)=>'8.10.'+Math.floor(index/256)+'.'+index%256)},addresses:new Set(['8.10.0.1']),resume:false};$('#tcp-target-search').value='';renderTCPTargets();");
  assert.equal((run("$('#tcp-targets').innerHTML").match(/type="checkbox"/g)||[]).length,128);
  assert.match(run("$('#tcp-targets').innerHTML"),/value="8.10.0.1" checked/);
  run("$('#tcp-target-search').value='8.10.19.135';renderTCPTargets();");
  assert.match(run("$('#tcp-targets').innerHTML"),/8.10.19.135/);
  assert.equal(run('tcpScanDraft.addresses.size'),1);
});

test('TCP results arriving after navigation never replace the current page',async()=>{
  let resolve;
  const run=app(()=>new Promise(done=>{resolve=done;}));
  run("infrastructureWorkspace='/workspace';location.hash='#infrastructure/p/exposure';tcpScanPage=1;");
  const request=run("loadTCPScanResults({id:'p',tcp_scan:{revision:1}})");
  run("location.hash='#infrastructure/q/exposure';$('#infra-tcp-results').innerHTML='current page';");
  resolve({rows:[{address:'PRIVATE_TARGET'}],summary:{}});
  await request;
  assert.equal(run("$('#infra-tcp-results').innerHTML"),'current page');
});
