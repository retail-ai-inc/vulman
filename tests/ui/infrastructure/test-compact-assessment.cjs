const {test}=require('node:test');
const assert=require('node:assert/strict');
const {app}=require('../helpers/ui-test-harness.cjs');

function fixture(run){
  run(`var sample={id:'p',revision:1,needs_assessment:true,max_minutes:10,max_events:50000,max_mib:100,finding_count:0,run:{id:'run-a',revision:1,status:'partial',reason:'time_limit',phase:'logs',processed:26400,bytes:78517371,from:'2026-11-25T14:53:00Z',to:'2026-11-26T14:53:00Z',rules:'infra-16',network_requested:true,network_parsed:17500,network_unknown:12911,tcp_prefetch:{status:'limited',reason:'records',records:2000,proofs:2000}}};`);
}

test('compact assessments collapse diagnostics and safety while keeping limitations visible',()=>{
  const run=app();fixture(run);
  for(const language of ['en','ja']){
    run(`lang='${language}'`);
    const html=run('infrastructureRunHTML(sample)');
    assert.match(html,/infra-run-compact/);
    assert.equal((html.match(/class="infra-run-metric"/g)||[]).length,4);
    assert.equal((html.match(/class="infra-run-notice"/g)||[]).length,1);
    assert.equal((html.match(/<details class="infra-run-details"/g)||[]).length,2);
    assert.doesNotMatch(html,/<details[^>]*\sopen/);
    const visible=html.slice(0,html.indexOf('<details'));
    assert.ok(visible.includes(run("t('infraRunTimeRestart')")));
    assert.ok(visible.includes(run("t('infraStatus_partial')")));
    assert.doesNotMatch(visible,/12911|2000/);
    assert.ok(html.includes(run("t('infraNoRawLogs')")));
    assert.ok(html.includes(run("t('infraTimeLimitLegacy')")));
    assert.ok(html.includes(run("t('infraTCPPrefetchHint')")));
    assert.ok(html.includes(run("t('infraBudgetUsed')")));
  }
});

test('disclosure state survives polling but is scoped to the run and workspace',()=>{
  const run=app();fixture(run);
  run("infrastructureWorkspace='/workspace';var disclosureKey=JSON.stringify(['/workspace','p','run-a','coverage']);infrastructureRunSections.add(disclosureKey);");
  assert.match(run('infrastructureRunHTML(sample)'),/<details[^>]*open/);
  run("sample.run.id='run-b'");
  assert.doesNotMatch(run('infrastructureRunHTML(sample)'),/<details[^>]*\sopen/);
  run("sample.run.id='run-a';infrastructureWorkspace='/other'");
  assert.doesNotMatch(run('infrastructureRunHTML(sample)'),/<details[^>]*\sopen/);
});

test('native disclosure toggles ignore detached polling nodes',()=>{
  const run=app();
  run("var toggleEvent={target:{matches:()=>true,isConnected:true,dataset:{infraRunSection:'coverage-key'},open:true}};document.captureListeners.toggle.at(-1)(toggleEvent);");
  assert.equal(run("infrastructureRunSections.has('coverage-key')"),true);
  run("toggleEvent.target.isConnected=false;toggleEvent.target.open=false;document.captureListeners.toggle.at(-1)(toggleEvent);");
  assert.equal(run("infrastructureRunSections.has('coverage-key')"),true);
  run("toggleEvent.target.isConnected=true;document.captureListeners.toggle.at(-1)(toggleEvent);");
  assert.equal(run("infrastructureRunSections.has('coverage-key')"),false);
});

test('compact summaries escape errors and keep full failures in diagnostics',()=>{
  const run=app();fixture(run);
  run("sample.id='\"<img src=x>';sample.run.status='failed';sample.run.reason='';sample.run.failure={text:'PRIVATE <script>failure</script>'};");
  const html=run('infrastructureRunHTML(sample)');
  assert.doesNotMatch(html,/<script>|<img/);
  const visible=html.slice(0,html.indexOf('<details'));
  assert.ok(visible.includes(run("t('infraRunFailedShort')")));
  assert.doesNotMatch(visible,/PRIVATE/);
});

test('polling preserves diagnostic scrolling and keyboard focus',()=>{
  const run=app();fixture(run);
  run(`var sectionKey=JSON.stringify(['','p','run-a','coverage']);var wasReplaced=false,bodyFocused=false;
    document.activeElement={};
    var oldBody={scrollTop:145,contains:()=>true};
    var newBody={scrollTop:0,focus:()=>{bodyFocused=true;}};
    var oldDetails={dataset:{infraRunSection:sectionKey},open:true,contains:()=>true,querySelector:()=>oldBody};
    var newDetails={dataset:{infraRunSection:sectionKey},querySelector:()=>newBody};
    var runContainer={querySelectorAll:()=>[wasReplaced?newDetails:oldDetails],set innerHTML(value){wasReplaced=true;}};
    var originalDocumentQuery=document.querySelector.bind(document);
    document.querySelector=selector=>selector==='#infra-run'?runContainer:originalDocumentQuery(selector);
    updateInfrastructureRun(sample);`);
  assert.equal(run('newBody.scrollTop'),145);
  assert.equal(run('bodyFocused'),true);
  assert.equal(run('infrastructureRunSections.has(sectionKey)'),true);
});
