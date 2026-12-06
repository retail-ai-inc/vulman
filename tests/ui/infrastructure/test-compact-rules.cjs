const {test}=require('node:test');
const assert=require('node:assert/strict');
const {app}=require('../helpers/ui-test-harness.cjs');

test('compact rule groups retain all switches and hide long guidance behind help',()=>{
  const run=app();
  for(const language of ['en','ja']){
    run(`lang='${language}';var groups=[infrastructureWindowRulesHTML({}),infrastructureKubernetesRulesHTML({}),infrastructureExposureRulesHTML({}),infrastructureTrafficRulesHTML({})];`);
    const groups=run('groups');
    for(let index=0;index<4;index++){
      assert.match(groups[index],/class="[^\"]*infra-rule-group/);
      assert.match(groups[index],/type="button"[^>]*data-action="infra-rule-help"/);
      assert.equal((groups[index].match(/role="switch"/g)||[]).length,[4,5,3,2][index]);
    }
    for(const [group,key] of [['window','infraWindowSettingsHint'],['kubernetes','infraRBACCoverage'],['kubernetes','infraExecCoverage'],['kubernetes','infraRuntimeCoverage'],['exposure','infraExposureCoverage'],['traffic','infraTrafficCoverage']]){
      const hint=run(`t('${key}')`);
      assert.ok(!groups.join('').includes(hint));
      assert.ok(run(`infrastructureRuleHelpHTML('${group}')`).includes(hint));
    }
    assert.equal((groups[0].match(/<details class="infra-rule-thresholds">/g)||[]).length,4);
    assert.doesNotMatch(groups[0],/<details[^>]*\sopen/);
    assert.equal((groups[0].match(/class="form-grid infra-window-threshold-fields"/g)||[]).length,4);
    assert.match(groups[3],/name="traffic_beacon_connections" min="4" max="32" step="1" value="6" required/);
    assert.equal((groups[3].match(/<details class="infra-rule-thresholds">/g)||[]).length,2);
  }
});

test('compact switches preserve saved off states and custom thresholds',()=>{
  const run=app();
  assert.doesNotMatch(run("infrastructureKubernetesRulesHTML({kubernetes_rbac:false,kubernetes_exec:false,kubernetes_runtime:{namespace_entry:false,token_read:false,defense_evasion:false}})"),/ checked/);
  assert.doesNotMatch(run("infrastructureExposureRulesHTML({exposure_rules:{public_ip:false,open_port:false,missing_tls:false}})"),/ checked/);
  const html=run("infrastructureTrafficRulesHTML({traffic_rules:{beacon:{enabled:false,connections:11,window_seconds:900,min_interval_seconds:20,jitter_percent:9},volume:{enabled:false,min_mib:432}}})");
  assert.doesNotMatch(html,/ checked/);
  assert.match(html,/name="traffic_beacon_connections"[^>]*value="11"/);
  assert.match(html,/name="traffic_volume_min_mib"[^>]*value="432"/);
  assert.match(html,/name="traffic_present" value="1"/);
});

test('rule help opens locally without saving or invoking analysis',async()=>{
  const calls=[];
  const run=app(async(name)=>{calls.push(name);});
  run("showDialog=()=>{};var helpEvent={target:{closest:()=>({dataset:{action:'infra-rule-help',ruleGroup:'kubernetes'}})}};");
  await run('handleInfrastructureClick(helpEvent)');
  assert.equal(calls.length,0);
  assert.ok(run("$('#database-info-body').innerHTML").includes(run("t('infraRuntimeCoverage')")));
  assert.equal(run("infrastructureRuleHelpHTML('<script>')"),'');
});

test('invalid collapsed rule fields reveal their containing thresholds',()=>{
  const run=app();
  run("var ruleForm={};var outer={tagName:'DETAILS',open:false,parentElement:ruleForm};var inner={tagName:'DETAILS',open:false,parentElement:outer};var input={parentElement:inner};revealInfrastructureSetting({target:input,currentTarget:ruleForm});");
  assert.equal(run('inner.open'),true);
  assert.equal(run('outer.open'),true);
});

test('switch labels and values escape untrusted strings',()=>{
  const run=app();
  assert.doesNotMatch(run("infrastructureRuleToggle('\"<img src=x>','<script>x</script>',true)"),/<img|<script>/);
});

test('compact analysis settings preserve source values and selected lookback',()=>{
  const run=app();
  for(const language of ['en','ja']){
    run(`lang='${language}'`);
    const html=run("infrastructureAnalysisSettingsHTML({lookback_days:7,sources:['vpc_flow','firewall']})");
    assert.equal((html.match(/role="switch"/g)||[]).length,4);
    assert.equal((html.match(/ checked role=/g)||[]).length,2);
    assert.match(html,/name="sources" value="vpc_flow" checked/);
    assert.match(html,/name="sources" value="firewall" checked/);
    assert.doesNotMatch(html,/value="audit" checked|value="application" checked/);
    assert.match(html,/<option value="7" selected>/);
    assert.ok(!html.includes(run("t('infraNetworkSourceHint')")));
    assert.ok(run("infrastructureRuleHelpHTML('analysis')").includes(run("t('infraNetworkSourceHint')")));
  }
  assert.doesNotMatch(run("infrastructureAnalysisSettingsHTML({lookback_days:1,sources:[]})"),/ checked role=/);
});
