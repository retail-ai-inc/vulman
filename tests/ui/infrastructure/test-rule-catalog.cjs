const {test}=require('node:test');
const assert=require('node:assert/strict');
const {app}=require('../helpers/ui-test-harness.cjs');
const {catalog,seedCatalog}=require('../helpers/ui-rule-catalog-fixture.cjs');

test('rule catalog search and categories use localized guidance and hide historical versions by default',()=>{
  const run=app();seedCatalog(run);
  for(const language of ['en','ja']) {
    run(`lang='${language}'`);
    const html=run('infrastructureCatalogResultsHTML()');
    assert.equal((html.match(/class="infra-catalog-rule"/g)||[]).length,catalog.rules.filter(r=>r.current).length);
    assert.doesNotMatch(html,/<details[^>]+\sopen/);
    for(const label of ['infraRuleEvidence','infraRuleRationale','infraRuleRemediation','infraRuleTests']) assert.ok(html.includes(run(`t('${label}')`)));
    assert.equal((run("infrastructureCatalogResultsHTML('','anomaly')").match(/class="infra-catalog-rule"/g)||[]).length,1);
    const search=run("t('infraRuleRemediation_secret')");
    assert.equal((run(`infrastructureCatalogResultsHTML(${JSON.stringify(search)})`).match(/class="infra-catalog-rule"/g)||[]).length,1);
    assert.equal((run("infrastructureCatalogResultsHTML('port_scan','',true)").match(/class="infra-catalog-rule"/g)||[]).length,2);
    assert.ok(run("infrastructureCatalogResultsHTML('does-not-exist')").includes(run("t('infraRuleCatalogEmpty')")));
  }
});

test('finding guidance resolves the recorded version and never substitutes current evidence for unknown history',()=>{
  const run=app();seedCatalog(run);
  for(const language of ['en','ja']) {
    run(`lang='${language}'`);
    const old=run("infrastructureRuleGuidanceHTML({rule:'port_scan',rule_version:1})");
    assert.ok(old.includes(run("t('infraRuleEvidence_port_scan_v1')")));
    assert.ok(!old.includes(run("t('infraRuleEvidence_port_scan')")));
    const current=run("infrastructureRuleGuidanceHTML({rule:'port_scan',rule_version:3})");
    assert.ok(current.includes(run("t('infraRuleEvidence_port_scan')")));
    const unknown=run("infrastructureRuleGuidanceHTML({rule:'port_scan',rule_version:99})");
    assert.ok(unknown.includes(run("t('infraRuleUnknown')")));
    assert.ok(!unknown.includes(run("t('infraRuleEvidence_port_scan')")));
  }
});

test('category filtering separates anomalies from attempts and composes with severity, verification, and search',()=>{
  const run=app();seedCatalog(run);
  run(`infrastructureState.findings=[
    {id:'a',rule:'authentication_failures',rule_version:1,category:'suspicious_activity',severity:'HIGH',resource:'auth-resource'},
    {id:'b',rule:'egress_volume_anomaly',rule_version:3,category:'suspicious_activity',severity:'HIGH',resource:'volume-resource'},
    {id:'c',rule:'public_iam',rule_version:1,severity:'HIGH',resource:'secret-resource',verification:{status:'confirmed'}},
    {id:'d',rule:'unknown_rule',rule_version:9,category:'unknown_category',severity:'LOW',resource:'old-resource'}
  ];infrastructureFilter={search:'',severity:'',verification:'',category:'anomaly'};`);
  assert.match(run('infrastructureResultsHTML()'),/volume-resource/);
  assert.doesNotMatch(run('infrastructureResultsHTML()'),/auth-resource|secret-resource|old-resource/);
  run("infrastructureFilter.category='attack_attempt'");
  assert.match(run('infrastructureResultsHTML()'),/auth-resource/);
  assert.doesNotMatch(run('infrastructureResultsHTML()'),/volume-resource/);
  run("infrastructureFilter={category:'misconfiguration',search:'secret-resource',severity:'HIGH',verification:'confirmed'}");
  assert.match(run('infrastructureResultsHTML()'),/secret-resource/);
  run("infrastructureFilter.severity='LOW'");
  assert.doesNotMatch(run('infrastructureResultsHTML()'),/secret-resource/);
  run("infrastructureFilter={category:'other',search:'',severity:'',verification:''}");
  assert.match(run('infrastructureResultsHTML()'),/old-resource/);
  assert.equal(run("infrastructureState.findings[0].category"),'suspicious_activity');
});

test('catalog opens locally and filter changes reset pagination without changing findings',async()=>{
  const calls=[];const run=app(async name=>{calls.push(name);});seedCatalog(run);
  run("showDialog=()=>{};state={data_directory:'workspace'};infrastructureWorkspace='workspace';infrastructureLoaded=true;infrastructureSelected='p';infrastructureState.projects=[{id:'p',name:'Test',cloud_project:'example-project'}];location.hash='#infrastructure/p';renderInfrastructure();infrastructurePage=8;");
  assert.match(run("$('#main').innerHTML"),/id="infra-category-filter"/);
  run("$('#infra-category-filter').listeners.change({target:{value:'anomaly'}})");
  assert.equal(run('infrastructurePage'),1);
  assert.equal(run('infrastructureFilter.category'),'anomaly');
  await run("handleInfrastructureClick({target:{closest:()=>({dataset:{action:'infra-rule-catalog'}})}})");
  assert.equal(calls.length,0);
  assert.match(run("$('#database-info-body').innerHTML"),/id="infra-catalog-search"/);
  run("$('#infra-catalog-search').value='port_scan';$('#infra-catalog-category').value='';$('#infra-catalog-historical').checked=true;$('#infra-catalog-search').listeners.input()");
  assert.equal((run("$('#infra-catalog-results').innerHTML").match(/class="infra-catalog-rule"/g)||[]).length,2);
});

test('catalog and guidance escape untrusted metadata, rule IDs, and test references',()=>{
  const run=app();seedCatalog(run);
  run(`infrastructureState.rule_catalog.rules.push({id:'<img src=x>',version:'<script>',current:true,category:'<img>',severity:'<script>',evidence_key:'<script>',rationale_key:'<img>',remediation_key:'<script>',tests:['<img src=x>']})`);
  assert.doesNotMatch(run('infrastructureCatalogResultsHTML()'),/<img|<script>/);
  assert.doesNotMatch(run("infrastructureRuleGuidanceHTML({rule:'<script>',rule_version:'<img>'})"),/<img|<script>/);
});
