const {test}=require('node:test');
const assert=require('node:assert/strict');
const {app}=require('../helpers/ui-test-harness.cjs');

test('project context choices are localized, default new forms to Normal, and preserve legacy environments',()=>{
 const run=app();
 for(const language of ['en','ja']) {
  run(`lang='${language}'`);
  const fresh=run('projectContextFieldsHTML({})');
  assert.match(fresh,/<option value="normal" selected>/);
  assert.ok(fresh.includes(run("t('projectCriticality')")));
  assert.ok(fresh.includes(run("t('projectContext_production')")));
  const legacy=run("projectContextFieldsHTML({id:'old',environment:'東京 production'})");
  assert.match(legacy,/<option value="" selected>/);
  assert.match(legacy,/<option value="東京 production" selected>/);
  assert.ok(legacy.includes(run("t('riskNotSet')")));
 }
 assert.doesNotMatch(run("projectContextOptions('environment','\"<IMG SRC=x>')"),/<IMG|value=""<IMG/);
});

test('risk context leaves scores unchanged and never infers exposure from repositories, images or unrelated inventory',()=>{
 const run=app();
 run(`var project={criticality:'critical',environment:'production',repository:'https://github.com/example/public',
    public_inventory:{status:'complete',addresses:10}};
   var finding={rule:'deployment_vulnerability',severity:'HIGH',score:80,artifact:{digest:'sha256:abc'},
    priority:{version:'priority-2',rated:true,components:[{code:'source_severity',points:80}]}};
   var before=JSON.stringify({project,finding});`);
 for(const language of ['en','ja']) {
  run(`lang='${language}'`);
  const html=run('riskContextHTML(project,finding,true)');
  assert.ok(html.includes(run("t('projectContext_critical')")));
  assert.ok(html.includes(run("t('projectContext_production')")));
  assert.ok(html.includes(run("t('riskExposure_unknown')")));
  assert.ok(html.includes(run("t('riskFreshness_unknown')")));
  assert.ok(html.includes(run("t('riskContextHint')")));
 }
 assert.equal(run('JSON.stringify({project,finding})===before'),true);
});

test('risk context distinguishes firewall configuration from observed traffic and marks dated evidence',()=>{
 const run=app();
 run(`var finding={rule:'firewall',verification:{status:'confirmed',checked_at:'2020-01-01T00:00:00Z'}};`);
 assert.equal(run('riskExposure(finding,true)'),'firewall_confirmed');
 const html=run('riskContextHTML({},finding,true)');
 assert.ok(html.includes(run("t('riskFreshness_older')")));
 assert.ok(html.includes(run("t('riskLastVerified')")));
 run("finding.verification.status='unknown'");
 assert.equal(run('riskExposure(finding,true)'),'unknown');
 run("finding.verification.status='not_present'");
 assert.equal(run('riskExposure(finding,true)'),'not_present');
 for(const [source,reachability,expected] of [['firewall','firewall_allowed','firewall_observed'],['vpc_flow','tcp_handshake_reported','connection_observed'],['http_lb','http_response','request_observed']]) {
  run(`finding={rule:'public_port_exposure',last_seen:new Date().toISOString(),exposure_evidence:{source:'${source}',reachability:'${reachability}',peer_public:true}}`);
  assert.equal(run('riskExposure(finding,true)'),expected);
  assert.ok(run('riskContextHTML({},finding,true)').includes(run("t('riskFreshness_recent')")));
  assert.equal(run('riskExposure(finding,false)'),'unknown');
 }
});

test('software finding details show the selected project context and escape custom labels',()=>{
 const run=app();
 run(`showDialog=()=>{};getAdvice=()=>{};state={settings:{ai_provider:'public'},projects:[
  {id:'p',criticality:'high',environment:'<IMG SRC=x>',data_checked_at:new Date().toISOString(),findings:[
   {id:'advisory',asset_id:'a',severity:'HIGH',score:7.5,sources:['NVD'],match:'package'}]},
  {id:'other',criticality:'low',environment:'production',findings:[]} ]};
  showFinding('advisory','a','p');`);
 const html=run("$('#detail-body').innerHTML");
 assert.match(html,/class="risk-context"/);
 assert.match(html,/&lt;IMG SRC=x&gt;/);
 assert.doesNotMatch(html,/<IMG|>Production</);
 assert.equal(run('state.projects[0].findings[0].score'),7.5);
});

test('infrastructure finding details display business context without mutating priority',async()=>{
 const run=app();
 run(`showDialog=()=>{};infrastructureSelected='p';infrastructureState={projects:[{id:'p',criticality:'high',environment:'staging'}],
  findings:[{id:'f',rule:'firewall',score:80,severity:'HIGH',confidence:'medium',priority:{rated:true,version:'priority-2',components:[{code:'rule_base',points:80}]}}]};
  var before=JSON.stringify(infrastructureState.findings);
  var click={target:{closest:()=>({dataset:{action:'infra-finding',id:'f'}})}};`);
 await run('handleInfrastructureClick(click)');
 const html=run("$('#detail-body').innerHTML");
 assert.match(html,/class="risk-context"/);
 assert.match(html,/>Staging</);
 assert.equal(run('JSON.stringify(infrastructureState.findings)===before'),true);
});

test('software draft serialization includes explicit context without inventing it in smaller legacy forms',()=>{
 const run=app();
 run(`var form={querySelectorAll:()=>[],elements:{name:{value:'Example'},description:{value:''},local_path:{value:''},schedule:{value:'off'},scan_code:{checked:false},criticality:{value:'high'},environment:{value:'production'}},dataset:{}};
  var body=projectFormValues(form,true);`);
 assert.equal(run('body.criticality'),'high');assert.equal(run('body.environment'),'production');
 run("delete form.elements.criticality;delete form.elements.environment;body=projectFormValues(form,true)");
 assert.equal(run("Object.hasOwn(body,'criticality')"),false);
 assert.equal(run("Object.hasOwn(body,'environment')"),false);
});
