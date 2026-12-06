const {test}=require('node:test');
const assert=require('node:assert/strict');
const {app}=require('../helpers/ui-test-harness.cjs');

test('CVSS details distinguish reported zero, missing numeric score, source versions and timestamp scopes',()=>{
 const run=app();
 run(`var assessments=[{provider:'NVD',source:'vendor',source_type:'Primary',advisory:'CVE-2026-0001',version:'3.1',vector:'CVSS:3.1/AV:N',score:0,score_type:'base',published:'2026-01-01T00:00:00Z',modified:'2026-01-02T00:00:00Z'},
 {provider:'OSV',source:'CNA',version:'4.0',vector:'CVSS:4.0/AV:N'},
 {provider:'Artifact Analysis',source:'goog-vulnz',version:'3.x',score:7.5,timestamp_scope:'occurrence',published:'2026-01-03T00:00:00Z',metrics:{attackVector:'ATTACK_VECTOR_NETWORK'}}];`);
 for(const language of ['en','ja']) {
  run(`lang='${language}'`);
  const html=run('cvssProvenanceHTML(assessments)');
  assert.equal((html.match(/class="cvss-assessment"/g)||[]).length,3);
  for(const key of ['cvssUnavailable','cvssBaseScore','cvssPublishedOccurrence','cvssPublishedAdvisory','cvssProvenanceHint']) assert.ok(html.includes(run(`t('${key}')`)));
  assert.match(html,/<dd>0<\/dd>/);
  assert.match(html,/3\.x/);
  assert.match(html,/2026-01-03T00:00:00.000Z/);
  assert.doesNotMatch(html,/<details[^>]*\sopen/);
 }
});

test('legacy CVSS values stay explicitly unattributed and incomplete metadata is escaped',()=>{
 const run=app();
 for(const language of ['en','ja']) {
  run(`lang='${language}'`);
  const legacy=run('cvssProvenanceHTML(undefined,9.8)');
  assert.ok(legacy.includes(run("t('cvssLegacyHint')")));
  assert.match(legacy,/9\.8/);
  assert.doesNotMatch(legacy,/class="cvss-assessment"/);
  assert.ok(run('cvssProvenanceHTML([])').includes(run("t('cvssNoProvenance')")));
 }
 const unsafe=run(`cvssProvenanceHTML([null,{provider:'<script>',source:'<img src=x>',version:'" onclick=bad',vector:'<img>',source_type:'<script>',published:'<script>',metrics:{'<img>':'<script>'}}])`);
 assert.doesNotMatch(unsafe,/<img|<script|onclick="/);
});

test('software detail shows source CVSS metadata without relabeling its legacy aggregate score',()=>{
 const run=app();
 run(`showDialog=()=>{};getAdvice=()=>{};state={settings:{ai_provider:'public'},projects:[{id:'p',name:'Example',findings:[{id:'CVE-2026-0001',asset_id:'a',sources:['NVD','CVE'],severity:'HIGH',score:9.8,cvss:[{provider:'NVD',source:'vendor',score:7.5,version:'3.1'}]}]}]};showFinding('CVE-2026-0001','a','p')`);
 const html=run("$('#detail-body').innerHTML");
 assert.match(html,/Published CVSS assessments/);
 assert.match(html,/vendor/);
 assert.match(html,/7\.5/);
 assert.doesNotMatch(html,/CVSS 9\.8/);
});

test('deployment CVSS metadata stays separate from the infrastructure priority score',async()=>{
 const run=app();
 run(`showDialog=()=>{};infrastructureState.findings=[{id:'image',rule:'deployment_vulnerability',rule_version:1,severity:'HIGH',confidence:'high',score:80,priority:{rated:true},artifact:{advisory:'CVE-2026-0001'},cvss:[{provider:'Artifact Analysis',score:9.8,version:'3.x'}]}];var click={target:{closest:()=>({dataset:{action:'infra-finding',id:'image'}})}};`);
 await run('handleInfrastructureClick(click)');
 const html=run("$('#detail-body').innerHTML");
 assert.match(html,/80 \/ 100/);
 assert.match(html,/9\.8/);
 assert.doesNotMatch(html,/Legacy score: 80/);
 run('infrastructureState.findings[0].cvss=undefined');
 await run('handleInfrastructureClick(click)');
 assert.ok(run("$('#detail-body').innerHTML").includes(run("t('cvssNoProvenance')")));
 assert.doesNotMatch(run("$('#detail-body').innerHTML"),/Legacy score: 80/);
});
