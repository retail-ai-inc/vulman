const {test}=require('node:test');
const assert=require('node:assert/strict');
const {app}=require('../helpers/ui-test-harness.cjs');

function report() {
 return {policy:'priority-3',profile:'vulnerability-preview-1',preview:true,evaluated_at:'2026-01-01T12:00:00Z',selected:0,revalidation:true,
  results:[{cve:'CVE-2026-0001',status:'provisional',lower:70,upper:85,epss:{probability:.12,model:'epss-model'},components:[
   {code:'severity',value:'HIGH',known:true,lower:30,upper:30,source:'NVD'},
   {code:'epss',value:'reported',known:true,lower:20,upper:20,as_of:'2026-01-01T00:00:00Z'},
   {code:'exposure',value:'unknown',known:false,lower:0,upper:15},
   {code:'criticality',value:'critical',known:true,lower:15,upper:15},
   {code:'environment',value:'production',known:true,lower:5,upper:5}]}]};
}

test('priority preview is explicit, scoped to CVE findings and localized without changing published-score sections',()=>{
 const run=app();
 for(const language of ['en','ja']) {
  run(`lang='${language}'`);
  const html=run("priorityPreviewPlaceholderHTML('software','project',{id:'GHSA-example',asset_id:'a',aliases:['CVE-2026-0001']})");
  assert.match(html,/data-action="priority-preview"/);
  assert.match(html,/data-preview-project="project"/);
  assert.match(html,/data-preview-asset="a"/);
  assert.ok(html.includes(run("t('priorityPreviewIntro')")));
  assert.doesNotMatch(html,/<details open/);
 }
 assert.equal(run("priorityPreviewPlaceholderHTML('software','p',{id:'not-a-CVE'})"),'');
 assert.doesNotMatch(run("priorityPreviewPlaceholderHTML('software','\"<IMG>',{id:'CVE-2026-0001'})"),/<IMG/);
});

test('preview renders ranges, zero, unknown inputs and revalidation distinctly in English and Japanese',()=>{
 const run=app();run(`var result=${JSON.stringify(report())}`);
 for(const language of ['en','ja']) {
  run(`lang='${language}'`);
  const html=run('priorityPreviewHTML(result)');
  assert.match(html,/70–85 \/ 100/);assert.match(html,/>12%/);assert.match(html,/>0–15/);
  assert.ok(html.includes(run("t('riskUnknown')")));
  assert.ok(html.includes(run("t('priorityPreviewRevalidate')")));
  assert.ok(html.includes(run("t('priorityPreviewPolicyHint')")));
  assert.ok(html.includes(run("t('priorityPreviewEvidenceHint')")));
  run('result.results[0].epss.probability=0;result.results[0].components[1].lower=0;result.results[0].components[1].upper=0;result.results[0].lower=50;result.results[0].upper=65');
  assert.match(run('priorityPreviewHTML(result)'),/>0%/);
  run('result.results[0].epss.probability=.12;result.results[0].components[1].lower=20;result.results[0].components[1].upper=20;result.results[0].lower=70;result.results[0].upper=85');
 }
 run("result.results[0].status='review';delete result.results[0].lower;delete result.results[0].upper");
 assert.ok(run('priorityPreviewHTML(result)').includes(run("t('priorityPreviewReview')")));
 run("result.results[0].components[0].source='<SCRIPT>x</SCRIPT>';result.results[0].epss.model='<IMG>'");
 assert.doesNotMatch(run('priorityPreviewHTML(result)'),/<SCRIPT|<IMG/);
});

test('preview uses only saved finding identifiers and updates its own panel without replacing workspace or score fields',async()=>{
 const calls=[];const response=report();
 const run=app(async(...args)=>{calls.push(args);return response;});
 run(`state={data_directory:'/workspace',projects:[{id:'p',findings:[{id:'CVE-2026-0001',score:7.5,cvss:[{score:7.5}]}]}]};
  var before=JSON.stringify(state);$('#detail-dialog').open=true;
  var panel={querySelector:selector=>document.querySelector(selector),innerHTML:'before',isConnected:true};
  var previewButton={disabled:false,closest:()=>panel,dataset:{previewKind:'software',previewProject:'p',previewFinding:'CVE-2026-0001',previewAsset:'a'}};
  var renders=0;render=()=>renders++;`);
 await run('calculatePriorityPreview(previewButton)');
 assert.deepEqual(JSON.parse(JSON.stringify(calls)),[['main.Desktop.PreviewPriority','software','p','CVE-2026-0001','a']]);
 assert.match(run('panel.innerHTML'),/70–85/);
 assert.equal(run('JSON.stringify(state)===before'),true);
 assert.equal(run('renders'),0);
});

test('late preview responses cannot cross workspaces or closed dialogs, and duplicate clicks cannot cancel completion',async()=>{
 for(const change of ["state.data_directory='/other'","$('#detail-dialog').open=false",'panel.isConnected=false']) {
  let resolve;const run=app(()=>new Promise(done=>{resolve=done;}));
  run(`state={data_directory:'/workspace'};$('#detail-dialog').open=true;var panel={querySelector:selector=>document.querySelector(selector),innerHTML:'current',isConnected:true};
   var previewButton={disabled:false,closest:()=>panel,dataset:{previewKind:'software',previewProject:'p',previewFinding:'CVE-2026-0001'}};`);
  const pending=run('calculatePriorityPreview(previewButton)');
  await run('calculatePriorityPreview(previewButton)');
  run(change);resolve(report());await pending;
  assert.equal(run('panel.innerHTML'),'current');
 }
 let resolve;const run=app(()=>new Promise(done=>{resolve=done;}));
 run(`state={data_directory:'/workspace'};$('#detail-dialog').open=true;var panel={querySelector:selector=>document.querySelector(selector),innerHTML:'current',isConnected:true};
  var previewButton={disabled:false,closest:()=>panel,dataset:{previewKind:'software',previewProject:'p',previewFinding:'CVE-2026-0001'}};`);
 const pending=run('calculatePriorityPreview(previewButton)');await run('calculatePriorityPreview(previewButton)');
 resolve(report());await pending;
 assert.match(run('panel.innerHTML'),/70–85/);
});

test('failed preview requests stay localized and escaped and leave retry available',async()=>{
 const run=app(async()=>{throw new Error('<IMG SRC=x>');});
 run(`state={data_directory:'/workspace'};$('#detail-dialog').open=true;var panel={querySelector:selector=>document.querySelector(selector),isConnected:true};
  var previewButton={disabled:false,closest:()=>panel,dataset:{previewKind:'software',previewProject:'p',previewFinding:'CVE-2026-0001'}};`);
 await run('calculatePriorityPreview(previewButton)');
 const html=run("$('[data-preview-status]',panel).innerHTML");
 assert.match(html,/role="alert"/);assert.match(html,/&lt;IMG/);assert.doesNotMatch(html,/<IMG/);
 assert.equal(run('previewButton.disabled'),false);
});

test('exposure linking clearly labels user-confirmed associations and escapes scoped evidence in both languages',()=>{
 const run=app();const data=report();data.target_binding='target-hash';data.exposure_links=[{cve:'CVE-2026-0001',project:'infra',project_name:'<IMG project>',resource:'<SCRIPT resource>',status:'linked',level:'connection',observed_at:'2026-01-01T12:00:00Z'}];
 run(`var exposureReport=${JSON.stringify(data)}`);
 for(const language of ['en','ja']) {
  run(`lang='${language}'`);
  const html=run("priorityExposureEditorHTML(exposureReport,{previewKind:'software',previewProject:'p',previewFinding:'CVE-2026-0001',previewAsset:'a'})");
  assert.ok(html.includes(run("t('priorityExposureHint')")));
  assert.notEqual(run("t('priorityExposureHint')"),'priorityExposureHint');
  assert.match(html,/data-preview-binding="target-hash"/);
  assert.match(html,/data-action="priority-exposure-remove"/);
  assert.match(html,/&lt;IMG project&gt;/);
  assert.doesNotMatch(html,/<IMG|<SCRIPT/);
 }
});

test('exposure removal sends only scoped identifiers and preserves the default workspace state',async()=>{
 const calls=[];const response=report();const run=app(async(...args)=>{calls.push(args);return response;});
 run(`state={data_directory:'/workspace',projects:[{id:'p',score:7.5}]};var unchangedState=JSON.stringify(state);$('#detail-dialog').open=true;
  var exposurePanel={querySelector:selector=>document.querySelector(selector),innerHTML:'before',isConnected:true};
  var removeExposureButton={disabled:false,closest:()=>exposurePanel,dataset:{previewKind:'software',previewProject:'p',previewFinding:'CVE-2026-0001',previewAsset:'a',previewBinding:'target-hash',linkCve:'CVE-2026-0001'}};`);
 await run('changePriorityExposure(removeExposureButton,true)');
 assert.deepEqual(JSON.parse(JSON.stringify(calls)),[['main.Desktop.LinkPriorityExposure','software','p','CVE-2026-0001','a','target-hash',{cve:'CVE-2026-0001'},false]]);
 assert.equal(run('JSON.stringify(state)===unchangedState'),true);
 assert.match(run('exposurePanel.innerHTML'),/70–85/);
});

test('late exposure changes cannot update another workspace or a closed finding dialog',async()=>{
 let resolve;const run=app(()=>new Promise(done=>{resolve=done;}));
 run(`state={data_directory:'/workspace'};$('#detail-dialog').open=true;
 var exposurePanel={querySelector:selector=>document.querySelector(selector),innerHTML:'keep',isConnected:true};
 var removeExposureButton={disabled:false,closest:()=>exposurePanel,dataset:{previewKind:'deployment_image',previewProject:'p',previewFinding:'f',linkCve:'CVE-2026-0001'}};`);
 const pending=run('changePriorityExposure(removeExposureButton,true)');run("state.data_directory='/different'");resolve(report());await pending;
 assert.equal(run('exposurePanel.innerHTML'),'keep');
 assert.equal(run('removeExposureButton.disabled'),false);
});
