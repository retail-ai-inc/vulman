const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app} = require('../helpers/ui-test-harness.cjs');
const {seedCatalog} = require('../helpers/ui-rule-catalog-fixture.cjs');

test('Kubernetes RBAC controls and historical evidence are localized and escaped', () => {
  const run=app(async()=>({draft_id:'draft-a',mode:''}));
  for(const language of ['en','ja']) {
    run(`lang='${language}';state={data_directory:'/workspace'};location.hash='#infrastructure/new';renderInfrastructureEditor();`);
    assert.match(run("$('#main').innerHTML"),/name="kubernetes_rbac" checked/);
    const html=run("infrastructureKubernetesEvidenceHTML({operation:'update',kind:'RoleBinding',scope:'namespace',classes:['cluster_admin_binding'],self_binding:true,names_restricted:true})");
    assert.ok(html.includes(run("t('infraRBACHistorical')")));
    assert.ok(html.includes(run("t('infraRBACScope_namespace')")));
    assert.ok(html.includes(run("t('infraRBACSelf')")));
    const unsafe=run("infrastructureKubernetesEvidenceHTML({operation:'<script>x</script>',kind:'<img src=x>',scope:'<img>',classes:['<script>']})");
    assert.doesNotMatch(unsafe,/<script>|<img/);
  }
});

test('TCP handshake prefetch shows compact localized progress without private checkpoints', () => {
  const run=app();
  for (const language of ['en','ja']) {
    run(`lang='${language}';var sample={tcp_prefetch:{status:'running',records:250,proofs:120},tcp_prefetch_token:'PRIVATE_TOKEN'};`);
    const html=run('infrastructureTCPPrefetchHTML(sample)');
    assert.ok(html.includes(run("t('infraTCPPrefetch')")));
    assert.ok(html.includes(run("t('infraTCPPrefetch_running')")));
    assert.match(html,/250/);
    assert.match(html,/120/);
    assert.doesNotMatch(html,/PRIVATE_TOKEN|tcp_prefetch_token/);
    run("sample.tcp_prefetch.status='limited';sample.tcp_prefetch.reason='byte_limit';sample.tcp_prefetch.cache_at_capacity=true;");
    assert.ok(run('infrastructureTCPPrefetchHTML(sample)').includes(run("t('infraTCPPrefetchReason_byte_limit')")));
    assert.ok(run('infrastructureTCPPrefetchHTML(sample)').includes(run("t('infraTCPPrefetchCacheLimit')")));
    assert.equal(run('infrastructureTCPPrefetchHTML({verification_only:true,tcp_prefetch:sample.tcp_prefetch})'),'');
    assert.equal(run('infrastructureTCPPrefetchHTML({rules:"infra-7"})'),'');
    assert.doesNotMatch(run("infrastructureTCPPrefetchHTML({tcp_prefetch:{status:'<img src=x>',failure:'<script>unsafe</script>'}})"),/<img|<script>/);
  }
});

test('network sources and configurable distinct-port thresholds appear in both languages', () => {
  const run=app(async()=>({draft_id:'draft-a',mode:''}));
  for (const language of ['en','ja']) {
    run(`lang='${language}';state={data_directory:'/workspace'};location.hash='#infrastructure/new';renderInfrastructureEditor();`);
    const html=run("$('#main').innerHTML");
    assert.match(html,/name="sources" value="vpc_flow"/);
    assert.match(html,/name="sources" value="firewall"/);
    assert.match(html,/name="window_port_scan_threshold" value="20" min="2" max="1000"/);
    assert.match(html,/name="window_port_scan_window_seconds" value="60" min="1" max="3600"/);
  }
  run("lang='en'");
  assert.match(run("t('infraNetworkSourceHint')"),/only reads existing logs/);
  assert.match(run("t('infraPortScanCoverage')"),/No active probes are sent/);
});

test('port-scan details show distinct-port evidence, bounded priority and anonymized network groups', async () => {
  const run=app();
  seedCatalog(run);
  run(`showDialog=()=>{};infrastructureState.findings=[{id:'scan',rule:'port_scan',rule_version:3,severity:'HIGH',score:70,confidence:'medium',occurrences:1,resource:'group-key',
    priority:{rated:true,version:'priority-2',components:[{code:'rule_base',points:70}]},
    threshold:{metric:'distinct_destination_ports',count:20,limit:20,seconds:60,from:'2026-11-24T00:00:00Z',to:'2026-11-24T00:01:00Z'},
    network_evidence:{source:'firewall',protocol:'tcp',direction:'ingress',disposition:'denied',source_fingerprint:'a'.repeat(64),destination_fingerprint:'b'.repeat(64)}}];
    var event={target:{closest:()=>({dataset:{action:'infra-finding',id:'scan'}})}};`);
  await run('handleInfrastructureClick(event)');
  const html=run("$('#detail-body').innerHTML");
  assert.match(html,/Possible port scan/);
  assert.match(html,/20 distinct destination ports observed within 60 seconds/);
  assert.match(html,/70 \/ 100/);
  assert.match(html,/Firewall Rules Logging/);
  assert.match(html,/Denied by logged rule/);
  assert.match(html,/aaaaaaaaaaaaaaaa/);
  assert.doesNotMatch(html,/a{17}|Activity observed in audit logs|Current configuration<\/h3>/);
  assert.match(html,/return traffic|Return traffic/);
  run("lang='ja'");
  await run('handleInfrastructureClick(event)');
  assert.match(run("$('#detail-body').innerHTML"),/20 種類の宛先ポート/);
  assert.match(run("$('#detail-body').innerHTML"),/ポートの開放を証明しません/);
});

test('network evidence escapes untrusted classifications and coverage gaps stay visible', () => {
  const run=app();
  const unsafe=run("infrastructureNetworkEvidenceHTML({source:'<SCRIPT>bad</SCRIPT>',protocol:'<IMG SRC=x>',direction:'<SCRIPT>x</SCRIPT>',disposition:'<IMG SRC=x>',source_fingerprint:'<SCRIPT>address',destination_fingerprint:'<IMG SRC=x>'})");
  assert.doesNotMatch(unsafe,/<SCRIPT>|<IMG/);
  assert.match(unsafe,/&lt;SCRIPT&gt;/);
  const html=run("infrastructureWindowProgressHTML({rules:'infra-5',status:'complete',network_parsed:0,network_skipped:3})");
  assert.match(html,/Network records parsed: 0 · skipped: 3/);
  assert.match(html,/No supported network records were parsed/);
  assert.match(html,/excluded from port-scan detection/);
  assert.doesNotMatch(run("infrastructureWindowProgressHTML({rules:'infra-4',network_parsed:0})"),/Network records/);
  assert.doesNotMatch(run("infrastructureWindowProgressHTML({rules:'infra-5',status:'complete',network_requested:false,network_parsed:0})"),/No supported network records|Network records parsed/);
});

test('recovered firewall directions show provenance and coverage in both languages', () => {
  const run=app();
  for (const language of ['en','ja']) {
    run(`lang='${language}'`);
    const detail=run("infrastructureNetworkEvidenceHTML({source:'firewall',protocol:'tcp',direction:'ingress',disposition:'allowed',direction_source:'firewall_rule'})");
    assert.ok(detail.includes(run("t('infraFirewallDirectionEvidence')")));
    const progress=run("infrastructureWindowProgressHTML({rules:'infra-5',status:'complete',network_parsed:100,network_skipped:0,network_direction_recovered:100})");
    assert.ok(progress.includes(run("t('infraFirewallDirectionRecovered').replace('{count}',100)")));
    assert.doesNotMatch(run("infrastructureNetworkEvidenceHTML({source:'firewall',protocol:'tcp',direction:'ingress',disposition:'allowed'})"),language==='en' ? /Direction was recovered/ : /通信方向を補完しました/);
  }
});

test('infrastructure editor and workflows omit the retired source in both languages', () => {
  const run=app(async()=>({draft_id:'draft-a',mode:''}));
  for(const language of ['en','ja']) {
    run(`lang='${language}';state={data_directory:'/workspace'};location.hash='#infrastructure/new';renderInfrastructureEditor();`);
    assert.doesNotMatch(run("$('#main').innerHTML"),/Security Command Center|SCC|scc_|infra-scc/);
    run("var project={id:'p',revision:1,max_mib:4,max_events:1000,finding_count:0,run:{status:'complete',phase:'done',processed:10,bytes:50,revision:1}};");
    const html=run('infrastructureRunHTML(project)');
    assert.doesNotMatch(html,/SCC|infra-scc|Security Command Center/);
    assert.match(html,/data-action="infra-start"/);
    assert.match(html,/data-action="infra-verify"/);
    const help=run('cloudSetupHelpHTML()');
    assert.doesNotMatch(help,/SCC|Security Command Center|securitycenter/);
  }
});

test('project save payloads contain only supported analysis settings', () => {
  const run=app();
  run(`globalThis.FormData=class {get(name){return {name:'Production',cloud_project:'example-project',lookback_days:'7',max_events:'1000',max_mib:'4',max_minutes:'1'}[name] || null;}getAll(){return ['audit'];}};var data=infrastructureFormInput({dataset:{revision:'2'}});`);
  assert.equal(run('data.revision'),2);
  assert.equal(run('data.cloud_project'),'example-project');
  assert.doesNotMatch(run('JSON.stringify(data)'),/scc/);
});

test('IAM grant details show historical evidence and a transparent self-grant priority in both languages', async () => {
  const run=app();
  seedCatalog(run);
  run(`
    showDialog=()=>{};
    infrastructureState.findings=[{id:'grant',rule:'iam_privilege_escalation',rule_version:1,category:'suspicious_activity',severity:'HIGH',score:90,confidence:'high',occurrences:1,resource:'keyed-resource',
      audit_evidence:{source:'binding_delta',role_classes:['policy_admin','service_account_impersonation'],self_grant:true,conditional:true},
      priority:{rated:true,version:'priority-1',components:[{code:'rule_base',points:80},{code:'self_grant',points:10}]}}];
    var event={target:{closest:()=>({dataset:{action:'infra-finding',id:'grant'}})}};
  `);
  await run('handleInfrastructureClick(event)');
  const html=run("$('#detail-body').innerHTML");
  assert.match(html,/High-risk IAM role granted/);
  assert.match(html,/authoritative ADD binding delta/);
  assert.match(html,/IAM policy administration/);
  assert.match(html,/Service-account impersonation/);
  assert.match(html,/directly matches a privileged binding/);
  assert.match(html,/not evaluated whether that condition permits access/);
  assert.match(html,/90 \/ 100/);
  assert.match(html,/\+80/);
  assert.match(html,/\+10/);
  assert.match(html,/change may be authorized/);
  assert.doesNotMatch(html,/whether a detected secret is valid|Current configuration<\/h3>/);
  run("lang='ja'");
  await run('handleInfrastructureClick(event)');
  assert.match(run("$('#detail-body').innerHTML"),/高リスク IAM ロールの付与/);
  assert.match(run("$('#detail-body').innerHTML"),/呼び出し元が自身に直接ロールを付与/);
});

test('Policy Denied evidence explains blocked requests, dry runs and overlapping rules', () => {
  const run=app();
  const html=run("infrastructureVerificationHTML({rule:'policy_denials',threshold:{count:5,limit:5,seconds:60},audit_evidence:{source:'policy_log',policy_kind:'vpc_service_controls'}},true)");
  assert.match(html,/Policy Denied audit-log category/);
  assert.match(html,/dry-run checks were excluded/);
  assert.match(html,/VPC Service Controls/);
  assert.match(html,/does not confirm malicious intent/);
  const hints=run("t('infraRuleHint_policy_denials')");
  assert.match(hints,/without status code 7/);
  assert.match(hints,/can overlap/);
  run("lang='ja'");
  assert.match(run("infrastructureAuditEvidenceHTML({source:'policy_log',policy_kind:'organization_policy'})"),/組織ポリシー/);
});

test('audit evidence is escaped and missing IAM delta coverage stays visible', () => {
  const run=app();
  const html=run("infrastructureAuditEvidenceHTML({source:'<SCRIPT>bad</SCRIPT>',policy_kind:'<IMG SRC=bad>',role_classes:['<SCRIPT>role</SCRIPT>']})");
  assert.doesNotMatch(html,/<SCRIPT>|<IMG/);
  assert.match(html,/&lt;SCRIPT&gt;/);
  const progress=run("infrastructureWindowProgressHTML({rules:'infra-4',iam_changes_evaluated:3,iam_changes_skipped:2,threshold_evaluated:5})");
  assert.match(progress,/IAM policy changes evaluated: 3 · skipped: 2/);
  assert.match(progress,/lacked usable binding deltas/);
  assert.match(progress,/No new-grant conclusion was made/);
});

test('compact window-rule settings show defaults, bounds, saved values and Japanese labels', () => {
  const run=app();
  const html=run('infrastructureWindowRulesHTML({})');
  assert.match(html,/Windowed rules/);
  assert.equal((html.match(/data-window-rule=/g)||[]).length,4);
  assert.equal((html.match(/type="number"/g)||[]).length,8);
  assert.match(html,/name="window_authentication_failures_threshold" value="10" min="1" max="1000"/);
  assert.match(html,/name="window_authorization_denials_threshold" value="20"/);
  assert.match(html,/name="window_policy_denials_threshold" value="5"/);
  assert.match(html,/name="window_authentication_failures_window_seconds" value="60" min="1" max="3600"/);
  assert.match(run("infrastructureRuleHelpHTML('window')"),/interrupted run cannot resume after saving edits/);
  run("var project={window_rules:{authentication_failures:{enabled:false,threshold:31,window_seconds:900},authorization_denials:{enabled:true,threshold:2,window_seconds:5}}}");
  const saved=run('infrastructureWindowRulesHTML(project)');
  assert.equal((saved.match(/disabled/g)||[]).length,2);
  assert.match(saved,/value="31"/);
  assert.match(saved,/value="900"/);
  run("lang='ja'");
  assert.match(run('infrastructureWindowRulesHTML(project)'),/時間ウィンドウのルール/);
  assert.match(run('infrastructureWindowRulesHTML(project)'),/ウィンドウ（秒）/);
  assert.match(run("infrastructureRuleHelpHTML('window')"),/中断中の分析を再開できません/);
  assert.match(run("infrastructureWindowProgressHTML({rules:'infra-3',threshold_evaluated:3})"),/3/);
});

test('window-rule form extraction retains disabled custom values and independent enable switches', () => {
  const run=app();
  run(`
    var values={window_rules_present:'1',window_policy_denials_enabled:'on',window_authorization_denials_enabled:'on',window_authorization_denials_threshold:'2',window_authorization_denials_window_seconds:'5'};
    globalThis.FormData=class {get(name){return values[name]??null;}getAll(){return ['audit'];}};
    var form={dataset:{revision:'3'},elements:{namedItem(name){return {value:{window_authentication_failures_threshold:'31',window_authentication_failures_window_seconds:'900'}[name]};}}};
    var extracted=infrastructureFormInput(form);
  `);
  assert.deepEqual(JSON.parse(run('JSON.stringify(extracted.window_rules)')),{
    authentication_failures:{enabled:false,threshold:31,window_seconds:900},
    authorization_denials:{enabled:true,threshold:2,window_seconds:5},
    policy_denials:{enabled:true,threshold:5,window_seconds:60},
    port_scan:{enabled:false,threshold:20,window_seconds:60},
  });
  run('values.window_authentication_failures_enabled="on"');
  assert.equal(run('infrastructureFormInput(form).window_rules.authentication_failures.enabled'),true);
  assert.equal(run('infrastructureFormInput(form).window_rules.authentication_failures.threshold'),31);
});

test('each window-rule toggle changes only its own numeric controls', () => {
  const run=app();
  run(`
    var rules=[true,false].map(checked=>({toggle:{checked,addEventListener(type,callback){this.changed=callback;}},fields:[{disabled:false},{disabled:false}],querySelector(){return this.toggle;},querySelectorAll(){return this.fields;}}));
    bindInfrastructureWindowRules({querySelectorAll(){return rules;}});
    rules[0].toggle.checked=false;rules[0].toggle.changed();
  `);
  assert.equal(run('rules[0].fields.every(field=>field.disabled)'),true);
  assert.equal(run('rules[1].fields.every(field=>!field.disabled)'),true);
  run('rules[0].toggle.checked=true;rules[0].toggle.changed()');
  assert.equal(run('rules[0].fields.every(field=>!field.disabled)'),true);
});

test('infrastructure priority details explain components and threshold signals in both languages', async () => {
  const run=app();
  seedCatalog(run);
  run(`
    showDialog=()=>{};
    var finding={id:'window',rule:'authentication_failures',rule_version:1,category:'suspicious_activity',severity:'HIGH',score:70,confidence:'medium',resource:'keyed-group',occurrences:2,
      priority:{version:'priority-1',rated:true,components:[{code:'rule_base',points:70}]},
      threshold:{count:10,limit:10,seconds:60,from:'2026-11-24T00:00:00Z',to:'2026-11-24T00:01:00Z'}};
    infrastructureState.findings=[finding];
    var control={dataset:{action:'infra-finding',id:'window'}};var event={target:{closest:()=>control}};
  `);
  await run('handleInfrastructureClick(event)');
  const html=run("$('#detail-body').innerHTML");
  assert.match(html,/Potential attack attempts/);
  assert.match(html,/Why this priority/);
  assert.match(html,/priority-1/);
  assert.match(html,/Rule base priority/);
  assert.match(html,/At least 10 matching events in 60 seconds/);
  assert.match(html,/Threshold bursts/);
  assert.match(html,/Expired credentials and application retries/);
  assert.doesNotMatch(html,/whether a detected secret is valid/);
  assert.match(html,/Activity observed in audit logs/);
  run("lang='ja'");
  await run('handleInfrastructureClick(event)');
  assert.match(run("$('#detail-body').innerHTML"),/この優先度の理由/);
  assert.match(run("$('#detail-body').innerHTML"),/少なくとも 10 件/);
});

test('unrated imported severity never appears as a zero risk score', () => {
  const run=app();
  run("var finding={id:'unrated',rule:'deployment_vulnerability',severity:'UNKNOWN',score:0,confidence:'high',resource:'keyed',priority:{version:'priority-1',rated:false}};infrastructureState.findings=[finding]");
  const html=run('infrastructureResultsHTML()');
  assert.match(html,/Unrated/);
  assert.doesNotMatch(html,/0 \/ 100/);
  assert.match(run('infrastructurePriorityHTML(finding)'),/does not mean the finding is safe/);
  run("lang='ja'");
  assert.match(run('infrastructureResultsHTML()'),/未評価/);
});

test('priority metadata and threshold evidence are escaped and window coverage is explicit', () => {
  const run=app();
  run(`var finding={rule:'secret',severity:'HIGH',score:80,priority:{rated:true,version:'<SCRIPT>bad</SCRIPT>',components:[{code:'<IMG SRC=bad>',points:'<SCRIPT>bad</SCRIPT>'}]},threshold:{count:'<IMG SRC=bad>',seconds:60,limit:10}};`);
  const html=run('infrastructurePriorityHTML(finding)');
  assert.doesNotMatch(html,/<SCRIPT>|<IMG/);
  assert.match(html,/&lt;SCRIPT&gt;/);
  assert.match(run("infrastructureWindowProgressHTML({rules:'infra-2',threshold_evaluated:25,threshold_skipped:3})"),/evaluated: 25 · skipped: 3/);
  assert.match(run("infrastructureWindowProgressHTML({rules:'infra-2',threshold_skipped:3})"),/lacked grouping metadata/);
  assert.equal(run("infrastructureWindowProgressHTML({rules:'gcp-1'})"),'');
});

test('provider-owned image gaps explain access and never claim a vulnerability match', async () => {
  const run=app();
  run(`
    showDialog=()=>{};
    infrastructureState.images=[{id:'provider-image',digest:'sha256:abc',status:'unknown',reason:'provider_metadata_unavailable',findings:0}];
    var control={dataset:{action:'infra-image',id:'provider-image'}};
    var event={target:{closest:()=>control}};
  `);
  await run('handleInfrastructureClick(event)');
  const html=run("$('#detail-body').innerHTML");
  assert.match(html,/Google-managed GKE image/);
  assert.match(html,/publishing project controls access/);
  assert.match(html,/https:\/\/docs.cloud.google.com\/kubernetes-engine\/security-bulletins/);
  assert.doesNotMatch(html,/Artifact Analysis reported this vulnerability/);
  run("lang='ja'");
  await run('handleInfrastructureClick(event)');
  assert.match(run("$('#detail-body').innerHTML"),/公開元プロジェクト/);
  assert.match(run("$('#detail-body').innerHTML"),/証明するものではありません/);
});

test('deployment image coverage distinguishes zero findings from missing scan evidence and paginates', () => {
  const run = app();
  run(`
    state={settings:{language:'en'}};
    infrastructureState.images = Array.from({length:150},(_,index)=>({id:String(index),resource:'resource-'+index,digest:'sha256:'+index,status:index%2?'complete':'unknown',reason:index%2?'':'scan_unavailable',findings:0}));
  `);
  const html = run('infrastructureImagesHTML()');
  assert.equal((html.match(/data-action="infra-image"/g) || []).length,100);
  assert.match(html,/Zero is not a clean result/);
  assert.match(html,/Scan results retrieved/);
  assert.match(html,/Unable to verify/);
  assert.match(html,/data-action="infra-image-next"/);
  run('infrastructureImagePage=2');
  assert.equal((run('infrastructureImagesHTML()').match(/data-action="infra-image"/g) || []).length,50);
});

test('artifact findings expose advisory, fixed version and exact digest with safe localized details', () => {
  const run = app();
  run(`
    state={settings:{language:'en'}};
    var finding={id:'f',rule:'deployment_vulnerability',severity:'HIGH',confidence:'high',score:80,resource:'redacted',occurrences:1,artifact:{image_id:'i',digest:'sha256:abc',advisory:'CVE-2026-12345',package:'<SCRIPT>package</SCRIPT>',version:'1.0',fixed_version:'1.1'}};
    infrastructureState.findings=[finding];
    infrastructureFilter={search:'CVE-2026-12345',severity:'',verification:'digest_matched'};
  `);
  const html = run('infrastructureResultsHTML()');
  assert.match(html,/CVE-2026-12345/);
  assert.match(html,/Exact digest matched/);
  assert.match(html,/High confidence/);
  assert.match(html,/&lt;SCRIPT&gt;package/);
  assert.doesNotMatch(html,/<SCRIPT>/);
  const detail = run('infrastructureVerificationHTML(finding,true)');
  assert.match(detail,/historical deployment evidence/);
  assert.match(detail,/Fixed version reported/);
  run("lang='ja'");
  assert.match(run('infrastructureVerificationHTML(finding,true)'),/ダイジェスト完全一致/);
});

test('artifact page progress and coverage are separate from firewall and IAM verification', () => {
  const run = app();
  const html = run("infrastructureArtifactProgressHTML({phase:'artifacts',images_total:2,images_processed:1,images_unknown:1,artifact_requests:3})");
  assert.match(html,/1 \/ 2/);
  assert.match(html,/Images with incomplete verification: 1/);
  assert.equal(run('infrastructureArtifactProgressHTML({verification_only:true,images_total:2})'),'');
});

test('workflow-only polling retains image coverage with finding snapshots', async () => {
  const run = app(async()=>({version:'next',projects:[{id:'p',run:{status:'running',phase:'artifacts',images_total:1,images_processed:0},max_events:100,max_mib:64}]}));
  run(`state={data_directory:'/fixture'};infrastructureWorkspace='/fixture';infrastructureSelected='p';infrastructureLoaded=true;location.hash='#infrastructure/p';const images=[{id:'retained'}];infrastructureState={projects:[],findings:[],images,version:'old'};`);
  await run('pollInfrastructure()');
  assert.equal(run('infrastructureState.images===images'),true);
});

test('infrastructure registration uses a full page with bounded GCP settings and external credentials', () => {
  const run = app();
  run(`
    state = {projects:[], settings:{language:'en'}};
    $('#infra-project-form').dataset = {projectId:'different'};
    renderInfrastructureEditor();
  `);
  const html = run("$('#main').innerHTML");
  assert.match(html, /id="infra-project-form"/);
  for (const days of [1,3,7,30]) assert.match(html, new RegExp(`<option value="${days}"`));
  for (const field of ['cloud_project','max_events','max_mib','max_minutes']) assert.match(html, new RegExp(`name="${field}"`));
  assert.match(html, /data-cloud-field="mode"/);
  assert.match(html, /Add GCP project/);
  assert.doesNotMatch(html,/infra-configure-gcp|cloud-save|settings\/gcp/);
  assert.doesNotMatch(html, /gcloud auth application-default login/);
  assert.match(html, /Raw log payloads and detected secret values are never stored/);
  assert.doesNotMatch(html, /<dialog|name="(?:token|private_key|api_key)"/);
  run("location.hash='#infrastructure';renderNav()");
  assert.match(run("$('#nav').innerHTML"), /href="#infrastructure"/);
});

test('infrastructure lists and finding rows escape cloud-facing and user-facing text', () => {
  const run = app();
  run(`
    state = {projects:[], settings:{language:'en'}};
    infrastructureLoaded = true;
    location.hash = '#infrastructure';
    infrastructureState.projects = [{id:'p',name:'<SCRIPT>project</SCRIPT>',cloud_project:'example-project',severity_counts:{CRITICAL:2,HIGH:1}}];
    renderInfrastructure();
  `);
  assert.match(run("$('#main').innerHTML"), /&lt;SCRIPT&gt;project/);
  assert.doesNotMatch(run("$('#main').innerHTML"), /<SCRIPT>/);
  run(`infrastructureState.findings = [{id:'f',rule:'secret',severity:'HIGH',score:80,confidence:'medium',resource:'<IMG SRC=bad>',occurrences:1,last_seen:'2026-11-22T00:00:00Z'}]`);
  const html = run('infrastructureResultsHTML()');
  assert.match(html, /&lt;IMG SRC=bad&gt;/);
  assert.doesNotMatch(html, /<IMG/);
});

test('infrastructure findings are filtered and paginated without creating an unbounded table', () => {
  const run = app();
  run(`
    infrastructureState.findings = Array.from({length:350},(_,index)=>({id:String(index),rule:'secret',severity:index%2?'HIGH':'CRITICAL',score:80,confidence:'medium',resource:'resource-'+index,occurrences:1}));
  `);
  assert.equal((run('infrastructureResultsHTML()').match(/data-action="infra-finding"/g) || []).length,100);
  run("infrastructureFilter={search:'resource-349',severity:'HIGH'}");
  assert.equal((run('infrastructureResultsHTML()').match(/data-action="infra-finding"/g) || []).length,1);
  run("infrastructureFilter.severity='CRITICAL'");
  assert.match(run('infrastructureResultsHTML()'), /No matching findings/);
});

test('infrastructure workflow-only polling retains finding snapshots and the rendered results', async () => {
  const run = app(async () => ({version:'next',projects:[{id:'p',run:{status:'running',processed:12},max_events:10000,max_mib:64,severity_counts:{HIGH:1},finding_count:1}]}));
  run(`
    state={projects:[],settings:{language:'en'},data_directory:'/fixture'};
    infrastructureWorkspace='/fixture';infrastructureSelected='p';infrastructureLoaded=true;
    location.hash='#infrastructure/p';
    const retainedFindings=[{id:'existing'}];
    infrastructureState={projects:[],findings:retainedFindings,version:'old'};
    $('#infra-results').innerHTML='retained result table';
  `);
  await run('pollInfrastructure()');
  assert.equal(run('infrastructureState.findings === retainedFindings'),true);
  assert.equal(run("$('#infra-results').innerHTML"),'retained result table');
});

test('late infrastructure responses cannot populate a different page or workspace', async () => {
  let resolve;
  const run = app(() => new Promise(done => {resolve=done;}));
  run("state={data_directory:'/first'};location.hash='#infrastructure';var pendingInfrastructure=pollInfrastructure(true)");
  run("state={data_directory:'/second'};location.hash='#overview'");
  resolve({version:'old-workspace',projects:[{id:'private-project'}],findings:[]});
  await run('pendingInfrastructure');
  assert.equal(run('infrastructureState.projects.length'),0);
  assert.equal(run('infrastructureLoaded'),false);
});

test('infrastructure scoring, coverage, and controls distinguish interrupted and bounded results', () => {
  const run = app();
  run(`var project={id:'p',revision:1,needs_assessment:true,max_events:100,max_mib:1,finding_count:0,run:{status:'interrupted',revision:1,processed:5,bytes:100}}`);
  assert.match(run('infrastructureRunHTML(project)'), /data-action="infra-resume"/);
  run("project.run.status='partial';project.run.reason='event_limit'");
  const html = run('infrastructureRunHTML(project)');
  assert.match(html, /Partial coverage/);
  assert.match(html, /not scan completion/);
  assert.doesNotMatch(html, /data-action="infra-resume"/);
  run("lang='ja'");
  assert.match(run('infrastructureRunHTML(project)'), /部分的な分析/);
});

test('configuration verification distinguishes current results from historical log evidence', () => {
  const run=app();
  run(`var finding={rule:'firewall',verification:{status:'unknown',reason:'permission_denied',checked_at:'2026-11-23T00:00:00Z',last_success_status:'confirmed',last_success_at:'2026-11-22T00:00:00Z'}}`);
  const html=run('infrastructureVerificationHTML(finding,true)');
  assert.match(html,/Unable to verify/);
  assert.match(html,/Previous successful check \(historical\)/);
  assert.match(html,/compute\.firewalls\.get/);
  assert.match(html,/Effective network reachability/);
  run("finding.verification.status='not_present';finding.verification.reason='rule_not_matching'");
  assert.match(run('infrastructureVerificationHTML(finding,true)'),/Not present in checked configuration/);
  assert.doesNotMatch(run('infrastructureVerificationHTML(finding,true)'),/project is secure|resolved/i);
  run("finding.rule='secret'");
  assert.match(run('infrastructureVerificationHTML(finding)'),/Log evidence only/);
});

test('verification state filters never classify unchecked findings as confirmed', () => {
  const run=app();
  run(`
    infrastructureState.findings=[
      {id:'one',rule:'firewall',severity:'HIGH',score:85,confidence:'medium',resource:'a',occurrences:1,verification:{status:'confirmed'}},
      {id:'two',rule:'public_iam',severity:'CRITICAL',score:95,confidence:'medium',resource:'b',occurrences:1,verification:{status:'unknown'}},
      {id:'three',rule:'firewall',severity:'HIGH',score:85,confidence:'medium',resource:'c',occurrences:1}
    ];
    infrastructureFilter={search:'',severity:'',verification:'confirmed'};
  `);
  const html=run('infrastructureResultsHTML()');
  assert.equal((html.match(/data-action="infra-finding"/g)||[]).length,1);
  assert.match(html,/data-id="one"/);
  run("infrastructureFilter.verification='not_checked'");
  assert.match(run('infrastructureResultsHTML()'),/data-id="three"/);
});

test('verification-only workflow has its own progress and resume controls', () => {
  const run=app();
  run(`var p={id:'p',revision:1,max_events:10000,max_mib:64,finding_count:2,run:{status:'running',phase:'verification',verification_only:true,verification_total:2,verification_processed:1,verification_confirmed:1,revision:1,bytes:128}}`);
  const html=run('infrastructureRunHTML(p)');
  assert.match(html,/Verifying current configuration/);
  assert.match(html,/Configuration checks: 1 \/ 2/);
  assert.doesNotMatch(html,/Events analyzed|Event budget used/);
  run("p.run.status='interrupted';p.run.reason='verification_limit'");
  assert.match(run('infrastructureRunHTML(p)'),/data-action="infra-resume"/);
  assert.match(run('infrastructureRunHTML(p)'),/without downloading logs again/);
});

test('explicit configuration verification uses the separate native operation', async () => {
  const calls=[];
  const run=app(async(...args)=>{calls.push(args);});
  run(`pollInfrastructure=async()=>{};var control={dataset:{action:'infra-verify',id:'p'},disabled:false};var event={target:{closest:()=>control}}`);
  await run('handleInfrastructureClick(event)');
  assert.deepEqual(calls,[['main.Desktop.VerifyInfrastructureProject','p']]);
  assert.equal(run('control.disabled'),false);
});

test('verification details escape unrecognized messages and support Japanese', () => {
  const run=app();
  run(`var finding={rule:'firewall',verification:{status:'unknown',reason:'<SCRIPT>unsafe</SCRIPT>',checked_at:'2026-11-23T00:00:00Z'}}`);
  assert.doesNotMatch(run('infrastructureVerificationHTML(finding,true)'),/<SCRIPT>/);
  run("lang='ja';finding.verification.reason='permission_denied'");
  assert.match(run('infrastructureVerificationHTML(finding,true)'),/確認できません/);
  assert.match(run('infrastructureVerificationHTML(finding,true)'),/resourcemanager\.projects\.getIamPolicy/);
});

test('overview separates historical severity totals from current configuration confirmations', () => {
  const run=app();
  run(`state={};infrastructureState.projects=[{severity_counts:{CRITICAL:5,HIGH:4},confirmed_severity_counts:{CRITICAL:1,HIGH:0}}];infrastructureLoaded=true`);
  const html=run('infrastructureWidgetHTML()');
  assert.match(html,/Critical: 5/);
  assert.match(html,/High: 4/);
  assert.match(html,/Confirmed at last successful checks: Critical 1 · High 0/);
});

test('request/reply coverage and provenance are visible without relabeling old runs', () => {
  const run=app();
  for(const language of ['en','ja']) {
    run(`lang='${language}'`);
    const html=run("infrastructureWindowProgressHTML({rules:'infra-6',status:'complete',network_parsed:30,network_requests:10,network_replies:15,network_unknown:5})");
    assert.ok(html.includes(run("t('infraNetworkRolesProgress').replace('{requests}',10).replace('{replies}',15).replace('{unknown}',5)")));
    assert.ok(html.includes(run("t('infraNetworkRoleCoverage')")));
    const old=run("infrastructureWindowProgressHTML({rules:'infra-5',network_parsed:30})");
    assert.ok(!old.includes(run("t('infraNetworkRoleCoverage')")));
    const detail=run("infrastructureNetworkEvidenceHTML({source:'vpc_flow',protocol:'tcp',direction:'ingress',disposition:'observed',role:'request',role_source:'tcp_connection'})");
    assert.ok(detail.includes(run("t('infraNetworkRoleSource_tcp_connection')")));
  }
  const unsafe=run("infrastructureNetworkEvidenceHTML({role:'<SCRIPT>bad</SCRIPT>',role_source:'<IMG SRC=x>'})");
  assert.doesNotMatch(unsafe,/<SCRIPT>|<IMG/);
});

test('new network policy explains unresolved and conflicting evidence without relabeling old runs', () => {
  const run=app();
  for(const language of ['en','ja']) {
    run(`lang='${language}'`);
    const html=run("infrastructureWindowProgressHTML({rules:'infra-7',status:'complete',network_parsed:10,network_requests:3,network_replies:2,network_unknown:5,network_unresolved:4,network_conflicting:1})");
    assert.ok(html.includes(run("t('infraNetworkUnknownReasons').replace('{unresolved}',4).replace('{conflicting}',1)")));
    const old=run("infrastructureWindowProgressHTML({rules:'infra-6',network_parsed:10,network_unknown:5})");
    assert.ok(!old.includes(run("t('infraNetworkUnknownReasons').replace('{unresolved}',0).replace('{conflicting}',0)")));
  }
});

test('timestamp-group progress and bounded grouping gaps are localized for the new policy', () => {
  const run=app();
  for (const language of ['en','ja']) {
    run(`lang='${language}'`);
    const html=run("infrastructureWindowProgressHTML({rules:'infra-8',status:'running',network_parsed:12,network_requests:3,network_replies:2,network_unknown:4,network_pending:3,network_grouping_skipped:2})");
    assert.ok(html.includes(run("t('infraNetworkPending').replace('{count}',3)")));
    assert.ok(html.includes(run("t('infraNetworkGroupingSkipped').replace('{count}',2)")));
    assert.ok(html.includes(run("t('infraNetworkUnknownReasons').replace('{unresolved}',0).replace('{conflicting}',0)")));
    const complete=run("infrastructureWindowProgressHTML({rules:'infra-8',status:'complete',network_parsed:12,network_unknown:4,network_pending:0,network_grouping_skipped:0})");
    assert.ok(!complete.includes(run("t('infraNetworkPending').replace('{count}',0)")));
    const legacy=run("infrastructureWindowProgressHTML({rules:'infra-7',status:'complete',network_parsed:12,network_unknown:4})");
    assert.ok(!legacy.includes(run("t('infraNetworkPending').replace('{count}',0)")));
  }
});


test('pod-exec settings, outcomes and zero coverage are localized without raw log content', () => {
  const run=app(async()=>({draft_id:'draft-a',mode:''}));
  for(const language of ['en','ja']) {
    run(`lang='${language}';state={data_directory:'/workspace'};location.hash='#infrastructure/new';renderInfrastructureEditor();`);
    assert.match(run("$('#main').innerHTML"),/name="kubernetes_exec" checked/);
    run(`globalThis.FormData=class {get(name){return {exec_present:'1',kubernetes_exec:'on'}[name] || null;}getAll(){return ['audit'];}};`);
    assert.equal(run("infrastructureFormInput({dataset:{}}).kubernetes_exec"),true);
    run(`globalThis.FormData=class {get(name){return name==='exec_present'?'1':null;}getAll(){return ['audit'];}};`);
    assert.equal(run("infrastructureFormInput({dataset:{}}).kubernetes_exec"),false);

    for (const outcome of ['authorized_request','denied_request','failed_request','unknown']) {
      const html=run(`infrastructureVerificationHTML({rule:'kubernetes_exec',exec_evidence:{operation:'create',outcome:'${outcome}'}},true)`);
      assert.ok(html.includes(run("t('infraExecOutcome_" + outcome + "')")));
      assert.ok(html.includes(run("t('infraExecHistorical')")));
    }
    assert.ok(run("infrastructureExecProgressHTML({rules:'infra-10'})").includes(run("t('infraExecProgress').replace('{checked}',0).replace('{skipped}',0)")));
    assert.equal(run("infrastructureExecProgressHTML({rules:'infra-9'})"),'');
    assert.equal(run("infrastructureExecProgressHTML({rules:'infra-10',kubernetes_exec:false})"),'');
    assert.doesNotMatch(run("infrastructureExecEvidenceHTML({operation:'<img>',outcome:'<script>'})"),/<img>|<script>/);
  }
});


test('runtime audit rules have compact localized toggles, private evidence and coverage counts', () => {
  const run=app(async()=>({draft_id:'draft-a',mode:''}));
  for (const language of ['en','ja']) {
    run(`lang='${language}';state={data_directory:'/workspace'};location.hash='#infrastructure/new';renderInfrastructureEditor();`);
    const editor=run("$('#main').innerHTML");
    for (const id of ['namespace_entry','token_read','defense_evasion']) {
      assert.match(editor,new RegExp('name="runtime_' + id + '" checked'));
      assert.ok(editor.includes(run("t('infraRule_kubernetes_runtime_" + id + "')")));
    }
    assert.doesNotMatch(run("infrastructureRuntimeRulesHTML({kubernetes_runtime:{namespace_entry:false,token_read:false,defense_evasion:false}})"),/ checked/);
    run(`globalThis.FormData=class {get(name){return {runtime_present:'1',runtime_token_read:'on'}[name]||null;}getAll(){return ['audit'];}};`);
    assert.equal(run('infrastructureFormInput({dataset:{}}).kubernetes_runtime.token_read'),true);
    assert.equal(run('infrastructureFormInput({dataset:{}}).kubernetes_runtime.namespace_entry'),false);
    for (const signal of ['pid1_namespace_entry','service_account_token_read','selinux_disable','audit_disable']) {
      const html=run(`infrastructureVerificationHTML({rule:'kubernetes_runtime_defense_evasion',runtime_evidence:{signal:'${signal}',source:'exec_request',operation:'create'}},true)`);
      assert.ok(html.includes(run("t('infraRuntimeSignal_" + signal + "')")));
      assert.ok(html.includes(run("t('infraRuntimeHistorical')")));
    }
    assert.ok(run("infrastructureRuntimeProgressHTML({rules:'infra-11'})").includes(run("t('infraRuntimeProgress').replace('{checked}',0).replace('{skipped}',0)")));
    assert.equal(run("infrastructureRuntimeProgressHTML({rules:'infra-10'})"),'');
    assert.equal(run("infrastructureRuntimeProgressHTML({rules:'infra-11',kubernetes_runtime:{namespace_entry:false,token_read:false,defense_evasion:false}})"),'');
    assert.doesNotMatch(run("infrastructureRuntimeEvidenceHTML({signal:'<script>',source:'<img>',operation:'<svg>'})"),/<script>|<img>|<svg>/);
  }
});


test('exposure rules have localized independent settings, conservative evidence and coverage', () => {
  const run=app(async()=>({draft_id:'draft-a',mode:''}));
  for (const language of ['en','ja']) {
    run(`lang='${language}';state={data_directory:'/workspace'};location.hash='#infrastructure/new';renderInfrastructureEditor();`);
    const editor=run("$('#main').innerHTML");
    for (const id of ['public_ip','open_port','missing_tls']) {
      assert.match(editor,new RegExp('name="exposure_' + id + '" checked'));
      assert.ok(editor.includes(run("t('infraExposureRule_" + id + "')")));
    }
    run(`globalThis.FormData=class {get(name){return {exposure_present:'1',exposure_missing_tls:'on'}[name]||null;}getAll(){return ['application'];}};`);
    assert.equal(run('infrastructureFormInput({dataset:{}}).exposure_rules.missing_tls'),true);
    assert.equal(run('infrastructureFormInput({dataset:{}}).exposure_rules.open_port'),false);
    const html=run("infrastructureVerificationHTML({rule:'public_port_exposure',exposure_evidence:{source:'firewall',protocol:'tcp',reachability:'firewall_allowed',service:'ssh',endpoint_public:false,tls:'unknown'}},true)");
    for(const key of ['infraExposureEvidence','infraExposureHistorical','infraExposureReach_firewall_allowed','infraExposureTLS_unknown']) assert.ok(html.includes(run("t('" + key + "')")));
    assert.doesNotMatch(run("infrastructureExposureEvidenceHTML({source:'<script>',protocol:'<svg>',service:'<img>',reachability:'<script>',tls:'<img>'})"),/<script>|<svg>|<img>/);
    assert.ok(run("infrastructureExposureProgressHTML({rules:'infra-12'})").includes(run("t('infraExposureProgress').replace('{checked}',0).replace('{skipped}',0).replace('{tls}',0)")));
    assert.equal(run("infrastructureExposureProgressHTML({rules:'infra-11'})"),'');
    assert.equal(run("infrastructureExposureProgressHTML({rules:'infra-12',exposure_rules:{public_ip:false,open_port:false,missing_tls:false}})"),'');
  }
});


test('traffic anomaly rules expose localized thresholds, private evidence and warm-up coverage', () => {
  const run=app(async()=>({draft_id:'draft-a',mode:''}));
  for (const language of ['en','ja']) {
    run(`lang='${language}';state={data_directory:'/workspace'};location.hash='#infrastructure/new';renderInfrastructureEditor();`);
    const editor=run("$('#main').innerHTML");
    for (const id of ['beacon','volume']) assert.match(editor,new RegExp('name="traffic_' + id + '_enabled" checked'));
    assert.match(editor,/name="traffic_beacon_connections"[^>]*value="6"/);
    assert.match(editor,/name="traffic_volume_baseline_windows"[^>]*value="3"/);
    run(`globalThis.FormData=class {get(name){return {traffic_present:'1',traffic_volume_enabled:'on',traffic_volume_min_mib:'8',traffic_beacon_jitter_percent:'0'}[name]??null;}getAll(){return ['vpc_flow'];}};`);
    assert.equal(run('infrastructureFormInput({dataset:{}}).traffic_rules.volume.enabled'),true);
    assert.equal(run('infrastructureFormInput({dataset:{}}).traffic_rules.beacon.enabled'),false);
    assert.equal(run('infrastructureFormInput({dataset:{}}).traffic_rules.beacon.jitter_percent'),0);
    assert.equal(run('infrastructureFormInput({dataset:{}}).traffic_rules.volume.min_mib'),8);
    for (const sample of ["{kind:'periodic_outbound',samples:6,seconds:600,median_millis:30000,jitter_percent:20}","{kind:'egress_volume',samples:8,seconds:300,sampled_bytes:8388608,baseline_bytes:1048576,baseline_windows:3,multiplier:4}"]) {
      const html=run('infrastructureTrafficEvidenceHTML(' + sample + ')');
      assert.ok(html.includes(run("t('infraTrafficHistorical')")));
    }
    const progress=run("infrastructureTrafficProgressHTML({rules:'infra-13',traffic_warmup:3,traffic_limited:1})");
    assert.ok(progress.includes(run("t('infraTrafficStateProgress').replace('{warmup}',3).replace('{late}',0).replace('{limited}',1)")));
    assert.equal(run("infrastructureTrafficProgressHTML({rules:'infra-12'})"),'');
    const delayed=run("infrastructureTrafficProgressHTML({rules:'infra-14',traffic_volume_windows:7,traffic_volume_comparisons:4,traffic_delayed:32})");
    assert.ok(delayed.includes(run("t('infraTrafficVolumeProgress').replace('{windows}',7).replace('{comparisons}',4).replace('{delayed}',32)")));
    const bounded=run("infrastructureTrafficProgressHTML({rules:'infra-15',traffic_bounded:24,traffic_connection_only:3})");
    assert.ok(bounded.includes(run("t('infraTrafficBoundsProgress').replace('{bounded}',24).replace('{connections}',3)")));
    const measured=run("infrastructureTrafficProgressHTML({rules:'infra-16',beacon_evaluated:12,beacon_comparisons:7,beacon_peak:6,beacon_pending:2,beacon_excluded:1})");
    assert.ok(measured.includes(run("t('infraBeaconMeasurementProgress').replace('{evaluated}',12).replace('{comparisons}',7).replace('{peak}',6).replace('{pending}',2).replace('{excluded}',1)")));
    const measuredEvidence=run("infrastructureTrafficEvidenceHTML({kind:'periodic_outbound',samples:6,seconds:600,median_millis:30000,jitter_percent:20,measurement_time:true})");
    assert.ok(measuredEvidence.includes(run("t('infraBeaconMeasurementEvidence').replace('{count}',6).replace('{seconds}',600).replace('{interval}','30.000').replace('{jitter}',20)")));
    const boundEvidence=run("infrastructureTrafficEvidenceHTML({kind:'egress_volume',samples:8,seconds:300,sampled_bytes:12582912,sampled_bytes_upper:16777216,baseline_bytes:2097152,baseline_windows:3,multiplier:4,conservative_bounds:true})");
    assert.ok(boundEvidence.includes(run("t('infraVolumeBoundsEvidence').replace('{seconds}',300).replace('{mib}','12.00').replace('{upper}','16.00').replace('{windows}',3).replace('{baseline}','2.00').replace('{multiplier}',4)")));
    assert.ok(!progress.includes(run("t('infraTrafficVolumeProgress').split(':')[0]")));
    assert.equal(run("infrastructureTrafficProgressHTML({rules:'infra-13',traffic_rules:{beacon:{enabled:false},volume:{enabled:false}}})"),'');
    assert.doesNotMatch(run("infrastructureTrafficEvidenceHTML({kind:'periodic_outbound',samples:'<script>',seconds:'<img>',median_millis:1,jitter_percent:'<svg>'})"),/<script>|<img>|<svg>/);
  }
});
