const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');
const {unexpectedHTMLTag, adviceFixture} = require('../helpers/fixtures.cjs');

test('selecting an AI provider without a key shows a setup warning and makes no AI request', async () => {
  const requests=[];
  const run=adviceFixture(async (...args)=>{requests.push(args);return {provider:'public',text:'Public guidance remains available.'};});
  await run("getAdvice('public')");
  const guidance=run("$('#advice-result').innerHTML");
  for(const provider of ['openai','claude']) {
    run(`$('#detail-dialog').listeners.change({target:{id:'advice-provider',value:'${provider}'}})`);
    assert.equal(run("$('#advice-setup-warning').hidden"),false);
    assert.match(run("$('#advice-setup-warning').innerHTML"),/No API key is configured/);
    assert.match(run("$('#advice-setup-warning').innerHTML"),new RegExp(`data-provider="${provider}" data-setup-field="key"`));
    await run(`getAdvice('${provider}')`);
    assert.equal(run("$('#advice-result').innerHTML"),guidance);
  }
  assert.deepEqual(JSON.parse(JSON.stringify(requests)),[['main.Desktop.Advice','p',{finding_id:'CVE-2024-0001',asset_id:'component',provider:'public'}]]);
  run("$('#detail-dialog').listeners.change({target:{id:'advice-provider',value:'public'}})");
  assert.equal(run("$('#advice-setup-warning').hidden"),true);
});

test('missing-key warnings survive public guidance arriving after the provider selection', async () => {
  let finish;
  const run=adviceFixture(()=>new Promise(resolve=>{finish=resolve;}));
  const pending=run("getAdvice('public')");
  await run("getAdvice('openai')");
  finish({provider:'public',text:'Use the upstream advisory.'});
  await pending;
  assert.match(run("$('#advice-result').innerHTML"),/Use the upstream advisory/);
  assert.match(run("$('#advice-setup-warning').innerHTML"),/OpenAI/);
  assert.equal(run("$('#advice-setup-warning').hidden"),false);
  assert.equal(run(`$('[data-action="advice"]').disabled`),false);
});

test('effective environment or stored keys allow AI advice without exposing saved credentials', async () => {
  const requests=[];
  const run=adviceFixture(async (...args)=>{requests.push(args);return {provider:args[2].provider,text:'Verified remediation plan.'};});
  for(const provider of ['openai','claude']) {
    run(`state.token_status.${provider}=true;state.saved_token_status.${provider}=false`);
    await run(`getAdvice('${provider}')`);
    assert.equal(run("$('#advice-setup-warning').hidden"),true);
    assert.match(run("$('#advice-result').innerHTML"),/Verified remediation plan/);
  }
  assert.deepEqual(requests.map(args=>args[2].provider),['openai','claude']);
});

test('missing model IDs have a separate warning and Configuration target for each provider', async () => {
  let requests=0;
  const run=adviceFixture(()=>{requests++;});
  for(const provider of ['openai','claude']) {
    run(`state.token_status.${provider}=true;state.settings.${provider}_model='  '`);
    await run(`getAdvice('${provider}')`);
    assert.match(run("$('#advice-setup-warning').innerHTML"),/No model ID is configured/);
    assert.match(run("$('#advice-setup-warning').innerHTML"),new RegExp(`data-provider="${provider}" data-setup-field="model"`));
  }
  assert.equal(requests,0);
});

test('AI setup shortcuts close the detail dialog and focus the matching key or model field', () => {
  const run=adviceFixture();
  run(`var closed=0,focused='',scrolled='';$('#detail-dialog').close=()=>closed++;render=()=>{}`);
  for(const provider of ['openai','claude']) for(const field of ['key','model']) {
    const selector=`#settings-form input[name="${field==='key'?'token_'+provider:provider+'_model'}"]`;
    run(`
      $('${selector}').scrollIntoView=()=>{scrolled='${provider}/${field}'};
      $('${selector}').focus=()=>{focused='${provider}/${field}'};
      configureAdviceProvider('${provider}','${field}');
      location.hash='#'+location.hash;
      renderNavigation();
    `);
    assert.equal(run('location.hash'),`#settings/${provider}${field==='model'?'/model':''}`);
    assert.equal(run('focused'),`${provider}/${field}`);
    assert.equal(run('scrolled'),`${provider}/${field}`);
  }
  assert.equal(run('closed'),4);
  assert.equal(run("configureAdviceProvider('unknown','key')"),false);
  assert.equal(run('closed'),4);
});

test('backend configuration fallback warnings appear before public guidance with a setup action', async () => {
  let response;
  const run=adviceFixture(async ()=>response);
  run('state.token_status.openai=true');
  for(const [code,field] of [['advice_missing_api_key','key'],['advice_missing_model','model']]) {
    response={provider:'public',text:'Fallback advisory text.',warning_message:{code,params:{arg0:'OpenAI'}}};
    await run("getAdvice('openai')");
    const html=run("$('#advice-result').innerHTML");
    assert.ok(html.indexOf('role="alert"')<html.indexOf('Fallback advisory text.'));
    assert.match(html,new RegExp(`data-provider="openai" data-setup-field="${field}"`));
    assert.match(html,/Configuration/);
  }
  run("lang='ja'");
  await run("getAdvice('openai')");
  assert.match(run("$('#advice-result').innerHTML"),/モデルIDが未設定/);
});

test('late advice responses, errors and closed dialogs cannot overwrite a newer request', async () => {
  const pending=[];
  const run=adviceFixture(()=>new Promise((resolve,reject)=>pending.push({resolve,reject})));
  run('state.token_status={openai:true,claude:true}');
  const first=run("getAdvice('openai')"),second=run("getAdvice('claude')");
  pending[1].resolve({provider:'claude',text:'Current advice'});
  await second;
  pending[0].resolve({provider:'openai',text:'Old advice'});
  await first;
  assert.match(run("$('#advice-result').innerHTML"),/Current advice/);
  assert.doesNotMatch(run("$('#advice-result').innerHTML"),/Old advice/);
  const third=run("getAdvice('openai')"),fourth=run("getAdvice('claude')");
  pending[3].resolve({provider:'claude',text:'New advice'});
  await fourth;
  pending[2].reject(new Error('Old failure'));
  await third;
  assert.match(run("$('#advice-result').innerHTML"),/New advice/);
  const fifth=run("getAdvice('openai')");
  run("$('#detail-dialog').listeners.close()");
  const closedHTML=run("$('#advice-result').innerHTML");
  pending[4].resolve({provider:'openai',text:'Closed dialog response'});
  await fifth;
  assert.equal(run("$('#advice-result').innerHTML"),closedHTML);
});

test('AI setup messages support Japanese and escape provider and service response text', async () => {
  const run=adviceFixture(async ()=>({provider:'public',text:'<SCRIPT>untrusted advice</SCRIPT>',warning_message:{code:'advice_missing_api_key',params:{arg0:'<IMG SRC="data:,test">'}}}));
  run("lang='ja';updateAdviceSetupWarning('claude')");
  assert.match(run("$('#advice-setup-warning').innerHTML"),/Claude/);
  assert.match(run("$('#advice-setup-warning').innerHTML"),/APIキー/);
  run('state.token_status.openai=true');
  await run("getAdvice('openai')");
  const html=run("$('#advice-result').innerHTML");
  assert.doesNotMatch(html,unexpectedHTMLTag);
  assert.match(html,/&lt;SCRIPT&gt;/);
  assert.match(html,/&lt;IMG/);
});
