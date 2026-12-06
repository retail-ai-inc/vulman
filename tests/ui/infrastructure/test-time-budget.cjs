const {test}=require('node:test');
const assert=require('node:assert/strict');
const {app}=require('../helpers/ui-test-harness.cjs');

test('time-limited infrastructure runs show resume and explain cumulative budgets',()=>{
  const run=app();
  run("var sample={id:'gcp-a',revision:1,needs_assessment:true,max_minutes:20,max_events:50000,max_mib:100,finding_count:0,run:{revision:1,status:'interrupted',reason:'time_limit',phase:'logs',processed:26400,bytes:78517371,from:'2026-11-25T00:00:00Z',to:'2026-11-26T00:00:00Z'}};");
  for(const language of ['en','ja']){
    run(`lang='${language}'`);
    const html=run('infrastructureRunHTML(sample)');
    assert.match(html,/class="button primary small" data-action="infra-resume"/);
    assert.ok(html.includes(run("t('infraTimeLimitContinue')")));
    assert.doesNotMatch(html,/data-action="infra-verify"/);
    assert.ok(html.includes(run("t('infraTimeLimitResumable')")));
    assert.ok(html.includes(run("t('infraTimeBudget')")));
    assert.ok(html.includes(run("t('infraAdjustLimits')")));
    assert.match(html,/<strong>20 [^<]+<\/strong>/);
    assert.doesNotMatch(html,/<p class="form-error" role="status">/);
  }
});

test('legacy finalized timeouts never promise unsafe resume or hide partial coverage',()=>{
  const run=app();
  run("var sample={id:'p',revision:1,max_minutes:10,max_events:50000,max_mib:100,finding_count:0,run:{revision:1,status:'partial',reason:'time_limit',processed:26400,bytes:100}};");
  for(const language of ['en','ja']){
    run(`lang='${language}'`);
    const html=run('infrastructureRunHTML(sample)');
    assert.doesNotMatch(html,/data-action="infra-resume"/);
    assert.ok(html.includes(run("t('infraTimeLimitLegacy')")));
    assert.ok(html.includes(run("t('infraStatus_partial')")));
  }
  run("sample.run.status='interrupted';sample.revision=2");
  assert.doesNotMatch(run('infrastructureRunHTML(sample)'),/data-action="infra-resume"/);
});
