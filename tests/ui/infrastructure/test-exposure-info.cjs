const {test}=require('node:test');
const assert=require('node:assert/strict');
const {app}=require('../helpers/ui-test-harness.cjs');

test('exposure help opens without invoking discovery, scanning or credential access',async()=>{
  const calls=[];
  const run=app(async(name)=>{calls.push(name);});
  run("showDialog=()=>{};infrastructureState.projects=[{id:'p',public_inventory:{sources:[{name:'instances',status:'partial',reason:'permission_denied'}]},tcp_scan:{current:{settings:{ports:'80,443',concurrency:4,rate:10,timeout_ms:1000,max_minutes:5}}}}];");
  for(const language of ['en','ja']){
    run(`lang='${language}'`);
    for(const kind of ['inventory','tcp']){
      run(`var infoEvent={target:{closest:()=>({dataset:{action:'infra-exposure-info',infoKind:'${kind}',id:'p'}})}};`);
      await run('handleInfrastructureClick(infoEvent)');
      const body=run("$('#database-info-body').innerHTML");
      assert.ok(body.includes(run(`t('${kind==='inventory'?'infraInventoryPermissions':'tcpScanDisclosure'}')`)));
      assert.ok(body.includes(run(`t('${kind==='inventory'?'infraInventoryReason_permission_denied':'tcpScanLimits'}')`)));
    }
  }
  assert.equal(calls.length,0);
});

test('exposure help escapes metadata and never accepts an unknown popup kind',()=>{
  const run=app();
  const inventory=run("publicExposureInfoHTML('inventory',{public_inventory:{status:'partial',sources:[{name:'<script>x</script>',status:'<img src=x>',reason:'<script>'}]}})");
  assert.doesNotMatch(inventory,/<script|<img/);
  assert.match(inventory,/&lt;script&gt;/);
  const scan=run("publicExposureInfoHTML('tcp',{tcp_scan:{current:{settings:{ports:'\"<img src=x>',concurrency:4}}}})");
  assert.doesNotMatch(scan,/<img/);
  assert.equal(run("publicExposureInfoHTML('<script>')"),'');
});
