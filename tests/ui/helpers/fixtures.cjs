const {app} = require('./ui-test-harness.cjs');

// These strings check rendered output; they are not HTML sanitizers.
const unexpectedHTMLTag = /<\/?(?:script|img)\b/i;

const htmlEscapingCases = [
  {
    script:'<script>unsafe</script>', escapedScript:'&lt;script&gt;unsafe&lt;/script&gt;',
    image:'"<img>', escapedImage:'&quot;&lt;img&gt;',
  },
  {
    script:'<SCRIPT SRC="data:,test">unsafe</SCRIPT>', escapedScript:'&lt;SCRIPT SRC=&quot;data:,test&quot;&gt;unsafe&lt;/SCRIPT&gt;',
    image:'"<IMG SRC="data:,test">', escapedImage:'&quot;&lt;IMG SRC=&quot;data:,test&quot;&gt;',
  },
  {
    script:'<ScRiPt data-test="mixed">unsafe</ScRiPt>', escapedScript:'&lt;ScRiPt data-test=&quot;mixed&quot;&gt;unsafe&lt;/ScRiPt&gt;',
    image:'"<ImG data-test="mixed">', escapedImage:'&quot;&lt;ImG data-test=&quot;mixed&quot;&gt;',
  },
];

function adviceFixture(byName) {
  const run = app(byName);
  run(`
    state={settings:{language:'en',ai_provider:'public',openai_model:'fixture',claude_model:'fixture'},token_status:{},saved_token_status:{}};
    currentFinding={project_id:'p',id:'CVE-2024-0001',asset_id:'component'};
    $('#advice-setup-warning').scrollIntoView=()=>{};
  `);
  return run;
}

function scopeSearchFixture(run, labels) {
  run(`
    var scopeGroups=${JSON.stringify(labels)}.map(labels=>({
      hidden:false,rows:labels.map(textContent=>({textContent,hidden:false})),
      querySelectorAll(){return this.rows;},
    }));
    var scopeEmpty={hidden:true};
    var scopeSearch={value:'',focusCount:0,focus(){this.focusCount++;},
      matches:selector=>selector==='[data-scope-search]',
      closest:selector=>selector==='.scope-picker-menu'?scopeMenu:null,
    };
    var scopeClear={hidden:true,dataset:{action:'clear-scope-search'},closest:selector=>
      selector==='[data-action]'?scopeClear:selector==='.scope-picker-menu'?scopeMenu:null};
    var scopeMenu={scrollTop:200,scrollHeight:1200,offsetWidth:420,style:{},
      closest:selector=>selector==='details.scope-picker'?scopePicker:null,
      querySelector:selector=>({'[data-scope-empty]':scopeEmpty,'[data-scope-search]':scopeSearch,'[data-action="clear-scope-search"]':scopeClear})[selector],
      querySelectorAll:selector=>selector==='.scope-group'?scopeGroups:selector==='.scope-group .scope-choice'?scopeGroups.flatMap(group=>group.rows):[],
    };
    var scopeSummary={getBoundingClientRect:()=>({top:100,bottom:138,right:600})};
    var scopePicker={open:false,querySelector:selector=>({'summary':scopeSummary,'.scope-picker-menu':scopeMenu,'[data-scope-search]':scopeSearch})[selector]};
    window.innerWidth=1200;window.innerHeight=800;
    var typeScopeSearch=value=>{scopeSearch.value=value;document.listeners.input({target:scopeSearch});};
    var visibleScopeLabels=()=>scopeGroups.flatMap(group=>group.rows).filter(row=>!row.hidden).map(row=>row.textContent);
  `);
}

function inventory(run) {
  run(`state={projects:[
    {id:'p',name:'Project One',assets:[
      {id:'shared',kind:'library',name:'demo',version:'1'},
      {id:'no-findings',kind:'database',name:'PostgreSQL',version:'16'}
    ],findings:[
      {id:'CVE-A',asset_id:'shared',component:'demo',version:'1',title:'First advisory',severity:'HIGH',match:'package',sources:['OSV']},
      {id:'CVE-M',asset_id:'shared',component:'demo',version:'1',title:'Second advisory',severity:'MEDIUM',match:'review',sources:['NVD']},
      {id:'CVE-CODE',asset_id:'code:indirect',component:'indirect',version:'2',title:'Scanner finding',severity:'HIGH',match:'scanner',sources:['Trivy']},
      {id:'CVE-OLD',asset_id:'retired',component:'retired-library',version:'0.1',title:'Retained advisory',severity:'LOW',match:'review',sources:['NVD']}
    ]},
    {id:'q',name:'Project Two',assets:[{id:'shared',kind:'library',name:'demo',version:'2'}],findings:[
      {id:'CVE-Q',asset_id:'shared',component:'demo',version:'2',title:'Other project',severity:'HIGH',match:'package',sources:['OSV']}
    ]}
  ]};`);
}

const findingIDs = html => [...html.matchAll(/data-finding="([^"]+)"/g)].map(m=>m[1]);

function chooseStackFilter(run, key, checked = true) {
  const attribute = key === null ? '[data-stack-filter-all]' : '[data-stack-filter-item]';
  run(`$('#tech-stack-filter').listeners.change({target:{
    value:${JSON.stringify(key || '')}, checked:${checked}, matches:selector=>selector.includes('${attribute}'),
  }})`);
}

function repositoryFilterInventory(run) {
  inventory(run);
  run(`
    const firstRepo='remote:'+'a'.repeat(64), secondRepo='remote:'+'b'.repeat(64);
    const firstLabel='github.com/owner/first', secondLabel='github.com/owner/second';
    state.scan_repositories={p:[{key:firstRepo,label:firstLabel},{key:secondRepo,label:secondLabel}],q:[{key:firstRepo,label:firstLabel}]};
    state.projects[0].local_path='/checkout';
    const code=(id,asset_id,severity,scan_repository,scan_target='remote')=>({
      id,asset_id,severity,scan_repository,scan_target,component:'dependency',title:id,match:'scanner',sources:['Trivy'],
    });
    state.projects[0].findings.push(
      code('CVE-R1','code:'+firstRepo+':dependency','CRITICAL',firstLabel),
      code('CVE-R2','code:'+secondRepo+':dependency','HIGH',secondLabel),
      code('CVE-LEGACY','code:legacy-package','LOW',firstLabel),
      code('CVE-LOCAL','code:local:dependency','MEDIUM','','local'),
      code('CVE-OVERLAP','code:legacy-overlap','LOW',firstLabel,'local'),
    );
    state.projects[1].findings.push(code('CVE-Q-REPO','code:'+firstRepo+':dependency','CRITICAL',firstLabel));
  `);
}

function workflowFixture(run) {
  run(`var project={id:'p',name:'Project One'};var workflow={id:'run-1',status:'running',started_at:new Date().toISOString(),finished_at:'0001-01-01T00:00:00Z',steps:[
    {id:'nvd:a',kind:'nvd',component:'demo 1',status:'running',progress:{phase:'waiting',wait_seconds:6,processed:10,total:20,found:10}},
    {id:'cve',kind:'cve',status:'pending',progress:{phase:'queued'}},
    {id:'save',kind:'save',status:'pending',progress:{phase:'queued'}}
  ],logs:[{at:new Date().toISOString(),step_id:'nvd:a',event:'waiting',detail:'6 s'}]};`);
}

function componentDialog(run){
  inventory(run);
  run(`var focused=0,opened=0,closed=0;document.createElement=()=>({dataset:{},innerHTML:'',querySelector:()=>({focus(){focused++}})});document.querySelector('#component-form').reset=()=>{};document.querySelector('#component-fields').append=el=>{document.querySelector('#component-fields').field=el};document.querySelector('#component-fields').querySelectorAll=()=>[];document.querySelector('#component-dialog').showModal=()=>opened++;document.querySelector('#component-dialog').close=()=>closed++;localize=()=>{}`);
}

function assessmentNoticeFixture(run) {
  workflowFixture(run);
  run(`
    workflow.status = 'partial';
    workflow.steps.forEach(step => step.status = 'complete');
    workflow.scanner_jobs = [{generated_lockfile:true}];
    workflow.scanners_completed = 2;
    state = {settings:{language:'en'}, projects:[{
      ...project, assets:[], findings:[], schedule:'off', revision:2, assessed_revision:1,
      scanner_profiles:{local:{mode:'custom', needs_scan:true}}, runs:[workflow],
    }]};
  `);
}

function lockfilePopupFixture(run) {
  run(`
    state={settings:{scanners:{npm:true,composer:true,govulncheck:true}}};
    location.hash='#project/p/edit';
    localize=()=>{};
    invoke=()=>{throw new Error('popup must only change the form draft');};
    const dialog=$('#lockfile-options-dialog');
    let popupCount=0;
    dialog.querySelector=()=>({setAttribute(){}});
    dialog.showModal=()=>{dialog.open=true;popupCount++;};
    dialog.close=()=>{dialog.open=false;dialog.listeners.close();};
    const makeCard=()=>{
      const mode={value:'custom'}, preference={checked:false}, ignore={checked:false}, button={hidden:true};
      const tools=['npm','composer','govulncheck'].map(id=>({checked:false,dataset:{projectScannerTool:id,profileAdditional:'false'},matches:selector=>selector==='[data-project-scanner-tool]'}));
      const card={isConnected:true,dataset:{scannerLocation:'github'},mode,preference,ignore,button,tools,
        querySelector:selector=>({'[data-project-scanner-mode]':mode,'[data-project-generate-lockfiles]':preference,'[data-project-ignore-composer-platform]':ignore,'[data-profile-lockfile-options]':button})[selector],
        querySelectorAll:selector=>selector==='[data-project-scanner-tool]:checked'?tools.filter(input=>input.checked):[],
      };
      tools.forEach(input=>{input.closest=()=>card;});
      button.dataset={action:'lockfile-options'};
      button.closest=selector=>selector==='[data-action]'?button:selector==='[data-repository-profile]'?card:null;
      return card;
    };
    const first=makeCard(), second=makeCard();
    const changeTool=(card,id,checked)=>{
      const input=card.tools.find(input=>input.dataset.projectScannerTool===id);
      input.checked=checked;
      document.listeners.change({target:input});
    };
  `);
}

module.exports = {unexpectedHTMLTag, htmlEscapingCases, adviceFixture, scopeSearchFixture, inventory, findingIDs, chooseStackFilter, repositoryFilterInventory, workflowFixture, componentDialog, assessmentNoticeFixture, lockfilePopupFixture};
