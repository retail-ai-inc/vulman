const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');
const {unexpectedHTMLTag, lockfilePopupFixture} = require('../helpers/fixtures.cjs');

test('project scanner profiles map saved choices to each URL and local folder', () => {
  const run = app();
  run(`
    state = {settings:{scanners:{npm:true,composer:true,trivy:true}},scan_repositories:{p:[{url:'https://github.com/org/php-web',key:'remote:one'}]}};
    const project = {id:'p',scanner_profiles:{'remote:one':{mode:'custom',tools:['composer','npm']},local:{mode:'disabled'}}};
  `);
  const html = run("projectScannerProfileHTML(repositoryProfileFor(project, 'https://github.com/org/php-web'))");
  assert.match(html, /value="custom" selected/);
  assert.doesNotMatch(html, /data-project-scanner-tool="govulncheck"/);
  assert.match(html, /data-project-scanner-tool="npm"[^>]*checked/);
  assert.match(html, /data-project-scanner-tool="composer"[^>]*checked/);
  assert.match(run('projectScannerProfileHTML(localRepositoryProfileFor(project),true)'), /value="disabled" selected/);
  const fresh = run("projectScannerProfileHTML(repositoryProfileFor(project, 'https://github.com/org/new'))");
  assert.match(fresh, /value="custom" selected/);
  assert.doesNotMatch(fresh, /value="auto"|data-profile-auto|data-profile-extras/);
  assert.doesNotMatch(fresh, /type="checkbox"[^>]*checked/);
  assert.doesNotMatch(run("renderSettings.toString()"), /repositoryScannerSettingsHTML|initializeScannerProfiles/);
});

test('lockfile generation is off by default and survives each profile draft independently', () => {
  const run = app();
  run(`state = {settings:{scanners:{npm:true,composer:true}},scan_repositories:{}};`);
  let html = run("projectScannerProfileHTML({mode:'custom',tools:['npm']})");
  assert.match(html, /Generate missing lockfiles for scanning/);
  assert.doesNotMatch(html, /data-project-generate-lockfiles[^>]*checked/);
  html = run("projectScannerProfileHTML({mode:'custom',tools:['composer'],generate_lockfiles:true})");
  assert.match(html, /data-project-generate-lockfiles[^>]*checked/);
  assert.match(html, /data-profile-lockfile-options[^>]*aria-haspopup="dialog"/);
  assert.doesNotMatch(html, /scanner-lockfile-option|May contact package registries|<small>/);
  run(`
    const generation = {checked:true};
    const card = {
      querySelector:selector => selector === '[data-project-scanner-mode]' ? {value:'custom'} : generation,
      querySelectorAll:selector => selector === '[data-project-scanner-tool]:checked' ? [{dataset:{projectScannerTool:'npm',profileAdditional:'false'}}] : [],
    };
    const saved = readProjectScannerProfile(card);
    const draft = {repository_scanners:[{repository:'https://github.com/org/repo',profile:saved},{local:true,profile:saved}]};
  `);
  assert.equal(run('saved.generate_lockfiles'), true);
  assert.equal(run("repositoryProfileFor(draft,'https://github.com/org/repo').generate_lockfiles"), true);
  assert.equal(run('localRepositoryProfileFor(draft).generate_lockfiles'), true);
  assert.equal(run("defaultScannerProfile({scanner_profiles:{local:saved}},'local').generate_lockfiles"), true);
  run('generation.checked = false');
  assert.equal(run('Boolean(readProjectScannerProfile(card).generate_lockfiles)'), false);
  assert.match(run("projectScannerProfileHTML({mode:'disabled',generate_lockfiles:true})"), /data-profile-lockfile-options[^>]* hidden/);
  assert.match(run("projectScannerProfileHTML({mode:'custom',tools:['govulncheck']})"), /data-profile-lockfile-options[^>]* hidden/);
  assert.doesNotMatch(run("projectScannerProfileHTML({mode:'auto'},true)"), /data-profile-lockfile-options[^>]* hidden/);
  run("state.settings.scanners={govulncheck:true};lang='ja'");
  assert.match(run("projectScannerProfileHTML({mode:'custom',tools:['govulncheck']})"), /data-profile-lockfile-options[^>]* hidden/);
});

test('npm and Composer selections prompt for lockfiles without enabling them or affecting other profiles', async () => {
  const run=app();
  lockfilePopupFixture(run);
  run("changeTool(first,'govulncheck',true)");
  assert.equal(run('popupCount'),0);
  assert.equal(run('first.button.hidden'),true);
  run("changeTool(first,'npm',true)");
  assert.equal(run('popupCount'),1);
  assert.equal(run("$('#lockfile-options-enabled').checked"),false);
  assert.equal(run('first.preference.checked'),false);
  assert.equal(run('first.button.hidden'),false);

  run("$('#lockfile-options-enabled').checked=true;dialog.close()");
  assert.equal(run('first.preference.checked'),false);
  assert.equal(run("first.tools.find(input=>input.dataset.projectScannerTool==='npm').checked"),true);
  run("changeTool(first,'composer',true);$('#lockfile-options-enabled').checked=true;$('#lockfile-options-form').listeners.submit({preventDefault(){}})");
  assert.equal(run('first.preference.checked'),true);
  assert.equal(run('dialog.open'),false);
  assert.equal(run('readProjectScannerProfile(first).generate_lockfiles'),true);

  run("changeTool(second,'npm',true)");
  assert.equal(run("$('#lockfile-options-enabled').checked"),false);
  run("$('#lockfile-options-form').listeners.submit({preventDefault(){}})");
  assert.equal(run('second.preference.checked'),false);
  assert.equal(run('first.preference.checked'),true);
  await run('document.listeners.click({target:first.button})');
  assert.equal(run("$('#lockfile-options-enabled').checked"),true);
  run('dialog.close();var promptsBeforeUnchecking=popupCount;');
  run("changeTool(first,'npm',false);changeTool(first,'composer',false)");
  assert.equal(run('popupCount===promptsBeforeUnchecking'),true);
  assert.equal(run('first.button.hidden'),true);
});

test('cancelled or stale lockfile popups cannot change another page or a detached profile', () => {
  const run=app();
  lockfilePopupFixture(run);
  run("changeTool(first,'npm',true);$('#lockfile-options-enabled').checked=true;location.hash='#projects';applyLockfileOptions({preventDefault(){}})");
  assert.equal(run('first.preference.checked'),false);
  run("location.hash='#project/p/edit';openLockfileOptions(first);$('#lockfile-options-enabled').checked=true;first.isConnected=false;applyLockfileOptions({preventDefault(){}})");
  assert.equal(run('first.preference.checked'),false);
  run("first.isConnected=true;openLockfileOptions(first);$('#lockfile-options-enabled').checked=true;first.mode.value='disabled';applyLockfileOptions({preventDefault(){}})");
  assert.equal(run('first.preference.checked'),false);
  assert.equal(run('openLockfileOptions(first)'),false);
});

test('Composer platform bypass is explicit, scoped to generation, and preserved per repository draft', () => {
  const run = app();
  lockfilePopupFixture(run);
  run("changeTool(first,'npm',true)");
  assert.equal(run("$('#lockfile-composer-platform-options').hidden"), true);
  run("dialog.close(); changeTool(first,'composer',true)");
  assert.equal(run("$('#lockfile-composer-platform-options').hidden"), false);
  assert.equal(run("$('#lockfile-ignore-composer-platform').checked"), false);
  assert.equal(run("$('#lockfile-ignore-composer-platform').disabled"), true);
  run("$('#lockfile-options-enabled').checked=true; $('#lockfile-options-enabled').listeners.change()");
  assert.equal(run("$('#lockfile-ignore-composer-platform').disabled"), false);
  run("$('#lockfile-ignore-composer-platform').checked=true; applyLockfileOptions({preventDefault(){}})");
  assert.equal(run('readProjectScannerProfile(first).ignore_composer_platform'), true);
  assert.equal(run('Boolean(readProjectScannerProfile(second).ignore_composer_platform)'), false);
  assert.equal(run("defaultScannerProfile({scanner_profiles:{local:readProjectScannerProfile(first)}},'local').ignore_composer_platform"), true);
  run("openLockfileOptions(first); $('#lockfile-options-enabled').checked=false; applyLockfileOptions({preventDefault(){}})");
  assert.equal(run('Boolean(readProjectScannerProfile(first).ignore_composer_platform)'), false);
  assert.equal(run('first.ignore.checked'), false);
});

test('native PHP scanner guidance uses local data setup rather than PHP installation instructions', () => {
  const run = app();
  run(`state={settings:{scanners:{'composer-lock':true}},projects:[]};`);
  assert.match(run("scannerInfoHTML('composer-lock',{status:'database'})"), /Download the local OSV Packagist database/);
  const info = run("scannerInfoHTML('composer-lock',{status:'ready'})");
  assert.match(info, /No PHP, Composer, dependency installation, or vulnerability API request is needed/);
  assert.match(info, /including development dependencies/);
  assert.match(info, /data-action="configure-packagist"/);
  assert.doesNotMatch(info, /brew install|scanner-command|Installation guide/);
  assert.match(run("scannerResultHTML('composer-lock',{status:'ready'})"), /local Packagist database is ready/);
  const profile = run("projectScannerProfileHTML({mode:'custom',tools:['composer-lock']})");
  assert.match(profile, /data-project-scanner-tool="composer-lock"[^>]*checked/);
  assert.match(profile, /data-profile-lockfile-options[^>]* hidden/);
  run(`lang='ja'`);
  assert.equal(run("scannerLabel('composer-lock')"), 'PHPロックファイル（ローカルOSV）');
  assert.match(run("scannerInfoHTML('composer-lock',{status:'database'})"), /Packagistエコシステムを選択/);
});

test('platform-bypassed generated results have an explicit job reason and a collapsible notice', () => {
  const run = app();
  run(`var generatedRun={id:'generated',status:'complete',scanners_completed:1,scanner_jobs:[{tool:'composer',status:'complete',findings:0,generated_lockfile:true,ignored_composer_platform:true}]}`);
  assert.match(run('scannerJobHTML(generatedRun.scanner_jobs)'), /PHP platform requirements ignored/);
  assert.match(run('scannerRunSummary(generatedRun)'), /2 notices/);
  assert.match(run('scannerRunSummary(generatedRun)'), /may not be installable/);
  run(`lang='ja'`);
  assert.match(run('scannerRunSummary(generatedRun)'), /PHPプラットフォーム要件を無視/);
});

test('generated-lockfile jobs, findings, and workflow events explain resolved dependency versions', () => {
  const run = app();
  run(`
    state={settings:{scanners:{npm:true}}};
    const job={tool:'npm',target:'local',status:'complete',findings:0,generated_lockfile:true,reason:'generated_lockfile'};
    const runWithGeneration={status:'complete',scanners_completed:1,scanner_jobs:[job],logs:[
      {step_id:'scanner',event:'scanner_lockfile_started',tool:'npm',detail:'npm'},
      {step_id:'scanner',event:'scanner_lockfile_completed',tool:'npm',detail:'npm'}
    ]};
  `);
  assert.match(run('scannerJobHTML([job])'), /Generated lockfile/);
  assert.match(run('scannerJobHTML([job])'), />0<\/td>/);
  assert.match(run('scannerRunSummary(runWithGeneration)'), /may differ from deployed versions/);
  assert.match(run("findingVersionLabel({version:'1',generated_lockfile:true})"), /Generated lockfile/);
  assert.doesNotMatch(run("findingVersionLabel({version:'1'})"), /Generated lockfile/);
  assert.match(run('workflowLogs(runWithGeneration,[])'), /Temporary lockfile generated/);
  run("lang='ja'");
  assert.match(run('scannerRunSummary(runWithGeneration)'), /生成したロックファイル/);
  assert.match(run('scannerJobHTML([job])'), /生成したロックファイル/);
  assert.doesNotMatch(run('workflowLogs(runWithGeneration,[])'), /event_scanner_/);
});

test('scanner profile drafts cannot reinterpret an unsupported mode as HTML', () => {
  const run = app();
  run(`
    state = {settings:{scanners:{npm:true,trivy:true}},scan_repositories:{}};
    const unsafeMode = '</p><img src="data:,invalid" onerror="globalThis.profileMarkupExecuted=true">';
    const card = {
      querySelector:() => ({value:unsafeMode}),
      querySelectorAll:() => [],
    };
    const unsafeProfile = readProjectScannerProfile(card);
    const draft = {repository_scanners:[{local:true,profile:unsafeProfile}]};
  `);
  for (const local of [true, false]) {
    const html = run(`projectScannerProfileHTML(localRepositoryProfileFor(draft), ${local})`);
    assert.match(html, /<option value="disabled" selected>/);
    assert.doesNotMatch(html, unexpectedHTMLTag);
    assert.doesNotMatch(html, /onerror=|scannerModeHint_/i);
  }
});

test('scanner profile hints encode text before it is inserted into markup', () => {
  const run = app();
  run(`
    localizations = {en:{...bundledLocalizations.en,messages:{...bundledLocalizations.en.messages,scannerModeHint_custom:'Literal <profile> & "text"'}}};
    state = {settings:{scanners:{}}};
  `);
  const html = run("projectScannerProfileHTML({mode:'custom',tools:[]},true)");
  assert.match(html, /Literal &lt;profile&gt; &amp; &quot;text&quot;/);
  assert.doesNotMatch(html, /Literal <profile>/);
});

test('project scanner modes toggle in place without replacing form contents', () => {
  const run = app();
  run(`
    const controls = {'[data-profile-custom]':{},'[data-profile-auto]':{},'[data-profile-extras]':{},'[data-profile-mode-hint]':{}};
    const card = {dataset:{scannerLocation:'local'},querySelector: selector => controls[selector]};
    const mode = {value:'disabled',closest:() => card};
    changeProjectScannerMode(mode);
  `);
  assert.equal(run("controls['[data-profile-custom]'].hidden"), true);
  assert.equal(run("controls['[data-profile-auto]'].hidden"), true);
  assert.equal(run("controls['[data-profile-extras]'].hidden"), true);
  run("mode.value='custom';changeProjectScannerMode(mode)");
  assert.equal(run("controls['[data-profile-custom]'].hidden"), false);
  assert.match(run("controls['[data-profile-mode-hint]'].textContent"), /selected tools/);
  run("mode.value='auto';changeProjectScannerMode(mode)");
  assert.equal(run("controls['[data-profile-auto]'].hidden"), false);
  assert.equal(run("controls['[data-profile-extras]'].hidden"), false);
});

test('scanner workflow shows tool paths, skip reasons and retained coverage', () => {
  const run = app();
  run(`state = {settings:{},projects:[]};`);
  const html = run(`scannerJobHTML([{target:'local',tool:'npm',path:'web',status:'blocked',reason:'missing_input'},{target:'remote:one',repository:'github.com/org/app',tool:'govulncheck',path:'',status:'skipped',reason:'not_applicable'}])`);
  assert.match(html, /web/);
  assert.match(html, /Required manifest or lockfile missing/);
  assert.match(html, /github.com\/org\/app/);
  assert.match(html, /No supported project files found/);
  assert.match(run(`scannerRunSummary({status:'complete',scanner_jobs:[{}],scanners_completed:0,retained_scanner_findings:4})`), /No scanner completed[^]*4 previous scanner findings retained/);
  assert.equal(run(`codeScanSeverityBreakdown({}, {mode:'code',status:'complete',count:0,scanner_jobs:[{}],scanners_completed:0})`), '');
  run("lang = 'ja'");
  assert.match(run(`scannerJobHTML([{tool:'pip-audit',status:'skipped',reason:'not_applicable'}])`), /対応するプロジェクトファイルがありません/);
});

test('new scanner definitions populate global tools and repository profiles', () => {
  const run = app();
  run(`
    state = {scanner_definitions:[{id:'new-tool',label:'Future language audit',scope:'manifest',detect:['future.lock'],docs_url:'https://example.com/install'}],settings:{scanners:{'new-tool':true}},projects:[{id:'p',name:'Future project',local_path:'/project',scan_code:true}]};
  `);
  assert.match(run("scannerSettingsHTML(state.settings.scanners)"), /name="scanner_new-tool"[^>]*data-scanner-check="new-tool"/);
  assert.match(run("projectScannerProfileHTML({mode:'auto'},true)"), /Future language audit[^]*future.lock/);
  assert.match(run("scannerInfoHTML('new-tool', {platform:'darwin',status:'missing'})"), /https:\/\/example.com\/install/);
});

test('saved Automatic profiles keep optional repository scanners turned off', () => {
  const run = app();
  run(`state = {settings:{scanners:{trivy:true,snyk:true}},projects:[],scan_repositories:{}};`);
  assert.equal(run(`defaultScannerProfile({scanner_profiles:{local:{mode:'auto'}}}, 'local').additional_tools.length`), 0);
  assert.equal(run(`defaultScannerProfile({}, 'local').additional_tools.length`), 2);
});

test('Save project sends each repository profile with its URL and the local-folder profile in one request', async () => {
  const run = app();
  run(`
    state = {projects:[],settings:{scanners:{npm:true,composer:true,'pip-audit':true}}};
    const profileCard = (mode,tools,extras=[]) => ({
      querySelector: () => ({value:mode}),
      querySelectorAll: () => [
        ...tools.map(id => ({dataset:{projectScannerTool:id,profileAdditional:'false'}})),
        ...extras.map(id => ({dataset:{projectScannerTool:id,profileAdditional:'true'}})),
      ],
    });
    const input = (url,profile) => ({value:url,closest:() => ({querySelector:() => profile})});
    const repositoryInputs = [input(' https://github.com/org/php-web ',profileCard('custom',['composer','npm'])),input('https://github.com/org/worker',profileCard('disabled',[]))];
    const local = {querySelector:() => profileCard('custom',['pip-audit'])};
    const submit = {}, error = {}, requests = [];
    const form = {
      dataset:{projectId:'p',revision:'7',scannerProfiles:'true'},isConnected:true,
      elements:{name:{value:'Mixed'},description:{value:''},local_path:{value:'/python'},schedule:{value:'off'},scan_code:{checked:true}},
      querySelector:selector => ({'button[type="submit"]':submit,'[data-project-error]':error,'[data-local-scanner-profile]':local})[selector],
      querySelectorAll:selector => selector === '[data-repository-url]' ? repositoryInputs : [],
    };
    invoke=async(...args)=>{requests.push(args);return {id:'p'};};refresh=async()=>{};toast=()=>{};
  `);
  await run('saveProject({preventDefault(){},target:form})');
  const calls = JSON.parse(run('JSON.stringify(requests)'));
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], 'UpdateProject');
  assert.equal(calls[0][1], 'p');
  assert.equal(calls[0][2].revision, 7);
  assert.deepEqual(calls[0][2].repository_scanners, [
    {repository:'https://github.com/org/php-web',profile:{mode:'custom',tools:['composer','npm'],additional_tools:[]}},
    {repository:'https://github.com/org/worker',profile:{mode:'disabled',tools:[],additional_tools:[]}},
    {local:true,profile:{mode:'custom',tools:['pip-audit'],additional_tools:[]}},
  ]);
  run('repositoryInputs.splice(1,1);form.elements.local_path.value="";');
  assert.equal(run('projectFormValues(form,true).repository_scanners.length'),1);
});

test('repository profile drafts survive temporary navigation and no longer live in Configuration', () => {
  const run = app();
  run(`
    state = {settings:{scanners:{trivy:true}},scan_repositories:{}};
    const draft = {repository_scanners:[{repository:'https://github.com/org/new',profile:{mode:'disabled',tools:[],additional_tools:[]}},{local:true,profile:{mode:'custom',tools:['pip-audit'],additional_tools:[]}}]};
  `);
  assert.equal(run("repositoryProfileFor(draft,'https://github.com/org/new').mode"), 'disabled');
  assert.equal(run('localRepositoryProfileFor(draft).tools[0]'), 'pip-audit');
  assert.doesNotMatch(run('renderSettings.toString()'), /repository-scanner|repositoryScanner|initializeScannerProfiles/);
  assert.doesNotMatch(run('saveSettings.toString()'), /repository_scanners/);
  const html = fs.readFileSync(path.join(__dirname,'../../../cmd/vulman/ui/index.html'),'utf8');
  assert.match(html, /project-form-template[^]*data-t="repositoryScannerTitle"[^]*data-local-scanner-profile/);
});

test('GitHub profiles expose two compact modes and local profiles keep all three', () => {
  const run = app();
  run(`state = {settings:{scanners:{npm:true,trivy:true}}};`);
  const github = run("projectScannerProfileHTML({mode:'custom',tools:['npm']})");
  assert.equal((github.match(/<option /g) || []).length,2);
  assert.doesNotMatch(github, /value="auto"|data-profile-auto|data-profile-extras|scanner-auto-tools/);
  assert.match(github, /data-scanner-location="github"/);
  assert.doesNotMatch(github.match(/data-profile-custom[^>]*>([^]*?)<\/div>/)[1], /<small>/);
  const local = run("projectScannerProfileHTML({mode:'auto',tools:[],additional_tools:['trivy']},true)");
  assert.equal((local.match(/<option /g) || []).length,3);
  assert.match(local, /value="auto" selected/);
  assert.match(local, /data-profile-auto/);
  assert.match(local, /data-profile-extras/);
});

test('legacy GitHub Automatic profiles become Disabled with a notice and no tools preselected', () => {
  const run = app();
  run(`
    state = {settings:{scanners:{npm:true,trivy:true}}, scan_repositories:{p:[{key:'remote:one',url:'https://github.com/org/legacy'}]}};
    const project = {id:'p',scanner_profiles:{'remote:one':{mode:'auto',additional_tools:['trivy']}}};
  `);
  const html = run("projectScannerProfileHTML(repositoryProfileFor(project,'https://github.com/org/legacy'))");
  assert.match(html, /value="disabled" selected/);
  assert.match(html, /Previously Automatic/);
  assert.match(html, /Previous findings are kept/);
  assert.doesNotMatch(html, /type="checkbox"[^>]*checked/);
  run("lang='ja'");
  assert.match(run("projectScannerProfileHTML(repositoryProfileFor(project,'https://github.com/org/legacy'))"), /以前は自動モードでした/);
});

test('Custom selection displays only globally enabled tools for GitHub and local profiles', () => {
  const run = app();
  run(`state = {settings:{scanners:{npm:true,composer:true,trivy:false}}};`);
  for (const local of [false,true]) {
    const html = run(`projectScannerProfileHTML({mode:'custom',tools:['npm']},${local})`);
    const custom = html.match(/data-profile-custom[^>]*>([^]*?)<\/div>/)[1];
    assert.deepEqual([...custom.matchAll(/data-project-scanner-tool="([^"]+)"/g)].map(match => match[1]), ['npm','composer']);
    assert.doesNotMatch(custom, /govulncheck|pip-audit|Trivy|Snyk/);
    assert.match(custom, /data-project-scanner-tool="npm"[^>]*checked/);
  }
});

test('disabled saved tools are hidden, preserved on save, and restored when enabled again', () => {
  const run = app();
  run(`state = {settings:{scanners:{npm:true,govulncheck:false}}};`);
  let html = run("projectScannerProfileHTML({mode:'custom',tools:['govulncheck','npm']})");
  assert.doesNotMatch(html, /data-project-scanner-tool="govulncheck"/);
  assert.match(html, /type="hidden" data-profile-preserved-tool="govulncheck"/);
  run(`
    const card = {
      querySelector:() => ({value:'custom'}),
      querySelectorAll:selector => selector === '[data-project-scanner-tool]:checked'
        ? [{dataset:{projectScannerTool:'npm',profileAdditional:'false'}}]
        : [{dataset:{profilePreservedTool:'govulncheck',profileAdditional:'false'}}],
    };
    const savedProfile = readProjectScannerProfile(card);
  `);
  assert.deepEqual(JSON.parse(run('JSON.stringify(savedProfile.tools)')), ['npm','govulncheck']);
  run('state.settings.scanners.govulncheck=true');
  html = run('projectScannerProfileHTML(savedProfile)');
  assert.match(html, /data-project-scanner-tool="govulncheck"[^>]*checked/);
  assert.doesNotMatch(html, /data-profile-preserved-tool="govulncheck"/);
});

test('Custom selection explains how to enable tools when none are enabled', () => {
  const run = app();
  run(`state = {settings:{scanners:{}}};`);
  let html = run("projectScannerProfileHTML({mode:'custom',tools:[]})");
  assert.doesNotMatch(html, /data-project-scanner-tool=/);
  assert.match(html, /No scanner tools are enabled\. Enable tools in Configuration → Code scanners\./);
  run("lang='ja'");
  html = run("projectScannerProfileHTML({mode:'custom',tools:[]},true)");
  assert.match(html, /有効なスキャナがありません/);
});

test('local Automatic lists only enabled language rules and additional scanners', () => {
  const run = app();
  run(`state = {settings:{scanners:{npm:true,trivy:true,govulncheck:false,snyk:false}}};`);
  const html = run("projectScannerProfileHTML({mode:'auto',tools:[],additional_tools:['trivy']},true)");
  const automatic = html.match(/class="scanner-auto-tools">([^]*?)<\/details>/)[1];
  assert.match(automatic,/npm audit/);
  assert.doesNotMatch(automatic,/govulncheck|pip-audit|composer audit|Snyk/);
  const extras = html.match(/<div data-profile-extras[^>]*>([^]*?)<\/div><\/div>/)[1];
  assert.match(extras,/data-project-scanner-tool="trivy"[^>]*checked/);
  assert.doesNotMatch(extras,/data-project-scanner-tool="snyk"|Snyk/);
});

test('local Automatic omits empty groups and explains when all scanners are disabled', () => {
  const run = app();
  run(`state = {settings:{scanners:{npm:true}}};`);
  let html = run("projectScannerProfileHTML({mode:'auto'},true)");
  assert.match(html,/data-profile-auto/);
  assert.doesNotMatch(html,/data-profile-extras/);
  run('state.settings.scanners={trivy:true}');
  html = run("projectScannerProfileHTML({mode:'auto'},true)");
  assert.doesNotMatch(html,/data-profile-auto|scanner-detection-rules/);
  assert.match(html,/data-profile-extras/);
  run('state.settings.scanners={}');
  html = run("projectScannerProfileHTML({mode:'auto'},true)");
  assert.doesNotMatch(html,/scanner-detection-rules|data-profile-extras|data-project-scanner-tool=/);
  assert.match(html,/<p class="form-note" data-profile-auto >No scanner tools are enabled/);
  run("lang='ja'");
  assert.match(run("projectScannerProfileHTML({mode:'auto'},true)"),/有効なスキャナがありません/);
});

test('disabled Automatic additions survive save and are selected again after re-enabling', () => {
  const run = app();
  run(`state = {settings:{scanners:{snyk:true,trivy:false}}};`);
  let html = run("projectScannerProfileHTML({mode:'auto',additional_tools:['trivy','snyk']},true)");
  assert.doesNotMatch(html,/data-project-scanner-tool="trivy"/);
  assert.match(html,/type="hidden" data-profile-preserved-tool="trivy" data-profile-additional="true"/);
  run(`
    const autoCard = {
      querySelector:() => ({value:'auto'}),
      querySelectorAll:selector => selector === '[data-project-scanner-tool]:checked'
        ? [{dataset:{projectScannerTool:'snyk',profileAdditional:'true'}}]
        : [{dataset:{profilePreservedTool:'trivy',profileAdditional:'true'}}],
    };
    const savedAuto = readProjectScannerProfile(autoCard);
  `);
  assert.deepEqual(JSON.parse(run('JSON.stringify(savedAuto.additional_tools)')),['snyk','trivy']);
  run('state.settings.scanners.trivy=true');
  html = run('projectScannerProfileHTML(savedAuto,true)');
  assert.match(html,/data-project-scanner-tool="trivy"[^>]*data-profile-additional="true"[^>]*checked/);
  assert.doesNotMatch(html,/data-profile-preserved-tool="trivy"/);
});

test('scanner jobs display the latest status update first without mutating stored plan order', () => {
  const run = app();
  run(`
    state = {settings:{},projects:[]};
    const jobs = [
      {target:'local',tool:'npm',status:'complete',update_sequence:4},
      {target:'local',tool:'composer',status:'complete',update_sequence:2},
      {target:'local',tool:'pip-audit',status:'planned',update_sequence:1},
    ];
  `);
  assert.deepEqual(JSON.parse(run('JSON.stringify(newestScannerJobs(jobs).map(job=>job.tool))')),['npm','composer','pip-audit']);
  run("jobs[1]={...jobs[1],status:'running',update_sequence:5}");
  assert.deepEqual(JSON.parse(run('JSON.stringify(newestScannerJobs(jobs).map(job=>job.tool))')),['composer','npm','pip-audit']);
  assert.equal(run('jobs[0].tool'),'npm');
  const html = run('scannerJobHTML(jobs)');
  assert.ok(html.indexOf('composer audit') < html.indexOf('npm audit'));
});

test('older scanner jobs use matching workflow events and reverse plan order as a fallback', () => {
  const run = app();
  run(`
    const repository='github.com/org/project';
    const jobs=[
      {target:'remote:one',repository,tool:'govulncheck',path:'',status:'complete'},
      {target:'remote:one',repository,tool:'govulncheck',path:'nested',status:'complete'},
      {target:'remote:one',repository,tool:'trivy',status:'complete'},
      {target:'remote:one',repository,tool:'snyk',status:'skipped'},
    ];
    const logs=[
      {step_id:'scanner',event:'scanner_skipped',tool:'snyk',scan_target:'remote',scan_repository:repository},
      {step_id:'scanner',event:'scanner_completed',tool:'govulncheck',scan_target:'remote',scan_repository:repository},
      {step_id:'scanner',event:'scanner_completed',tool:'trivy',scan_target:'remote',scan_repository:repository},
      {step_id:'scanner',event:'scanner_completed',tool:'govulncheck',scan_target:'remote',scan_repository:repository,scan_path:'nested'},
    ];
  `);
  assert.deepEqual(JSON.parse(run('JSON.stringify(newestScannerJobs(jobs,logs).map(job=>[job.tool,job.path||""]))')), [['govulncheck','nested'],['trivy',''],['govulncheck',''],['snyk','']]);
  assert.equal(run('newestScannerJobs(jobs)[0].tool'),'snyk');
  run("jobs[0]={...jobs[0],status:'interrupted',update_sequence:1}");
  assert.equal(run('newestScannerJobs(jobs,logs)[0].path'),'');
  assert.equal(run('logs[0].event'),'scanner_skipped');
});

test('scanner jobs show reported counts, including zero, and distinguish unavailable results', () => {
  const run = app();
  run(`
    state={settings:{},projects:[]};
    const countJobs=[
      {target:'local',tool:'npm',status:'complete',findings:12345,update_sequence:4},
      {target:'local',tool:'composer',status:'complete',findings:0,update_sequence:3},
      {target:'local',tool:'trivy',status:'running',findings:0,update_sequence:2},
      {target:'local',tool:'snyk',status:'skipped',update_sequence:1},
    ];
  `);
  const html = run('scannerJobHTML(countJobs)');
  assert.match(html, /<th class="scanner-job-findings"[^>]*>Findings<\/th>/);
  assert.deepEqual([...html.matchAll(/<td class="scanner-job-findings"[^>]*>([^<]*)<\/td>/g)].map(match=>match[1]),['12,345','0','—','—']);
  assert.match(html,/before deduplication and severity filtering/);
  run("lang='ja'");
  assert.match(run('scannerJobHTML(countJobs)'), /検出件数/);
});

test('historical job counts use matching completion logs without mixing folders or repositories', () => {
  const run = app();
  run(`
    const countLogs=[
      {step_id:'scanner',event:'scanner_completed',tool:'govulncheck',scan_target:'local',scan_path:'nested',findings:3},
      {step_id:'scanner',event:'scanner_completed',tool:'govulncheck',scan_target:'remote',scan_repository:'github.com/org/repo',findings:8},
      {step_id:'scanner',event:'scanner_completed',tool:'trivy',scan_target:'local',findings:0},
    ];
    const recordedCounts=scannerJobCounts(countLogs);
  `);
  assert.equal(run("scannerJobFindings({target:'local',tool:'govulncheck',path:'nested',status:'complete'},recordedCounts)"),3);
  assert.equal(run("scannerJobFindings({target:'local',tool:'govulncheck',path:'',status:'complete'},recordedCounts)"),null);
  assert.equal(run("scannerJobFindings({target:'remote:one',repository:'github.com/org/repo',tool:'govulncheck',status:'complete'},recordedCounts)"),8);
  assert.equal(run("scannerJobFindings({target:'local',tool:'trivy',status:'complete'},recordedCounts)"),0);
  assert.equal(run("scannerJobFindings({target:'local',tool:'trivy',status:'complete',findings:2},recordedCounts)"),2);
  assert.equal(run("scannerJobFindings({target:'local',tool:'trivy',status:'failed'},recordedCounts)"),null);
});

test('ambiguous legacy repository labels never borrow another target’s findings count', () => {
  const run = app();
  run(`
    const duplicateJobs=[
      {target:'remote:one',repository:'github.com/org/repo',tool:'trivy',status:'complete'},
      {target:'remote:two',repository:'github.com/org/repo',tool:'trivy',status:'complete'},
    ];
    const duplicateLogs=[{step_id:'scanner',event:'scanner_completed',scan_target:'remote',scan_repository:'github.com/org/repo',tool:'trivy',findings:7}];
    const ambiguousCounts=scannerJobCounts(duplicateLogs,duplicateJobs);
  `);
  assert.equal(run('scannerJobFindings(duplicateJobs[0],ambiguousCounts)'),null);
  assert.equal(run('scannerJobFindings({...duplicateJobs[1],findings:0},ambiguousCounts)'),0);
});
