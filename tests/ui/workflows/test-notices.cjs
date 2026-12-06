const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');
const {unexpectedHTMLTag, workflowFixture, assessmentNoticeFixture} = require('../helpers/fixtures.cjs');

test('project assessment warnings share one collapsed notice group without repeating in the workflow', () => {
  const run = app();
  assessmentNoticeFixture(run);
  run(`renderProject('p')`);
  const html = run(`$('#main').innerHTML`);
  assert.equal((html.match(/class="assessment-notices"/g) || []).length, 1);
  assert.match(html, /<details class="assessment-notices" data-notice-group="project:p:2:run-1"\s*>/);
  assert.match(html, /Assessment notices<\/span><span class="assessment-notice-count">4 notices<\/span>/);
  for (const key of ['scannerProfileNeedsScan','incomplete','inventoryChanged','scannerGeneratedLockfileWarning']) {
    const message = run(`esc(t('${key}'))`);
    assert.equal(html.split(message).length - 1, 1, key);
  }
  assert.doesNotMatch(html, /class="(?:scanner-policy-notice|notice(?: info)?)"/);
  assert.match(html, /<span class="pill partial">Partial<\/span>/);
  assert.match(html, /role="status">Assessment completed partially<\/div>/);
  assert.match(html, /3 of 3 steps finished/);
  assert.match(run('workflowRun(state.projects[0],workflow)'), /data-notice-group="run:run-1"/);
  run(`dismissedRuns.add(workflow.id); renderProject('p')`);
  assert.match(run(`$('#main').innerHTML`), /Assessment notices/);
  assert.doesNotMatch(run(`$('#main').innerHTML`), /data-sync-run=/);
});

test('notice groups disappear when reassessed and distinguish scoped failures and changed components', () => {
  const run = app();
  assessmentNoticeFixture(run);
  run(`
    workflow.status = 'complete';
    workflow.scanner_jobs = [];
    state.projects[0].scanner_profiles = {};
    state.projects[0].assessed_revision = 2;
  `);
  assert.equal(run('projectAssessmentNotices(state.projects[0])'), '');
  run(`
    workflow.mode = 'code';
    workflow.status = 'failed';
    state.projects[0].assets = [{id:'a', needs_assessment:true}];
  `);
  let html = run('projectAssessmentNotices(state.projects[0])');
  assert.match(html, /2 notices/);
  assert.match(html, /The latest code scan is incomplete/);
  assert.match(html, /The tech stack needs reassessment/);
  assert.doesNotMatch(html, /The latest full-project assessment is incomplete|Inventory has changed since/);
  run(`workflow.mode = 'auto'; workflow.selection = {assets:[]}`);
  html = run('projectAssessmentNotices(state.projects[0])');
  assert.match(html, /The latest scoped assessment is incomplete/);
  assert.doesNotMatch(html, /The latest code scan is incomplete/);
});

test('scanner history notices retain warnings and counts in both languages and escape inserted text', () => {
  const run = app();
  workflowFixture(run);
  run(`Object.assign(workflow, {status:'complete', scanner_jobs:[{generated_lockfile:true}], scanners_completed:0, retained_scanner_findings:1001})`);
  let html = run('scannerRunSummary(workflow)');
  assert.match(html, /<details class="assessment-notices" data-notice-group="run:run-1"\s*>/);
  assert.match(html, /Scanner notices[^]*3 notices/);
  assert.match(html, /No scanner completed/);
  assert.match(html, /1,001 previous scanner findings retained/);
  run(`lang = 'ja'`);
  html = run('scannerRunSummary(workflow)');
  assert.match(html, /スキャナの注意事項[^]*3件/);
  assert.match(html, /生成したロックファイル/);
  assert.match(html, /以前の検出結果1,001件/);
  html = run(`assessmentNoticesHTML('<SCRIPT>', 'scannerNotices', [{title:'noticeGeneratedLockfile', message:'<IMG SRC="test">'}])`);
  assert.doesNotMatch(html, unexpectedHTMLTag);
  assert.match(html, /data-notice-group="&lt;SCRIPT&gt;"/);
  assert.match(html, /&lt;IMG SRC=&quot;test&quot;&gt;/);
  assert.match(html, /assessment-notice-count">1件/);
});

test('notice expansion survives redraws and polling but resets on navigation and for a new run', () => {
  const run = app();
  assessmentNoticeFixture(run);
  run(`
    const toggleNotice = (key, open, isConnected = true) => document.captureListeners.toggle.forEach(callback => callback({target:{
      matches:selector => selector === 'details[data-notice-group]',
      dataset:{noticeGroup:key}, open, isConnected,
    }}));
    toggleNotice('project:p:2:run-1', true);
    renderProject('p');
  `);
  assert.match(run(`$('#main').innerHTML`), /data-notice-group="project:p:2:run-1" open/);
  run(`renderProject('p')`);
  assert.match(run(`$('#main').innerHTML`), /data-notice-group="project:p:2:run-1" open/);
  run(`
    toggleNotice('run:run-1', true);
    workflow.status = 'running';
    const panels = [true, false].map(show => ({
      dataset:{syncProjectId:'p',syncRun:'run-1', workflowNotices:String(show)}, innerHTML:'', querySelector:() => null,
    }));
    document.querySelectorAll = selector => selector === '[data-sync-run]' ? panels : [];
    updateSyncPanels();
  `);
  assert.match(run('panels[0].innerHTML'), /data-notice-group="run:run-1" open/);
  assert.doesNotMatch(run('panels[1].innerHTML'), /assessment-notices|may differ from deployed/);
  run(`toggleNotice('project:p:2:run-1', false, false)`);
  assert.equal(run(`expandedNoticeGroups.has('project:p:2:run-1')`), true);
  run(`toggleNotice('project:p:2:run-1', false)`);
  assert.doesNotMatch(run('projectAssessmentNotices(state.projects[0])'), / open/);
  run(`
    const noticeGroup = {dataset:{noticeGroup:'project:p:2:run-1'}, open:false};
    const summary = {parentElement:noticeGroup};
    const clickNotice = () => document.captureListeners.click.forEach(callback => callback({
      type:'click', target:{closest:selector => selector === '.assessment-notices > summary' ? summary : null},
    }));
    clickNotice();
  `);
  assert.match(run('projectAssessmentNotices(state.projects[0])'), / open/);
  run(`noticeGroup.open = true; clickNotice()`);
  assert.doesNotMatch(run('projectAssessmentNotices(state.projects[0])'), / open/);
  run(`toggleNotice('project:p:2:run-1', true); workflow.id = 'run-2'`);
  assert.doesNotMatch(run('projectAssessmentNotices(state.projects[0])'), / open/);
  run(`location.hash = '#activity'; window.listeners.hashchange()`);
  assert.equal(run('expandedNoticeGroups.size'), 0);
});

test('polling preserves paused and finished workflow panels until their details are toggled',()=>{
  for (const status of ['paused', 'partial']) {
    const run=app();workflowFixture(run);
    run(`workflow.status=${JSON.stringify(status)};state={projects:[{...project,runs:[workflow]}]};var panel={dataset:{syncProjectId:'p',syncRun:'run-1'},innerHTML:'existing DOM',querySelector:()=>null};document.querySelectorAll=()=>[panel];updateSyncPanels()`);
    assert.equal(run('panel.innerHTML'),'existing DOM');
    run(`toggleWorkflow('run-1')`);
    assert.match(run('panel.innerHTML'),/Show less/);
  }
});

test('live workflow updates preserve the log scroll position and keyboard focus', () => {
  const run = app();
  workflowFixture(run);
  run(`
    state = {projects:[{...project,runs:[workflow]}]};
    const originalLogs = {scrollTop:148};
    const updatedLogs = {scrollTop:0,focus(options){this.focusOptions = options;}};
    let refreshed = false;
    const panel = {
      dataset:{syncProjectId:'p',syncRun:'run-1'},
      set innerHTML(value) {refreshed = true;},
      querySelector(selector) {
        if (selector === '.workflow-logs') return refreshed ? updatedLogs : originalLogs;
        return null;
      },
    };
    document.activeElement = originalLogs;
    document.querySelectorAll = () => [panel];
    updateSyncPanels();
  `);
  assert.equal(run('updatedLogs.scrollTop'), 148);
  assert.equal(run('updatedLogs.focusOptions.preventScroll'), true);
});
