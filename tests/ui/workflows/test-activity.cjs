const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');
const {workflowFixture} = require('../helpers/fixtures.cjs');

test('only interrupted, partial, and failed activity entries offer deletion in English and Japanese',()=>{
  const run=app();workflowFixture(run);
  run(`workflow.project_id='p';workflow.project_name='Project One'`);
  for(const status of ['interrupted','partial','failed']){
    run(`workflow.status=${JSON.stringify(status)}`);
    assert.match(run('activityList([workflow])'),/data-action="delete-activity" data-id="p" data-run="run-1">Delete activity/);
  }
  for(const status of ['running','complete','pending','']){
    run(`workflow.status=${JSON.stringify(status)}`);
    assert.doesNotMatch(run('activityList([workflow])'),/data-action="delete-activity"/);
  }
  run(`lang='ja';workflow.status='partial'`);
  assert.match(run('activityList([workflow])'),/>履歴を削除<\/button>/);
});

test('deleting activity requires confirmation and leaves running and completed entries protected',async()=>{
  const run=app();workflowFixture(run);
  run(`state={projects:[{...project,runs:[workflow]}]};var calls=0,prompts=0;confirmAction=()=>{prompts++;return true};invoke=async()=>{calls++}`);
  assert.equal(await run(`deleteActivity('p','run-1')`),false);
  run(`workflow.status='complete'`);
  assert.equal(await run(`deleteActivity('p','run-1')`),false);
  assert.equal(await run(`deleteActivity('wrong-project','run-1')`),false);
  assert.equal(run('prompts'),0);
  run(`workflow.status='interrupted';confirmAction=()=>{prompts++;return false}`);
  assert.equal(await run(`deleteActivity('p','run-1')`),false);
  assert.equal(run('prompts'),1);assert.equal(run('calls'),0);
  assert.equal(run('state.projects[0].runs.length'),1);
});

test('deleting activity refreshes history while keeping filters and handles a rejected request',async()=>{
  const run=app();workflowFixture(run);
  run(`workflow.status='partial';state={projects:[{...project,runs:[workflow]}]};filter.search='keep';expandedRuns.add('run-1');dismissedRuns.add('run-1');var calls=[],refreshes=0,notice='';confirmAction=()=>true;invoke=async()=>{throw new Error('Cannot delete')};refresh=async()=>{refreshes++};toast=message=>notice=message`);
  await assert.rejects(run(`deleteActivity('p','run-1')`),/Cannot delete/);
  assert.equal(run('refreshes'),0);assert.equal(run(`expandedRuns.has('run-1')`),true);
  assert.equal(run(`dismissedRuns.has('run-1')`),true);
  run(`invoke=async(...args)=>calls.push(args)`);
  assert.equal(await run(`deleteActivity('p','run-1')`),true);
  assert.deepEqual(JSON.parse(run('JSON.stringify(calls)')),[['DeleteRun','p','run-1']]);
  assert.equal(run('refreshes'),1);assert.equal(run('notice'),'Activity deleted.');
  assert.equal(run('filter.search'),'keep');assert.equal(run(`expandedRuns.has('run-1')`),false);
  assert.equal(run(`dismissedRuns.has('run-1')`),false);
});
