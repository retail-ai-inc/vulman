const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');

test('reopening a long dialog resets its scroll and gives the content keyboard focus', () => {
  const run = app();
  run(`
    var focused = null;
    const body = {scrollTop:350,scrollHeight:1200,clientHeight:420,
      setAttribute(name,value){this[name]=value;},focus(options){focused=options;}};
    const dialog = {querySelector:selector=>selector === '.dialog-body' ? body : null,
      showModal(){this.open=true;body.scrollTop=350;}};
    showDialog(dialog);
  `);
  assert.equal(run('dialog.open'), true);
  assert.equal(run('body.scrollTop'), 0);
  assert.equal(run('body.tabindex'), '0');
  assert.equal(run('focused.preventScroll'), true);
  run(`body.scrollTop=800; showDialog(dialog)`);
  assert.equal(run('body.scrollTop'), 0);
});

test('dialog scrolling preserves explicit form autofocus and leaves short content unfocused', () => {
  const run = app();
  run(`
    var focused = 0, autofocus = {};
    const body = {scrollTop:100,scrollHeight:1200,clientHeight:420,setAttribute(){},focus(){focused++;}};
    const dialog = {querySelector:selector=>selector === '.dialog-body' ? body : autofocus,showModal(){}};
    showDialog(dialog);
  `);
  assert.equal(run('focused'), 0);
  assert.equal(run('body.scrollTop'), 0);
  run(`autofocus=null; body.scrollHeight=body.clientHeight; showDialog(dialog)`);
  assert.equal(run('focused'), 0);
});
