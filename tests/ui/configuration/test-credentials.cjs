const {test} = require('node:test');
const assert = require('node:assert/strict');
const {app, bundledLocalizations} = require('../helpers/ui-test-harness.cjs');

test('the credential eye reveals drafts and displays saved previews inside the field', async () => {
  const calls = [];
  const run = app((...args) => {
    calls.push(args);
    return Promise.resolve('0123456789xxxxWXYZ');
  });
  run(`
    var classes = () => {
      const values = new Set();
      return {
        add: value => values.add(value), remove: value => values.delete(value), contains: value => values.has(value),
        toggle: (value, enable) => enable ? values.add(value) : values.delete(value),
      };
    };
    var form = {querySelector: () => ({disabled:false})};
    var input = {type:'password', value:'draft key', placeholder:'••••••', dataset:{credentialSaved:'true'}, form, matches: selector => selector === '[data-credential-input]', focus(){},
      closest: selector => selector === '.credential-field' ? field : input};
    var preview = {textContent:'', classList:classes()};
    var attrs = {'aria-pressed':'false'};
    var eye = {
      dataset:{action:'toggle-credential', credentialToggle:'github'}, isConnected:true,
      getAttribute: name => attrs[name], setAttribute: (name,value) => {attrs[name] = value;},
      closest: selector => ({'[data-action]':eye, '.credential-field':field, form})[selector],
    };
    var remove = {dataset:{clearToken:'github'}, closest: selector => ({'[data-clear-token]':remove, '.credential-field':field})[selector]};
    var field = {classList:classes(), querySelector: selector => ({
      '[data-credential-input]':input, '[data-credential-toggle]':eye, '.credential-preview':preview, '[data-clear-token]':remove,
      '.credential-preview-inline':preview.classList.contains('credential-preview-inline') ? preview : null,
    })[selector]};
    var clickEye = () => document.listeners.click({target:eye});
    var press = (key, modifiers = {}) => {
      let prevented = false;
      document.listeners.keydown({target:input,key,...modifiers,preventDefault(){prevented = true;}});
      return prevented;
    };
  `);
  await run('clickEye()');
  assert.equal(run('input.type'), 'text');
  assert.equal(run('input.value'), 'draft key');
  await run('clickEye()');
  assert.equal(run('input.type'), 'password');
  assert.deepEqual(calls, []);
  run(`input.value = ''; document.listeners.input({target:input});`);
  assert.equal(run('input.type'), 'password');
  assert.equal(run('input.placeholder'), '');
  await run('clickEye()');
  assert.deepEqual(calls, [['main.Desktop.SavedCredentialPreview', 'github']]);
  assert.equal(run('preview.textContent'), '0123456789xxxxWXYZ');
  assert.equal(run('input.placeholder'), '');
  assert.equal(run('input.value'), '');
  assert.equal(run(`press('a', {metaKey:true})`), true);
  assert.equal(run(`field.classList.contains('credential-preview-selected')`), true);
  assert.equal(run(`press('Backspace')`), true);
  assert.equal(run(`clearing.has('github')`), true);
  assert.equal(run('preview.textContent'), '');
  run(`input.value = 'replacement'; document.listeners.input({target:input});`);
  assert.equal(run(`clearing.has('github')`), false);
  run(`input.value = ''; document.listeners.input({target:input});`);
  await run('clickEye()');
  await run('clickEye()');
  assert.equal(run('preview.textContent'), '');
  assert.equal(run('input.placeholder'), '••••••');
  assert.equal(run(`press('a', {ctrlKey:true})`), true);
  assert.equal(run(`press('Delete')`), true);
  assert.equal(run(`clearing.has('github')`), true);
  assert.equal(run('input.placeholder'), '');
  run(`input.value = 'replacement'; document.listeners.input({target:input}); input.value = ''; document.listeners.input({target:input});`);

  run(`var finishPreview; invoke = () => new Promise(resolve => {finishPreview = resolve}); var pending = clickEye();`);
  run(`input.value = 'replacement'; document.listeners.input({target:input}); finishPreview('0123456789xxxxWXYZ');`);
  await run('pending');
  assert.equal(run('input.type'), 'password');
  assert.equal(run('input.placeholder'), '');
  assert.equal(run('preview.textContent'), '');
  assert.equal(run('input.value'), 'replacement');

  await run(`document.listeners.click({target:remove});`);
  assert.equal(run('input.value'), '');
  assert.equal(run('input.placeholder'), '');
  assert.equal(run('preview.textContent'), '');
  assert.equal(run(`clearing.has('github')`), true);
});
