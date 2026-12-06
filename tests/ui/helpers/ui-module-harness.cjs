// Loads the shipped ES modules without flattening or exposing their bindings.
// Run with node --experimental-vm-modules; no package manager or browser needed.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {createUIContext, bundledLocalizations} = require('./ui-test-harness.cjs');
const {uiRoot} = require('./paths.cjs');

async function nativeApp(byName) {
  const calls = [];
  const workspace = {version:'initial', data_directory:'/isolated-ui-test', token_status:{}, settings:{language:'en', sources:{}, scanners:{}}, projects:[]};
  const context = createUIContext(async (name, ...args) => {
    calls.push({name, args});
    if (byName) return byName(name, ...args);
    if (name === 'main.Desktop.Localizations') return bundledLocalizations;
    if (name === 'main.Desktop.State') return workspace;
    throw new Error('Unexpected bridge call: ' + name);
  });
  context.location.hash = '#projects';
  const find = context.document.querySelector.bind(context.document);
  context.document.querySelector = selector => {
    if (selector === 'dialog[open]') return null;
    const element = find(selector);
    element.dataset ||= {};
    element.style ||= {};
    element.value ??= '';
    element.querySelector = query => context.document.querySelector(query);
    element.focus = () => {};
    element.showModal = () => {element.open = true;};
    element.close = () => {element.open = false; element.listeners.close?.();};
    return element;
  };
  const modules = new Map();
  const runtime = new vm.SyntheticModule(['Call'], function() {
    this.setExport('Call', context.Call);
  }, {context, identifier:'/wails/runtime.js'});

  function load(file) {
    file = path.resolve(file);
    if (!file.startsWith(uiRoot + path.sep)) throw new Error('Import outside UI assets');
    if (!modules.has(file)) modules.set(file, new vm.SourceTextModule(fs.readFileSync(file, 'utf8'), {context, identifier:file}));
    return modules.get(file);
  }
  const entry = load(path.join(uiRoot, 'app.js'));
  await entry.link((specifier, referencing) => {
    if (specifier === '/wails/runtime.js') return runtime;
    if (!specifier.startsWith('.')) throw new Error('Unexpected UI dependency: ' + specifier);
    return load(path.resolve(path.dirname(referencing.identifier), specifier));
  });
  await entry.evaluate();
  // boot() intentionally remains asynchronous, as it is in the WebView.
  await new Promise(resolve => setImmediate(resolve));
  return {
    context, calls, modules,
    module(name) {return modules.get(path.resolve(uiRoot, name)).namespace;},
  };
}

module.exports = {nativeApp, uiRoot};
