// Shared, dependency-free UI harness for tests and synthetic benchmarks.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {uiTestSource} = require('./ui-test-source.cjs');
const {uiRoot, localesPath} = require('./paths.cjs');
const bundledLocalizations = Object.fromEntries(
  fs.readdirSync(localesPath).filter(name => name.endsWith('.json')).map(name => [
    path.basename(name, '.json'), JSON.parse(fs.readFileSync(path.join(localesPath, name), 'utf8')),
  ]),
);

function createUIContext(byName) {
  const elements = new Map();
  const document = {
    documentElement: {lang:'en'},
    querySelector(selector) {
      if (!elements.has(selector)) elements.set(selector, {listeners:{}, querySelector() {return null;}, querySelectorAll() {return [];}, addEventListener(type,callback) {this.listeners[type]=callback;}, setAttribute(name,value) {this[name]=value;}, insertAdjacentHTML(position,html) {this.insertedHTML=html;}, innerHTML:''});
      return elements.get(selector);
    },
    querySelectorAll() {return [];},
    listeners:{},
    captureListeners:{},
    addEventListener(type,callback,capture) {
      if (capture) (this.captureListeners[type] ||= []).push(callback);
      else this.listeners[type]=callback;
    }
  };
  const window = {listeners:{}, scrollTo() {}, addEventListener(type,callback) {this.listeners[type]=callback;}};
  const frames = new Map();
  const timers = new Map();
  const intervals = [];
  let elapsed = 0, nextTimer = 0;
  let nextFrame = 0;
  return vm.createContext({
    document, window, history:{scrollRestoration:'auto'}, location:{hash:'#project/p'}, URL, Call:{ByName:byName}, bundledLocalizations,
    setTimeout(callback, delay = 0) {const id = ++nextTimer; timers.set(id, {callback, at:elapsed + delay}); return id;},
    clearTimeout(id) {timers.delete(id);},
    intervals,
    setInterval(callback, milliseconds) {intervals.push({callback, milliseconds}); return intervals.length;},
    advanceTimers(milliseconds) {
      const until = elapsed + milliseconds;
      while (true) {
        const next = [...timers].filter(([, timer]) => timer.at <= until).sort((a, b) => a[1].at - b[1].at)[0];
        if (!next) break;
        const [id, timer] = next;
        timers.delete(id);
        elapsed = timer.at;
        timer.callback();
      }
      elapsed = until;
    },
    requestAnimationFrame(callback) {const id = ++nextFrame; frames.set(id, callback); return id;},
    cancelAnimationFrame(id) {frames.delete(id);},
    paintFrame() {const callbacks = [...frames.values()]; frames.clear(); callbacks.forEach(callback => callback());},
  });
}

function app(byName, sourcePath = path.join(uiRoot, 'app.js')) {
  const context = createUIContext(byName);
  const source = uiTestSource(sourcePath);
  vm.runInContext(source,context,{filename:sourcePath});
  vm.runInContext('localizations = bundledLocalizations', context);
  return expression => vm.runInContext(expression,context);
}

module.exports = {app, bundledLocalizations, createUIContext};
