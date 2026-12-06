import { Call } from '/wails/runtime.js';

function invoke(method, ...args) {
  return Call.ByName('main.Desktop.' + method, ...args);
}

export { invoke };
