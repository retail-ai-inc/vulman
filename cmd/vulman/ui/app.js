// Native ES modules: initialize dependencies before registering events or polling.
// Features share UI drafts/cursors; encrypted persistence stays in the desktop bridge.
import { boot, refreshWorkspace, renderPage } from './application.js';
import { bindUIEvents } from './events.js';
import { pollInfrastructureState } from './infrastructure/index.js';
import { connectUI } from './shared/lifecycle.js';

connectUI({refresh:refreshWorkspace, render:renderPage, pollInfrastructure:pollInfrastructureState});
bindUIEvents();
boot();
