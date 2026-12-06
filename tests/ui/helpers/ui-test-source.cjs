// Compatibility source for existing VM tests and synthetic benchmarks only.
// Production loads app.js and its imports directly as native ES modules.
const fs = require('node:fs');
const path = require('node:path');
const {uiRoot} = require('./paths.cjs');

const legacyStateBindings = {
  clearing:['credentialUI','clearing'],
  state:['session','workspace'],
  lang:['session','language'],
  localizations:['session','localizations'],
  toastTimer:['session','toastTimer'],
  pendingPageRender:['session','pendingPageRender'],
  pollPending:['session','pollPending'],
  changingDataDirectory:['session','changingDataDirectory'],
  componentDraft:['projectUI','componentDraft'],
  syncAllSeverity:['projectUI','syncAllSeverity'],
  newProjectReturnHash:['projectUI','newProjectReturnHash'],
  projectTokenSetup:['projectUI','tokenSetup'],
  projectDeleteDraft:['projectUI','deleteDraft'],
  lockfileOptionsContext:['projectUI','lockfileOptionsContext'],
  projectTab:['projectUI','tab'],
  currentFinding:['findingUI','current'],
  adviceRequestSequence:['findingUI','adviceRequestSequence'],
  findingsPage:['findingUI','page'],
  pendingFindingSearch:['findingUI','pendingSearch'],
  findingQueryCache:['findingUI','queryCache'],
  filter:['findingUI','filter'],
  epssDetailRequest:['findingUI','epssDetailRequest'],
  priorityPreviewRequest:['findingUI','priorityPreviewRequest'],
  cloudConnection:['cloudUI','connection'],
  cloudAccessReport:['cloudUI','accessReport'],
  cloudBusy:['cloudUI','busy'],
  cloudRequest:['cloudUI','request'],
  cloudScope:['cloudUI','scope'],
  cloudOAuthSetup:['cloudUI','oauthSetup'],
  cloudServiceAccountSetup:['cloudUI','serviceAccountSetup'],
  infrastructureState:['infrastructureUI','snapshot'],
  infrastructureLoaded:['infrastructureUI','loaded'],
  infrastructurePending:['infrastructureUI','pending'],
  infrastructureWorkspace:['infrastructureUI','workspace'],
  infrastructureSelected:['infrastructureUI','selected'],
  infrastructureRequest:['infrastructureUI','request'],
  infrastructureImagePage:['infrastructureUI','imagePage'],
  infrastructureFilter:['infrastructureUI','filter'],
  infrastructurePage:['infrastructureUI','page'],
  publicInventoryCache:['exposureUI','inventoryCache'],
  publicInventoryRequest:['exposureUI','inventoryRequest'],
  publicInventoryPage:['exposureUI','inventoryPage'],
  publicInventorySearch:['exposureUI','inventorySearch'],
  publicInventoryTimer:['exposureUI','inventoryTimer'],
  publicInventoryProject:['exposureUI','inventoryProject'],
  tcpScanCache:['exposureUI','scanCache'],
  tcpScanRequest:['exposureUI','scanRequest'],
  tcpScanPage:['exposureUI','scanPage'],
  tcpScanProject:['exposureUI','scanProject'],
  tcpScanDraft:['exposureUI','scanDraft'],
  networkMapCache:['mapUI','cache'],
  networkMapRequest:['mapUI','request'],
  networkMapTimer:['mapUI','timer'],
  networkMapFilter:['mapUI','filter'],
  networkMapZoom:['mapUI','zoom'],
  networkMapFocus:['mapUI','focus'],
  networkMapTool:['mapUI','tool'],
  networkMapLinkSelection:['mapUI','linkSelection'],
  networkMapSecurity:['mapUI','security'],
  networkMapSecurityRequest:['mapUI','securityRequest'],
  networkMapSecurityPending:['mapUI','securityPending'],
  networkMapSecurityError:['mapUI','securityError'],
  networkMapSecuritySelection:['mapUI','securitySelection'],
  networkMapSecurityFilter:['mapUI','securityFilter'],
  networkMapChangeFilter:['mapUI','changeFilter'],
  networkMapChangePage:['mapUI','changePage'],
  networkMapChangesTimer:['mapUI','changesTimer'],
  networkMapPathState:['mapUI','pathState'],
  networkMapPathSequence:['mapUI','pathSequence'],
  networkMapPathScope:['mapUI','pathScope'],
};

function uiTestSource(sourcePath = path.join(uiRoot, 'app.js')) {
  const visited = new Set(), sources = [];
  function visit(file) {
    file = path.resolve(file);
    if (visited.has(file)) return;
    visited.add(file);
    const source = fs.readFileSync(file, 'utf8');
    for (const match of source.matchAll(/^import\s+.*?from\s+['"]([^'"]+)['"];?$/gm)) {
      if (match[1] === '/wails/runtime.js') continue;
      if (!match[1].startsWith('.')) throw new Error('Unexpected UI import: ' + match[1]);
      visit(path.resolve(path.dirname(file), match[1]));
    }
    sources.push('// ' + path.basename(file) + '\n' + source
      .replace(/^import .*$/gm, '')
      .replace(/^export \{[^\n]*\};?$/gm, '')
      .replace(/^export /gm, '')
      .replace(/boot\(\);\s*$/, ''));
  }
  visit(sourcePath);
  // Earlier monolithic app.js snapshots remain usable by benchmark-ui.cjs.
  if (visited.size === 1) return sources.join('\n');
  const aliases = Object.entries(legacyStateBindings).map(([name,[group,key]]) =>
    'Object.defineProperty(globalThis,' + JSON.stringify(name) +
    ',{configurable:true,get:()=>'+group+'.'+key+',set:value=>{'+group+'.'+key+'=value}});');
  return sources.join('\n') + '\n' + aliases.join('\n');
}

module.exports = {uiTestSource};

