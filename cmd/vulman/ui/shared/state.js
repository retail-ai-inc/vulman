import { defaultLanguage } from './constants.js';

// UI-only state, grouped by owner. Persisted data still goes through the desktop bridge.
export const credentialUI = {
  clearing: new Set(),
};

export const session = {
  workspace: undefined,
  language: defaultLanguage,
  localizations: {},
  toastTimer: undefined,
  pendingPageRender: 0,
  pollPending: false,
  changingDataDirectory: false,
};

export const projectUI = {
  componentDraft: null,
  syncAllSeverity: '',
  newProjectReturnHash: '',
  tokenSetup: null,
  deleteDraft: null,
  lockfileOptionsContext: null,
  tab: 'vulnerabilities',
};

export const findingUI = {
  current: undefined,
  adviceRequestSequence: 0,
  page: 1,
  pendingSearch: 0,
  queryCache: null,
  filter: {search:'',severity:'',project:'',match:'',stack:''},
  epssDetailRequest: 0,
  priorityPreviewRequest: 0,
};

export const cloudUI = {
  connection: null,
  accessReport: null,
  busy: null,
  request: 0,
  scope: '',
  oauthSetup: null,
  serviceAccountSetup: null,
};

export const infrastructureUI = {
  snapshot: {projects:[], findings:[], version:''},
  loaded: false,
  pending: false,
  workspace: '',
  selected: '',
  request: 0,
  imagePage: 1,
  filter: {search:'', severity:'', verification:'', category:''},
  page: 1,
};

export const exposureUI = {
  inventoryCache: null,
  inventoryRequest: 0,
  inventoryPage: 1,
  inventorySearch: '',
  inventoryTimer: undefined,
  inventoryProject: '',
  scanCache: null,
  scanRequest: 0,
  scanPage: 1,
  scanProject: '',
  scanDraft: null,
};

export const mapUI = {
  cache: null,
  request: 0,
  timer: null,
  filter: {search:'',kind:'',evidence:'',grouped:true},
  zoom: .85,
  focus: null,
  tool: 'coverage',
  linkSelection: null,
  security: null,
  securityRequest: 0,
  securityPending: '',
  securityError: '',
  securitySelection: null,
  securityFilter: {severity:'',findingsOnly:false},
  changeFilter: {search:'',status:'',type:''},
  changePage: 1,
  changesTimer: null,
  pathState: null,
  pathSequence: 0,
  pathScope: 0,
};

