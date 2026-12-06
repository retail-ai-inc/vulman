import { credentialLabels, credentialSettingsHTML, setCredentialVisibility } from './credentials.js';
import { cacheMetricsHTML, cacheUsageHTML, cveDatabaseSettingsHTML, localDatabaseSettings, localDatabaseSettingsHTML, nvdDatabaseSettingsHTML, osvDatabaseSettingsHTML, updateCacheMetrics } from './databases.js';
import { checkScanner, scannerCheckResults, scannerDefinitions, scannerSettingsHTML, updateRepositoryProfileVisibility } from './scanners.js';
import { invoke } from '../shared/bridge.js';
import { githubTokenSettingsHash } from '../shared/constants.js';
import { $, $$, esc } from '../shared/dom.js';
import { formatError, formatLocale, languageOptions, t } from '../shared/i18n.js';
import { refresh, render } from '../shared/lifecycle.js';
import { credentialUI, projectUI, session } from '../shared/state.js';
import { confirmAction, field, heading, toast } from '../shared/view.js';

function sourceSettingsHTML(settings) {
  const sources = [
    ['nvd', 'NIST NVD', 'discovery', 'nvdEndpoint'],
    ['cve', 'CVE Program', 'enrichment', 'cveEndpoint'],
    ['osv', 'OSV.dev', 'packageMatching', 'osvEndpoint'],
  ];

  return `<section class="settings-section"><h3>${t('sourceSettings')}</h3><p>${t('sourceSettingsHint')}</p>
    <div class="source-settings-list">${sources.map(([name, label, description, endpoint]) => `<div class="source-settings-row">
      <label class="check-row source-option"><input type="checkbox" name="source_${name}" ${settings.sources[name] ? 'checked' : ''}><span><strong>${label}</strong><small>${t(description)}</small></span></label>
      ${field(name + '_url', endpoint, settings[name + '_url'], 'url', 'required')}
    </div>`).join('')}</div>
  </section>`;
}

function providerOptions(selected){return ['public','openai','claude'].map(v=>`<option value="${v}" ${selected===v?'selected':''}>${t(v)}</option>`).join('');}

function cacheSettingsHTML(){
  const stats=session.workspace.cache_stats||{},settings=session.workspace.settings,locale=formatLocale(),number=n=>Number(n||0).toLocaleString(locale);
  const entries=settings.cache_max_entries||10000,mib=settings.cache_max_mib||512;
  const capacity=t('cacheCapacity').replace('{entries}',number(entries)).replace('{mib}',number(mib));
  return `<section class="api-cache-settings"><h3>${t('cacheSettings')}</h3><p>${t('cacheHint')}</p><p>${t('cacheScopeHint')}</p><div class="form-grid"><label><span>${t('cacheHours')}</span><input name="cache_hours" type="number" min="1" max="168" step="1" required value="${esc(settings.cache_hours||6)}"></label><label><span>${t('cacheMaxEntries')}</span><input name="cache_max_entries" type="number" min="100" max="1000000" step="1" required value="${esc(entries)}"></label><label><span>${t('cacheMaxMiB')}</span><input name="cache_max_mib" type="number" min="16" max="4096" step="1" required value="${esc(mib)}"></label><div class="cache-stats" id="cache-usage">${cacheUsageHTML(stats)}</div></div><div class="cache-metrics" id="cache-metrics">${cacheMetricsHTML(stats)}</div><p class="form-note">${t('cacheStatsHint')}</p><p class="form-note">${esc(capacity)}</p><p class="form-note">${t('cacheLimitsHint')}</p><div class="api-cache-actions"><button type="button" class="button danger small" data-action="clear-api-response-cache">${t('clearAPIResponseCache')}</button></div><p class="form-note">${t('apiCacheClearHint')}</p></section>`;
}

async function clearAPIResponseCache(button) {
  if (button.disabled) return false;
  button.disabled = true;
  try {
    if (!(await confirmAction(t('clearAPIResponseCacheConfirm')))) return false;
    const directory = session.workspace.data_directory;
    const workspace = session.workspace.version?.split(':', 1)[0];
    const stats = await invoke('ClearAPIResponseCache');
    if (session.workspace.data_directory === directory && session.workspace.version?.split(':', 1)[0] === workspace) {
      session.workspace.cache_stats = stats;
      updateCacheMetrics(stats);
      toast(t('apiResponseCacheCleared'));
    }
    return true;
  } finally {
    button.disabled = false;
  }
}

function advancedSettingsHTML() {
  return `<details class="settings-section advanced-settings" id="advanced-settings"><summary>${t('advancedSettings')}</summary><div class="advanced-settings-content">${cacheSettingsHTML()}</div></details>`;
}

function revealInvalidAdvancedSetting(event) {
  const section = event.target.closest('.advanced-settings');
  if (section) section.open = true;
}

function storagePathsHTML() {
  const paths = session.workspace.storage_paths || {};
  const databases = [
    ['databaseFile', paths.database],
    ['infraDatabase', paths.infrastructure],
    ...Object.entries(localDatabaseSettings).map(([source, settings]) => [settings.file, session.workspace[source + '_database']?.path, source]),
  ];
  const row = ([label, path, source]) => `<div><dt>${esc(t(label))}</dt><dd><code${source ? ` data-catalog-path="${source}"` : ''}>${esc(path || '—')}</code></dd></div>`;

  return `<dl class="storage-paths database-paths">${databases.map(row).join('')}</dl><dl class="storage-paths storage-key-path">${row(['keyFile', paths.key])}</dl>`;
}

async function browseFolder(input, title, directory = input.value) {
  const chosen = await invoke('ChooseFolder', t(title), directory);
  if (chosen && input.isConnected) {
    input.value = chosen;
    if (input.name === 'local_path') updateRepositoryProfileVisibility(input);
  }
}

function storageDirectoryHTML() {
  const warning = session.workspace.storage_warning;
  return `<div class="storage-directory">
    <label for="data-directory"><span>${t('dataDirectory')}</span></label>
    <div class="folder-picker storage-directory-controls">
      <input id="data-directory" value="${esc(session.workspace.data_directory||'')}" aria-describedby="data-directory-hint">
      <button type="button" class="button secondary" data-action="browse-data-directory">${t('browseFolder')}</button>
      <button type="button" class="button secondary" data-action="use-data-directory">${t('useDataDirectory')}</button>
      ${session.workspace.data_directory !== session.workspace.default_data_directory ? `<button type="button" class="button secondary" data-action="reset-data-directory">${t('resetDataDirectory')}</button>` : ''}
    </div>
    <p class="form-note" id="data-directory-hint">${t('dataDirectoryHint')}</p>
    <p class="notice" id="data-directory-status" role="status" ${warning?'':'hidden'}>${warning?esc(t(warning)):''}</p>
  </div>`;
}

async function changeDataDirectory(directory) {
  if (session.changingDataDirectory) return;
  const form = $('#settings-form');
  if ($('button[type="submit"]', form)?.disabled) return;
  const previousDirectory = session.workspace.data_directory;
  session.changingDataDirectory = true;
  const buttons = $$('button:not(:disabled)', form);
  for (const button of buttons) button.disabled = true;
  const status = $('#data-directory-status');
  status.textContent = t('changingDataDirectory');
  status.hidden = false;
  try {
    await invoke('ChangeDataDirectory', directory);
    await refresh(false);
    if (session.workspace.data_directory !== previousDirectory) {
      projectUI.tokenSetup = null;
      projectUI.deleteDraft = null;
    }
    const storage = $('.storage-directory');
    if (storage && session.workspace.data_directory === previousDirectory) storage.outerHTML = storageDirectoryHTML();
    else render();
    toast(t(session.workspace.storage_warning || 'dataDirectoryChanged'), Boolean(session.workspace.storage_warning));
  } catch (err) {
    status.textContent = formatError(err);
  } finally {
    session.changingDataDirectory = false;
    for (const button of buttons) button.disabled = false;
  }
}

function renderSettings(){const s=session.workspace.settings;credentialUI.clearing=new Set();scannerCheckResults.clear();$('#main').innerHTML=heading(t('settings'),t('settingsSub'))+`<form id="settings-form" class="settings-layout panel"><section class="settings-section"><h3>${t('general')}</h3><div class="form-grid"><label><span>${t('uiLanguage')}</span><select name="language">${languageOptions()}</select></label></div></section>${sourceSettingsHTML(s)}${cveDatabaseSettingsHTML()}${nvdDatabaseSettingsHTML()}${osvDatabaseSettingsHTML()}${localDatabaseSettingsHTML('epss')}${credentialSettingsHTML()}<section class="settings-section"><h3>${t('aiSettings')}</h3><p>${t('aiSettingsHint')}</p><div class="form-grid"><label><span>${t('defaultProvider')}</span><select name="ai_provider">${providerOptions(s.ai_provider)}</select></label><div></div>${field('openai_model','openaiModel',s.openai_model,'text','placeholder="e.g. a model ID enabled for your API account"')}${field('claude_model','claudeModel',s.claude_model,'text','placeholder="e.g. a model ID enabled for your API account"')}</div></section><section class="settings-section"><h3>${t('scannerSettings')}</h3><p>${t('scannerSettingsHint')}</p><div class="form-grid scanner-settings-grid">${scannerSettingsHTML(s.scanners)}</div></section><section class="settings-section"><h3>${esc(t('fileDatabases'))}</h3><p class="storage-note">${t('storageNote')}</p>${storageDirectoryHTML()}${storagePathsHTML()}</section>${advancedSettingsHTML()}<div class="settings-actions"><button class="button primary" type="submit">${t('saveSettings')}</button><span class="form-error" id="settings-error"></span></div></form>`;$('#settings-form').addEventListener('submit',saveSettings);$('#settings-form').addEventListener('invalid',revealInvalidAdvancedSetting,true);$$('[data-scanner-check]:checked').forEach(checkScanner);}

async function saveSettings(e) {
  e.preventDefault();
  if (session.changingDataDirectory) return;
  const form = e.target, submit = $('button[type="submit"]', form);
  const tokenSetup = location.hash === githubTokenSettingsHash ? projectUI.tokenSetup : null;
  submit.disabled = true;
  const body = {...session.workspace.settings, sources:{}, scanners:{}, tokens:{}, clear_tokens:[...credentialUI.clearing]};
  for (const key of ['language','nvd_url','cve_url','osv_url','ai_provider','openai_model','claude_model']) body[key] = form.elements[key].value.trim();
  if (form.elements.osv_update_schedule) {
    body.osv_update_schedule = form.elements.osv_update_schedule.value;
    body.osv_ecosystems = $$('[data-osv-ecosystem]:checked', form).map(input => input.value);
  }

  if (form.elements.epss_update_schedule) body.epss_update_schedule=form.elements.epss_update_schedule.value;
  if (form.elements.nvd_update_schedule) body.nvd_update_schedule = form.elements.nvd_update_schedule.value;
  if (form.elements.cve_update_schedule) body.cve_update_schedule = form.elements.cve_update_schedule.value;
  for (const key of ['cache_hours','cache_max_entries','cache_max_mib']) body[key] = Number(form.elements[key].value);
  for (const key of ['nvd','cve','osv']) body.sources[key] = form.elements['source_'+key].checked;
  for (const {id} of scannerDefinitions()) body.scanners[id] = form.elements['scanner_'+id].checked;
  for (const key of Object.keys(credentialLabels)) body.tokens[key] = form.elements['token_'+key].value.trim();
  for (const field of $$('.credential-field', form)) setCredentialVisibility(field, false);
  try {
    await invoke('SaveSettings', body);
    for (const key of Object.keys(credentialLabels)) form.elements['token_'+key].value = '';
    await refresh();
    if (body.tokens.github && tokenSetup && projectUI.tokenSetup === tokenSetup && location.hash === githubTokenSettingsHash) {
      location.hash = tokenSetup.returnHash;
    }
    toast(t('saved'));
  } catch (err) {
    const error = $('#settings-error');
    if (error) error.textContent = formatError(err);
    else toast(formatError(err), true);
  } finally {
    submit.disabled = false;
  }
}

export { browseFolder, changeDataDirectory, clearAPIResponseCache, providerOptions, renderSettings };
