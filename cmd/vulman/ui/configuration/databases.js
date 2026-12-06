import { $, $$, esc, icon, route } from '../shared/dom.js';
import { fmtDate, formatLocale, localize, messageText, t, validDate } from '../shared/i18n.js';
import { scopeSearchHTML } from '../shared/scope-picker.js';
import { session } from '../shared/state.js';
import { pill, showDialog } from '../shared/view.js';
import { queuedWorkflow } from '../workflows.js';

const dismissedDatabaseWarnings = new Set();

const databaseWarningAgeDays = 7;

function databaseLabel(source) {
  if (source === 'epss') return t('epssDBTitle');
  if (source === 'osv' || source.startsWith('osv:')) return t('osvDBTitle') + (source.startsWith('osv:') ? ' · ' + source.slice(4) : '');

  return source === 'nvd' ? t('queueNVDLabel') : source === 'cve' ? t('queueCVELabel') : source;
}

function databaseProgressNumber(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

function databaseProgressBar(label, current = 0, total = 0) {
  const attributes = total > 0 ? `max="${total}" value="${Math.min(current, total)}"` : '';
  return `<progress class="database-update-progress" ${attributes} aria-label="${esc(label)}"></progress>`;
}

function databaseUpdateProgressHTML(source, stats = {}) {
  const phase = stats.phase;
  const title = databaseLabel(source);
  const phaseKey = source === 'epss' ? 'epssDBPhase_' : source === 'nvd' ? 'nvdDBPhase_' : source.startsWith('osv') ? 'osvDBPhase_' : 'cveDBPhase_';
  const label = t(phaseKey + (phase || 'checking'));
  const parts = [];
  let progress = '';

  if (phase === 'downloading') {
    const downloaded = databaseProgressNumber(stats.downloaded);
    const total = databaseProgressNumber(stats.download_total);
    const doneMiB = (downloaded / 1048576).toLocaleString(formatLocale(), {minimumFractionDigits:1, maximumFractionDigits:1});
    const totalMiB = (total / 1048576).toLocaleString(formatLocale(), {minimumFractionDigits:1, maximumFractionDigits:1});
    const text = total > 0 ? t('queueDownloadBytes').replace('{done}', doneMiB).replace('{total}', totalMiB) : t('queueDownloadedBytes').replace('{done}', doneMiB);
    const percent = total > 0 ? ` · ${Math.min(100, Math.floor(downloaded / total * 100))}%` : '';

    progress = databaseProgressBar(title + ' · ' + label, downloaded, total);
    parts.push(text + percent);
  } else if (phase === 'importing') {
    const imported = databaseProgressNumber(stats.imported);
    const total = databaseProgressNumber(stats.import_total);
    const countKey = source === 'cve' ? 'queueArchiveEntries' : 'queueImportedRecords';
    const text = total > 0 ? t(countKey + 'Total').replace('{done}', cacheNumber(imported)).replace('{total}', cacheNumber(total)) : t(countKey).replace('{done}', cacheNumber(imported));

    progress = databaseProgressBar(title + ' · ' + label, imported, total);
    parts.push(text);
  } else if (stats?.running) {
    progress = databaseProgressBar(title + ' · ' + label);
  }

  if (source === 'nvd' && stats.feed) {
    parts.unshift(stats.feed === 'dictionary' ? t('queueCPEFeed') : t('queueNVDFeed').replace('{feed}', stats.feed));
  }

  if (source.startsWith('osv') && stats.feed) parts.unshift(t('osvDBCurrentEcosystem').replace('{ecosystem}', stats.feed));

  const feedsDone = databaseProgressNumber(stats?.feeds_done);
  const feedsTotal = databaseProgressNumber(stats?.feeds_total);
  const feeds = (source === 'nvd' || source.startsWith('osv')) && stats.resumable && feedsTotal > 0 ? `<div class="database-feed-progress"><span>${esc(t(source.startsWith('osv') ? 'osvDBFeedProgress' : 'nvdDBFeedProgress').replace('{done}', cacheNumber(feedsDone)).replace('{total}', cacheNumber(feedsTotal)))}</span>${databaseProgressBar(title + ' · ' + t('queueFeedsProgress'), feedsDone, feedsTotal)}</div>` : '';

  if (!parts.length && !progress && !feeds) return '';

  return `<div class="database-update-details">${parts.length ? `<p>${esc(parts.join(' · '))}</p>` : ''}${progress}${feeds}</div>`;
}

function databaseWaitProgress(wait) {
  const baseStats = wait.source.startsWith('osv:') ? session.workspace?.osv_database : session.workspace?.[wait.source + '_database'];
  const ecosystem = wait.source.startsWith('osv:') ? wait.source.slice(4) : '';
  const item = ecosystem && baseStats?.ecosystems?.find(item => item.ecosystem === ecosystem);
  const stats = item ? {...(baseStats.feed === ecosystem ? baseStats : {}), ...item, feed:ecosystem} : baseStats;
  const phase = stats?.phase;
  const title = databaseLabel(wait.source);
  const phaseKey = wait.source === 'epss' ? 'epssDBPhase_' : wait.source === 'nvd' ? 'nvdDBPhase_' : wait.source.startsWith('osv') ? 'osvDBPhase_' : 'cveDBPhase_';
  const label = phase ? t(phaseKey + phase) : t('databaseWait_' + wait.status);
  const detail = phase ? messageText(stats.error_message || stats.error) : messageText(wait.message || wait.detail);
  const failed = phase ? ['failed', 'interrupted'].includes(phase) : ['failed', 'interrupted'].includes(wait.status);

  return `<li class="database-wait-card"><div class="database-wait-heading"><strong>${esc(title)}</strong>${pill(label, failed ? 'partial' : stats?.running ? 'running' : '')}</div>${databaseUpdateProgressHTML(wait.source, stats)}${detail ? `<p class="form-error">${esc(detail)}</p>` : ''}</li>`;
}

function databaseWaitNotice(run) {
  if (!queuedWorkflow(run)) return '';

  const waits = (run.database_waits || []).map(databaseWaitProgress).join('');

  return `<div class="workflow-database-wait"><ul>${waits}</ul><p>${esc(t('queueAvailableHint'))}</p></div>`;
}

function staleLocalDatabases(now = Date.now()) {
  const cutoff = now - databaseWarningAgeDays * 24 * 60 * 60 * 1000;
  const timestamp = value => typeof value === 'string' && !value.startsWith('0001') ? Date.parse(value) : NaN;
  const stale = [];
  const add = (id, label, values) => {
    const dates = values.map(timestamp).filter(Number.isFinite);
    if (!dates.length) return;

    const at = Math.min(...dates);
    if (at < cutoff) stale.push({id, label, at});
  };

  const cve = session.workspace.cve_database;
  if (cve?.initialized && session.workspace.settings.sources?.cve !== false) {
    add('cve', t('cveDBTitle'), [cve.source_at]);
  }

  const nvd = session.workspace.nvd_database;
  if (nvd?.initialized && session.workspace.settings.sources?.nvd !== false) {
    add('nvd', t('nvdDBTitle'), [nvd.source_at, nvd.cpe_at]);
  }

  if (session.workspace.settings.sources?.osv !== false) {
    const selected = new Set(session.workspace.settings.osv_ecosystems ?? suggestedOSVEcosystems());
    for (const ecosystem of session.workspace.osv_database?.ecosystems || []) {
      if (!ecosystem.initialized || !selected.has(ecosystem.ecosystem)) continue;

      // OSV's successful check advances even when its change index is unchanged.
      const checked = Number.isFinite(timestamp(ecosystem.checked_at)) ? ecosystem.checked_at : ecosystem.source_at;
      add('osv:' + ecosystem.ecosystem, t('osvDBTitle') + ' · ' + ecosystem.ecosystem, [checked]);
    }
  }

  return stale.sort((a, b) => a.id.localeCompare(b.id));
}

function databaseWarningKey(databases) {
  return JSON.stringify([session.workspace.data_directory || session.workspace.storage_paths?.database || '', databases.map(({id, at}) => [id, at])]);
}

function databaseFreshnessWarningHTML(now = Date.now()) {
  const databases = staleLocalDatabases(now);
  if (!databases.length || dismissedDatabaseWarnings.has(databaseWarningKey(databases))) return '';

  const details = databases.map(({label, at}) => `<li><strong>${esc(label)}</strong> · ${esc(t('databaseWarningLastUpdated'))} <time datetime="${new Date(at).toISOString()}">${esc(fmtDate(new Date(at).toISOString()))}</time></li>`).join('');
  return `<section class="notice database-freshness-warning" aria-labelledby="database-freshness-title">${icon('info')}<div class="database-freshness-content"><h2 id="database-freshness-title">${esc(t('databaseWarningTitle'))}</h2><p>${esc(t('databaseWarningHint').replace('{days}', cacheNumber(databaseWarningAgeDays)))}</p><ul>${details}</ul><a class="text-link" href="#settings">${esc(t('databaseWarningConfigure'))} →</a></div><button type="button" class="icon-button" data-action="dismiss-database-warning" aria-label="${esc(t('databaseWarningDismiss'))}" title="${esc(t('databaseWarningDismiss'))}">×</button></section>`;
}

function updateDatabaseFreshnessWarning() {
  const [page] = route();
  if (page && page !== 'overview') return;

  const notice = $('#database-freshness-notice');
  if (!notice) return;

  const html = databaseFreshnessWarningHTML();
  if (notice.innerHTML !== html) notice.innerHTML = html;
}

function dismissDatabaseFreshnessWarning() {
  const databases = staleLocalDatabases();
  if (databases.length) dismissedDatabaseWarnings.add(databaseWarningKey(databases));

  updateDatabaseFreshnessWarning();
}

function cacheNumber(n){return Number(n||0).toLocaleString(formatLocale());}

function cacheUsageHTML(stats={}){return `<span>${t('cacheEntries')}: <strong>${cacheNumber(stats.entries)}</strong></span><span>${t('cacheSize')}: <strong>${((stats.bytes||0)/1048576).toFixed(2)} MiB</strong></span>`;}

function cacheMetricsHTML(stats={}){const hits=stats.hits||0,misses=stats.misses||0,rate=hits+misses?((hits/(hits+misses))*100).toFixed(1)+'%':'—';return `<div><span>${t('cacheHits')}</span><strong>${cacheNumber(hits)}</strong></div><div><span>${t('cacheMisses')}</span><strong>${cacheNumber(misses)}</strong></div><div><span>${t('cacheHitRate')}</span><strong>${rate}</strong></div><div><span>${t('cacheEvictions')}</span><strong>${cacheNumber(stats.evictions)}</strong></div>`;}

function updateCacheMetrics(stats){const usage=$('#cache-usage'),metrics=$('#cache-metrics');if(usage)usage.innerHTML=cacheUsageHTML(stats);if(metrics)metrics.innerHTML=cacheMetricsHTML(stats);}

const localDatabaseSettings = {
  cve:{title:'cveDBTitle',hint:'cveDBHint',safety:'cveDBSafety',file:'cveDBFile',update:'cveDBUpdate',schedules:['off','hourly','daily']},
  nvd:{title:'nvdDBTitle',hint:'nvdDBHint',safety:'nvdDBSafety',file:'nvdDBFile',update:'nvdDBUpdate',schedules:['off','two_hourly','daily']},
  osv:{title:'osvDBTitle',hint:'osvDBHint',safety:'osvDBSafety',file:'osvDBFile',update:'osvDBUpdate',schedules:['off','hourly','daily']},
  epss:{title:'epssDBTitle',hint:'epssDBHint',safety:'epssDBSafety',file:'epssDBFile',update:'epssDBUpdate',schedules:['off','daily']},
};

function localDatabaseStatusHTML(source, stats, detailed = false) {
  return {cve:cveDatabaseStatusHTML,nvd:nvdDatabaseStatusHTML,osv:osvDatabaseStatusHTML,epss:epssDatabaseStatusHTML}[source](stats, detailed);
}

function localDatabaseSettingsHTML(source, extra = '') {
  const settings = localDatabaseSettings[source], stats = session.workspace[source + '_database'] || {};
  const schedule = session.workspace.settings[source + '_update_schedule'] || 'daily';

  return `<section class="settings-section database-settings" data-local-database="${source}">
    <div class="database-settings-heading"><h3>${t(settings.title)}</h3><div class="local-database-actions">
      <label class="database-schedule"><span>${t('databaseSchedule')}</span><select name="${source}_update_schedule" title="${esc(t('cveDBSchedule'))}">${settings.schedules.map(value => `<option value="${value}" ${schedule === value ? 'selected' : ''}>${t(value)}</option>`).join('')}</select></label>
      <button type="button" class="button secondary small" data-action="update-${source}-database" aria-label="${esc(t(settings.update))}" ${stats.running ? 'disabled' : ''}>${t(settings.update)}</button>
      <button type="button" class="button secondary small" data-action="rebuild-${source}-database" aria-label="${esc(t('cveDBRebuild') + ': ' + t(settings.title))}" ${stats.running ? 'disabled' : ''}>${t('cveDBRebuild')}</button>
      <button type="button" class="button danger small" data-action="stop-${source}-database" ${stats.running ? '' : 'hidden'}>${t('stop')}</button>
      <button type="button" class="button small database-more-info" data-action="database-info" data-database="${source}" aria-haspopup="dialog" aria-controls="database-info-dialog" aria-label="${esc(t(settings.title) + ': ' + t('databaseMoreInfo'))}">${icon('info')}${t('databaseMoreInfo')}</button>
    </div></div>
    <div class="database-settings-overview" id="${source}-database-status" role="status" aria-live="polite">${localDatabaseStatusHTML(source, stats)}</div>${extra}
  </section>`;
}

function openDatabaseInfo(source) {
  if (!Object.hasOwn(localDatabaseSettings, source)) return;
  const settings = localDatabaseSettings[source], stats = session.workspace[source + '_database'] || {};
  const dialog = $('#database-info-dialog');
  dialog.dataset.database = source;
  $('#database-info-title').textContent = t(settings.title);
  $('[data-database-info-close]', dialog).setAttribute('aria-label', t('close'));
  $('#database-info-body').innerHTML = `<p>${t(settings.hint)}</p>
    <div id="database-info-status" role="status" aria-live="polite">${localDatabaseStatusHTML(source, stats, true)}</div>
    <p class="database-safety">${t(settings.safety)}</p><p class="form-note">${t('cveDBSchedule')}</p>`;
  localize(dialog);
  showDialog(dialog);
}

function updateLocalDatabaseDetails(source, stats) {
  const path = $(`[data-catalog-path="${source}"]`);
  const value = stats.path || '—';
  if (path && path.textContent !== value) path.textContent = value;

  const dialog = $('#database-info-dialog');
  if (!dialog.open || dialog.dataset.database !== source) return;
  $('#database-info-status').innerHTML = localDatabaseStatusHTML(source, stats, true);
}

function epssStale(date) {
  const stamp=Date.parse((date||'')+'T00:00:00Z');
  return Number.isFinite(stamp) && Date.now()-stamp>=2*86400000;
}

function epssDatabaseStatusHTML(stats={}, detailed=false) {
  const phase=stats.phase||(stats.initialized?'complete':'idle');
  const summary=[`${t('epssDBRecords')} ${cacheNumber(stats.records)}`,`${t('databaseSize')} ${((stats.bytes||0)/1048576).toFixed(2)} MiB`];
  if(stats.score_date)summary.push(`${t('epssScoreDate')}: ${stats.score_date}`);
  if(detailed && stats.model)summary.push(`${t('epssModel')}: ${stats.model}`);
  if(detailed && validDate(stats.checked_at))summary.push(`${t('cveDBLastCheck')}: ${fmtDate(stats.checked_at)}`);
  const download=stats.running&&stats.phase==='importing'?databaseUpdateProgressHTML('epss',{...stats,phase:'downloading'}):'';
  return `<div class="cve-database-summary">${pill(t('epssDBPhase_'+phase),stats.running?'running':['failed','interrupted'].includes(phase)?'partial':'')}${epssStale(stats.score_date)?pill(t('epssStale'),'review'):''}<p>${esc(summary.join(' · '))}</p>${download}${databaseUpdateProgressHTML('epss',stats)}${stats.error_message?`<p class="form-error">${esc(messageText(stats.error_message))}</p>`:''}</div>`;
}

function updateEPSSDatabaseStatus(stats) {
  const status=$('#epss-database-status');if(!status)return;
  status.innerHTML=epssDatabaseStatusHTML(stats);
  for(const action of ['update','rebuild']){const button=$(`[data-action="${action}-epss-database"]`);if(button)button.disabled=Boolean(stats.running);}
  const stop=$('[data-action="stop-epss-database"]');if(stop)stop.hidden=!stats.running;
  updateLocalDatabaseDetails('epss',stats);
}

function cveDatabaseStatusHTML(stats = {}, detailed = false) {
  const phase = stats.phase || (stats.initialized ? 'complete' : stats.resumable ? 'interrupted' : 'idle');
  const count = stats.initialized ? stats.records : stats.on_demand;
  const details = [
    `${t('cveDBRecords')} ${cacheNumber(count)}`,
    `${t('databaseSize')} ${((stats.bytes || 0) / 1048576).toFixed(2)} MiB`,
  ];
  if (detailed) {
    if (validDate(stats.source_at)) details.push(`${t('sourceDataChecked')} ${fmtDate(stats.source_at)}`);
    if (validDate(stats.checked_at)) details.push(`${t('cveDBLastCheck')} ${fmtDate(stats.checked_at)}`);
    if (phase !== 'importing' && stats.resumable && stats.imported) details.push(t('cveDBImported').replace('{count}', cacheNumber(stats.imported)));
  }

  return `<div class="cve-database-summary">${pill(t('cveDBPhase_' + phase), stats.running ? 'running' : phase === 'failed' || phase === 'interrupted' ? 'partial' : '')}<p>${esc(details.join(' · '))}</p>${databaseUpdateProgressHTML('cve', stats)}${stats.error_message || stats.error ? `<p class="form-error">${esc(messageText(stats.error_message || stats.error))}</p>` : ''}</div>`;
}

function updateCVEDatabaseStatus(stats) {
  const status = $('#cve-database-status');
  if (!status) return;
  status.innerHTML = cveDatabaseStatusHTML(stats);
  const start = $('[data-action="update-cve-database"]');
  const stop = $('[data-action="stop-cve-database"]');
  if (start) start.disabled = Boolean(stats.running);
  const rebuild = $('[data-action="rebuild-cve-database"]');
  if (rebuild) rebuild.disabled = Boolean(stats.running);
  if (stop) stop.hidden = !stats.running;
  updateLocalDatabaseDetails('cve', stats);
}

function cveDatabaseSettingsHTML() {
  return localDatabaseSettingsHTML('cve');
}

function nvdDatabaseStatusHTML(stats = {}, detailed = false) {
  const phase = stats.phase || (stats.initialized ? 'complete' : stats.resumable ? 'interrupted' : 'idle');
  const details = [
    `${t('nvdDBRecords')} ${cacheNumber(stats.records)}`,
    `${t('nvdDBCPEs')} ${cacheNumber(stats.cpes)}`,
    `${t('databaseSize')} ${((stats.bytes || 0) / 1048576).toFixed(2)} MiB`,
  ];
  if (detailed) {
    if (validDate(stats.source_at)) details.push(`${t('sourceDataChecked')} ${fmtDate(stats.source_at)}`);
    if (validDate(stats.cpe_at)) details.push(`${t('nvdDBCPEChecked')} ${fmtDate(stats.cpe_at)}`);
    if (validDate(stats.checked_at)) details.push(`${t('cveDBLastCheck')} ${fmtDate(stats.checked_at)}`);
    if (phase !== 'importing' && stats.imported) details.push(t('queueImportedRecords').replace('{done}', cacheNumber(stats.imported)));
  }

  return `<div class="cve-database-summary">${pill(t('nvdDBPhase_' + phase), stats.running ? 'running' : phase === 'failed' || phase === 'interrupted' ? 'partial' : '')}<p>${esc(details.join(' · '))}</p>${databaseUpdateProgressHTML('nvd', stats)}${stats.error_message || stats.error ? `<p class="form-error">${esc(messageText(stats.error_message || stats.error))}</p>` : ''}</div>`;
}

function updateNVDDatabaseStatus(stats) {
  const status = $('#nvd-database-status');
  if (!status) return;
  status.innerHTML = nvdDatabaseStatusHTML(stats);
  for (const action of ['update', 'rebuild']) {
    const button = $(`[data-action="${action}-nvd-database"]`);
    if (button) button.disabled = Boolean(stats.running);
  }
  const stop = $('[data-action="stop-nvd-database"]');
  if (stop) stop.hidden = !stats.running;
  updateLocalDatabaseDetails('nvd', stats);
}

function nvdDatabaseSettingsHTML() {
  return localDatabaseSettingsHTML('nvd');
}

function suggestedOSVEcosystems() {
  if (session.workspace.osv_suggested_ecosystems) return session.workspace.osv_suggested_ecosystems;

  return [...new Set((session.workspace.projects || []).flatMap(project => (project.assets || []).map(asset => asset.ecosystem?.split(':')[0]).filter(Boolean)))].sort();
}

function osvDatabaseStatusHTML(stats = {}, detailed = false) {
  const phase = stats.phase || (stats.resumable ? 'interrupted' : stats.initialized ? 'complete' : 'idle');
  const details = `${t('osvDBRecords')} ${cacheNumber(stats.records)} · ${t('databaseSize')} ${((stats.bytes || 0) / 1048576).toFixed(2)} MiB`;
  const ecosystems = detailed ? (stats.ecosystems || []).map(item => `<li><strong>${esc(item.ecosystem)}</strong> · ${cacheNumber(item.records)} · ${esc(t('osvDBPhase_' + (item.phase || 'idle')))}${validDate(item.checked_at) ? ` · ${esc(t('sourceDataChecked'))} ${esc(fmtDate(item.checked_at))}` : ''}</li>`).join('') : '';

  return `<div class="cve-database-summary">${pill(t('osvDBPhase_' + phase), stats.running ? 'running' : ['failed','interrupted'].includes(phase) ? 'partial' : '')}<p>${esc(details)}</p>${databaseUpdateProgressHTML('osv', stats)}${ecosystems ? `<ul class="osv-ecosystem-status">${ecosystems}</ul>` : ''}${stats.error_message || stats.error ? `<p class="form-error">${esc(messageText(stats.error_message || stats.error))}</p>` : ''}</div>`;
}

function updateOSVDatabaseStatus(stats) {
  const status = $('#osv-database-status');
  if (!status) return;

  status.innerHTML = osvDatabaseStatusHTML(stats);
  for (const action of ['update','rebuild']) {
    const button = $(`[data-action="${action}-osv-database"]`);
    if (button) button.disabled = Boolean(stats.running);
  }

  const stop = $('[data-action="stop-osv-database"]');
  if (stop) stop.hidden = !stats.running;
  updateLocalDatabaseDetails('osv', stats);
}

function osvDatabaseSettingsHTML() {
  const suggested = suggestedOSVEcosystems();
  const selected = session.workspace.settings.osv_ecosystems ?? suggested;
  const options = [...new Set([...(session.workspace.osv_ecosystem_options || []), ...suggested, ...selected])].sort();

  return localDatabaseSettingsHTML('osv', `<div class="database-ecosystem-settings">
    <div class="osv-ecosystem-controls">
      <div class="scope-field osv-ecosystem-field"><span id="osv-ecosystems-label">${esc(t('osvDBEcosystems'))}</span>
        <details class="scope-picker" id="osv-ecosystem-picker">
          <summary aria-labelledby="osv-ecosystems-label osv-selection-summary"><span id="osv-selection-summary" data-osv-selection-summary>${esc(t('databaseEcosystemsSelected').replace('{count}', cacheNumber(new Set(selected).size)))}</span></summary>
          <div class="scope-picker-menu" tabindex="0" role="region" aria-label="${esc(t('osvDBEcosystems'))}">
            ${scopeSearchHTML(false, 'osvDBEcosystemSearch', 'osvDBEcosystemSearchEmpty')}
            <div class="scope-group">${options.map(value => `<label class="scope-choice"><input type="checkbox" data-osv-ecosystem value="${esc(value)}" ${selected.includes(value) ? 'checked' : ''}><span>${esc(value)}</span></label>`).join('')}</div>
          </div>
        </details>
      </div>
      <button type="button" class="button secondary small" data-action="suggest-osv-ecosystems">${t('osvDBSuggest')}</button>
    </div>
    <p class="form-note">${t('osvDBSaveFirst')}</p>
  </div>`);
}

function updateOSVEcosystemSelectionSummary() {
  const summary = $('[data-osv-selection-summary]');
  if (summary) summary.textContent = t('databaseEcosystemsSelected').replace('{count}', cacheNumber($$('[data-osv-ecosystem]:checked').length));
}

export { cacheMetricsHTML, cacheUsageHTML, cveDatabaseSettingsHTML, databaseFreshnessWarningHTML, databaseLabel, databaseWaitNotice, dismissDatabaseFreshnessWarning, epssStale, localDatabaseSettings, localDatabaseSettingsHTML, nvdDatabaseSettingsHTML, openDatabaseInfo, osvDatabaseSettingsHTML, suggestedOSVEcosystems, updateCVEDatabaseStatus, updateCacheMetrics, updateDatabaseFreshnessWarning, updateEPSSDatabaseStatus, updateNVDDatabaseStatus, updateOSVDatabaseStatus, updateOSVEcosystemSelectionSummary };
