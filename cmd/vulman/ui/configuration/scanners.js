import { formatResultNumber } from '../findings/index.js';
import { invoke } from '../shared/bridge.js';
import { $, $$, esc, icon, safeURL } from '../shared/dom.js';
import { localize, messageText, t } from '../shared/i18n.js';
import { filterScopeChoices } from '../shared/scope-picker.js';
import { projectUI, session } from '../shared/state.js';
import { showDialog } from '../shared/view.js';
import { canDismissWorkflow, databaseUpdateNeeded, expandedNoticeGroups, latestFullRun, onlyCoverageSetupIncomplete, osvSetupNeeded, projectNeedsAssessment, scopedAssessment } from '../workflows.js';

const scannerLabels = {'composer-lock':'PHP lockfile (local OSV)', govulncheck:'govulncheck', npm:'npm audit', composer:'composer audit', 'pip-audit':'pip-audit', trivy:'Trivy', snyk:'Snyk'};

const trivyInstall = 'https://trivy.dev/docs/latest/getting-started/installation/';

const nodeInstall = 'https://nodejs.org/en/download';

const composerInstall = 'https://getcomposer.org/doc/00-intro.md';

const snykInstall = 'https://docs.snyk.io/developer-tools/snyk-cli/install-the-snyk-cli';

const snykAuth = 'https://docs.snyk.io/developer-tools/snyk-cli/authenticate-to-use-the-cli';

const scannerInstallations = {
  govulncheck: {
    darwin:['scannerGoInstallMac', 'go install golang.org/x/vuln/cmd/govulncheck@latest', 'https://go.dev/doc/tutorial/govulncheck#install-and-run-govulncheck'],
    common:['scannerGoInstall', 'go install golang.org/x/vuln/cmd/govulncheck@latest', 'https://go.dev/doc/tutorial/govulncheck#install-and-run-govulncheck'],
  },
  npm: {
    darwin:['scannerInstallCommand', 'brew install node', 'https://formulae.brew.sh/formula/node'],
    windows:['scannerNodeWindows', '', nodeInstall],
    debian:['scannerInstallCommand', 'sudo apt install nodejs npm', nodeInstall],
    fedora:['scannerInstallCommand', 'sudo dnf install nodejs npm', nodeInstall],
    arch:['scannerInstallCommand', 'sudo pacman -S nodejs npm', nodeInstall],
    alpine:['scannerInstallCommand', 'apk add nodejs npm', nodeInstall],
    common:['scannerInstallGeneric', '', nodeInstall],
  },
  composer: {
    darwin:['scannerInstallCommand', 'brew install composer', 'https://formulae.brew.sh/formula/composer'],
    windows:['scannerComposerWindows', '', composerInstall+'#installation-windows'],
    debian:['scannerInstallCommand', 'sudo apt install composer', composerInstall+'#globally'],
    arch:['scannerInstallCommand', 'sudo pacman -S composer', composerInstall+'#globally'],
    common:['scannerInstallGeneric', '', composerInstall+'#globally'],
  },
  'pip-audit': {
    darwin:['scannerInstallCommand', 'brew install pip-audit', 'https://formulae.brew.sh/formula/pip-audit'],
    common:['scannerPipAuditInstall', 'pipx install pip-audit', 'https://github.com/pypa/pip-audit#installation'],
  },
  trivy: {
    darwin:['scannerInstallCommand', 'brew install trivy', trivyInstall+'#homebrew-official'],
    windows:['scannerTrivyWindows', '', trivyInstall+'#windows-official'],
    debian:['scannerTrivyRepository', 'sudo apt-get install trivy', trivyInstall+'#debianubuntu-official'],
    fedora:['scannerTrivyRepository', 'sudo dnf install trivy', trivyInstall+'#rhelcentos-official'],
    arch:['scannerInstallCommand', 'sudo pacman -S trivy', trivyInstall+'#arch-linux-community'],
    common:['scannerInstallGeneric', '', trivyInstall+'#github-release-official'],
  },
  snyk: {
    darwin:['scannerInstallCommand', 'brew install snyk/tap/snyk', snykInstall+'#package-managers'],
    windows:['scannerSnykWindows', '', snykInstall+'#direct-binary-download'],
    common:['scannerSnykLinux', '', snykInstall+'#direct-binary-download'],
  },
};

const scannerStatusKeys = {ready:'scannerReady',missing:'scannerMissing',permission:'scannerPermission',path:'scannerPath',failed:'scannerFailed',timeout:'scannerTimeout'};

const scannerCheckResults = new Map();

function snykSetupHTML() {
  return `<div class="snyk-setup">
    <p>${t('scannerSnykInstall')} <a href="${snykInstall}" target="_blank" rel="noreferrer">${t('scannerInstallGuide')} ↗</a></p>
    <p>${t('scannerSnykSetup')} <a href="${snykAuth}" target="_blank" rel="noreferrer">${t('scannerSnykTokenGuide')} ↗</a></p>
    <p>${t('scannerSnykProject')}</p>
    <button type="button" class="button secondary small" data-action="focus-snyk-token">${t('scannerSnykGoToToken')}</button>
  </div>`;
}

function scannerDefinitions() {
  const definitions = session.workspace?.scanner_definitions || Object.entries(scannerLabels).map(([id,label]) => ({id,label,scope:['trivy','snyk'].includes(id)?'repository':'manifest'}));
  return definitions.map(tool => tool.id === 'composer-lock' ? {...tool,label:t('scannerComposerLock'),native:true} : tool);
}

function scannerLabel(id) {
  return scannerDefinitions().find(tool => tool.id === id)?.label || id;
}

function defaultScannerProfile(project, target) {
  const saved = project.scanner_profiles?.[target];
  return {
    mode:saved?.mode || 'auto', tools:[...(saved?.tools || [])],
    additional_tools:[...(saved ? saved.additional_tools || [] : scannerDefinitions().filter(tool => tool.scope === 'repository' && session.workspace?.settings?.scanners?.[tool.id]).map(tool => tool.id))],
    needs_scan:Boolean(saved?.needs_scan),
    ...(saved?.generate_lockfiles ? {generate_lockfiles:true} : {}),
    ...(saved?.ignore_composer_platform ? {ignore_composer_platform:true} : {}),
  };
}

function globalScannerEnabled(id) {
  return Boolean(session.workspace?.settings?.scanners?.[id]);
}

function scannerJobKey(tool, target, repository, path) {
  return JSON.stringify([tool, target === 'local' ? 'local' : 'remote', repository || '', path || '']);
}

function newestScannerJobs(jobs, logs = []) {
  const events = new Set(['scanning','scanner_completed','scanner_failed','scanner_interrupted','scanner_blocked','scanner_missing_token','scanner_skipped','scanner_lockfile_started','scanner_lockfile_completed','scanner_lockfile_failed']);
  const recorded = new Map();
  for (const [index, entry] of (logs || []).entries()) {
    if (entry.step_id === 'scanner' && entry.tool && events.has(entry.event)) {
      recorded.set(scannerJobKey(entry.tool, entry.scan_target, entry.scan_repository, entry.scan_path), index + 1);
    }
  }

  return jobs.map((job, index) => ({
    job, index, sequence:Number.isSafeInteger(job.update_sequence) && job.update_sequence > 0 ? job.update_sequence : 0,
    recorded:recorded.get(scannerJobKey(job.tool, job.target, job.repository, job.path)) || 0,
  })).sort((a, b) => b.sequence - a.sequence || b.recorded - a.recorded || b.index - a.index).map(item => item.job);
}

function scannerJobCounts(logs, jobs = []) {
  const seen = new Set(), ambiguous = new Set();
  for (const job of jobs) {
    const key = scannerJobKey(job.tool, job.target, job.repository, job.path);
    if (seen.has(key)) ambiguous.add(key);
    seen.add(key);
  }
  const counts = new Map();
  for (const entry of logs || []) {
    if (entry.step_id === 'scanner' && entry.event === 'scanner_completed' && entry.tool && Number.isSafeInteger(entry.findings) && entry.findings >= 0) {
      const key = scannerJobKey(entry.tool, entry.scan_target, entry.scan_repository, entry.scan_path);
      if (!ambiguous.has(key)) counts.set(key, entry.findings);
    }
  }
  return counts;
}

function scannerJobFindings(job, recorded) {
  if (job.status !== 'complete') return null;
  if (Number.isSafeInteger(job.findings) && job.findings >= 0) return job.findings;
  return recorded.get(scannerJobKey(job.tool, job.target, job.repository, job.path)) ?? null;
}

function scannerJobHTML(jobs, logs = []) {
  const ordered = newestScannerJobs(jobs, logs), counts = scannerJobCounts(logs, jobs);
  return `<div class="scanner-job-list" tabindex="0"><table><thead><tr><th>${t('scannerRepository')}</th><th>${t('scannerTool')}</th><th>${t('scannerProjectFolder')}</th><th>${t('scannerJobStatus')}</th><th class="scanner-job-findings" title="${esc(t('scannerJobFindingsHint'))}">${t('scannerJobFindings')}</th><th>${t('scannerReason')}</th></tr></thead><tbody>${ordered.map(job => {
    const count = scannerJobFindings(job, counts);
    const reason = [job.reason ? t('scannerReason_' + job.reason) : '', job.generated_lockfile && job.reason !== 'generated_lockfile' ? t('scannerGeneratedLockfile') : '', job.ignored_composer_platform ? t('noticeIgnoredComposerPlatform') : ''].filter(Boolean).join(' · ');
    return `<tr><td>${esc(job.repository || (job.target === 'local' ? t('scanTarget_local') : ''))}</td><td>${esc(scannerLabel(job.tool))}</td><td><code>${esc(job.path || '.')}</code></td><td>${esc(t('scannerJob_' + job.status))}</td><td class="scanner-job-findings" ${count === null ? `title="${esc(t('scannerJobFindingsUnavailable'))}"` : ''}>${count === null ? '—' : formatResultNumber(count)}</td><td>${esc(reason)}</td></tr>`;
  }).join('')}</tbody></table></div><p class="form-note">${t('scannerJobFindingsHint')}</p>`;
}

function githubScannerProfile(profile, registered = true) {
  if (!profile || !profile.mode || profile.mode === 'auto') {
    return {mode:registered?'disabled':'custom', tools:[], additional_tools:[], selection_required:registered};
  }
  return {...profile, additional_tools:[]};
}

function repositoryProfileFor(project, repository) {
  const draft = project?.repository_scanners?.find(input => !input.local && input.repository?.trim() === repository.trim());
  if (draft) return githubScannerProfile(draft.profile);
  const target = session.workspace?.scan_repositories?.[project?.id]?.find(target => target.url === repository.trim());
  return target ? githubScannerProfile(project?.scanner_profiles?.[target.key]) : githubScannerProfile(null, false);
}

function localRepositoryProfileFor(project) {
  const draft = project?.repository_scanners?.find(input => input.local);
  return draft ? {...draft.profile} : defaultScannerProfile(project || {}, 'local');
}

function scannerModeHint(mode, local) {
  return t(!local && mode === 'custom' ? 'scannerGitHubCustomHint' : !local && mode === 'disabled' ? 'scannerGitHubDisabledHint' : 'scannerModeHint_' + mode);
}

function projectScannerProfileHTML(profile, local = false) {
  if (!local) profile = githubScannerProfile(profile);
  const modes = local ? ['auto','custom','disabled'] : ['custom','disabled'];
  // Draft modes can come from DOM values, so only known modes may select hint keys.
  const requestedMode = profile.mode ?? 'auto';
  const mode = modes.includes(requestedMode) ? requestedMode : 'disabled';

  const definitions = scannerDefinitions();
  const enabledTools = definitions.filter(tool => globalScannerEnabled(tool.id));
  const languageTools = enabledTools.filter(tool => tool.scope !== 'repository');
  const repositoryTools = enabledTools.filter(tool => tool.scope === 'repository');
  const preservedTools = (profile.tools || []).filter(id => !globalScannerEnabled(id));
  const preservedAdditionalTools = (profile.additional_tools || []).filter(id => !globalScannerEnabled(id));
  const lockfileAvailable = enabledTools.some(tool => ['npm','composer'].includes(tool.id) && (mode === 'auto' && local || mode === 'custom' && profile.tools?.includes(tool.id)));
  const choice = (tool, additional) => {
    const enabled = globalScannerEnabled(tool.id);
    const checked = (additional ? profile.additional_tools || [] : profile.tools || []).includes(tool.id);
    const hint = !enabled ? t('scannerGloballyDisabled') : tool.detect?.join(', ') || t(tool.scope === 'repository' ? 'scannerRepositoryWide' : 'scannerAutomaticDetection');
    return `<label class="check-row scanner-profile-tool ${enabled?'':'scanner-tool-disabled'}" title="${esc(hint)}"><input type="checkbox" data-project-scanner-tool="${esc(tool.id)}" data-profile-additional="${additional}" ${checked?'checked':''} ${enabled?'':'disabled'}><span>${esc(tool.label)}</span></label>`;
  };
  return `<div class="repository-scanner-profile" data-repository-profile data-scanner-location="${local?'local':'github'}">
    <div class="scanner-profile-header"><div class="scanner-profile-summary"><strong>${t('repositoryScannerProfile')}</strong><p class="scanner-profile-hint" data-profile-mode-hint>${esc(scannerModeHint(mode, local))}</p></div><div class="scanner-profile-options"><button type="button" class="button secondary small" data-action="lockfile-options" data-profile-lockfile-options aria-haspopup="dialog" aria-controls="lockfile-options-dialog" title="${esc(t('scannerGenerateLockfiles') + ': ' + t(profile.generate_lockfiles ? 'enabled' : 'disabled'))}" ${lockfileAvailable ? '' : 'hidden'}>${icon('settings')}${esc(t('scannerLockfileOptions'))}</button><label class="scanner-profile-mode"><span>${t('scannerMode')}</span><select data-project-scanner-mode>${modes.map(value => `<option value="${value}" ${mode === value?'selected':''}>${t('scannerMode_' + value)}</option>`).join('')}</select></label></div></div>
    <div class="scanner-profile-tools" data-profile-custom ${mode === 'custom'?'':'hidden'}>${enabledTools.length ? enabledTools.map(tool => choice(tool, false)).join('') : `<p class="form-note">${t('scannerCustomNoTools')}</p>`}</div>
    ${preservedTools.map(id => `<input type="hidden" data-profile-preserved-tool="${esc(id)}" data-profile-additional="false">`).join('')}
    ${preservedAdditionalTools.map(id => `<input type="hidden" data-profile-preserved-tool="${esc(id)}" data-profile-additional="true">`).join('')}
    ${local && languageTools.length ? `<details class="scanner-detection-rules" data-profile-auto ${mode === 'auto'?'':'hidden'}><summary>${t('scannerAutomaticRules')}</summary><ul class="scanner-auto-tools">${languageTools.map(tool => {
      const hint = tool.detect?.join(', ') || t('scannerAutomaticDetection');
      return `<li class="scanner-auto-tool" tabindex="0" title="${esc(hint)}" aria-label="${esc(tool.label + ' · ' + hint)}">${esc(tool.label)}</li>`;
    }).join('')}</ul></details>` : ''}
    ${local && repositoryTools.length ? `<div data-profile-extras ${mode === 'auto'?'':'hidden'}><h4>${t('scannerAdditionalTools')}</h4><div class="scanner-profile-tools">${repositoryTools.map(tool => choice(tool, true)).join('')}</div></div>` : ''}
    ${local && !enabledTools.length ? `<p class="form-note" data-profile-auto ${mode === 'auto'?'':'hidden'}>${t('scannerCustomNoTools')}</p>` : ''}
    <input type="checkbox" data-project-generate-lockfiles ${profile.generate_lockfiles ? 'checked' : ''} hidden>
    <input type="checkbox" data-project-ignore-composer-platform ${profile.ignore_composer_platform ? 'checked' : ''} hidden>
    ${profile.selection_required ? `<p class="scanner-profile-migration" role="status">${t('scannerGitHubAutomaticRemoved')}</p>` : ''}
    ${profile.needs_scan && mode !== 'disabled' ? `<p class="scanner-policy-notice">${t('scannerProfileNeedsScan')}</p>` : ''}
  </div>`;
}

function projectUsesLockfileTools(card) {
  return projectUsesScannerTools(card, ['npm','composer']);
}

function projectUsesScannerTools(card, tools) {
  const mode = $('[data-project-scanner-mode]', card).value;
  if (mode === 'disabled') return false;

  if (mode === 'auto' && card.dataset.scannerLocation === 'local') {
    return tools.some(globalScannerEnabled);
  }
  return mode === 'custom' && $$('[data-project-scanner-tool]:checked', card)
    .some(input => tools.includes(input.dataset.projectScannerTool) && globalScannerEnabled(input.dataset.projectScannerTool));
}

function updateProjectLockfileOptions(card) {
  const button = $('[data-profile-lockfile-options]', card);
  if (!button) return;

  button.hidden = !projectUsesLockfileTools(card);
  const enabled = $('[data-project-generate-lockfiles]', card)?.checked;
  button.title = t('scannerGenerateLockfiles') + ': ' + t(enabled ? 'enabled' : 'disabled');
}

function openLockfileOptions(card) {
  const dialog = $('#lockfile-options-dialog');
  if (!card || card.isConnected === false || dialog.open || !projectUsesLockfileTools(card)) return false;

  projectUI.lockfileOptionsContext = {card, hash:location.hash};
  $('#lockfile-options-enabled').checked = Boolean($('[data-project-generate-lockfiles]', card)?.checked);
  $('#lockfile-ignore-composer-platform').checked = Boolean($('[data-project-ignore-composer-platform]', card)?.checked);
  updateComposerPlatformOption();
  localize(dialog);
  $('[data-lockfile-options-close]', dialog).setAttribute('aria-label', t('close'));
  showDialog(dialog);
  return true;
}

function applyLockfileOptions(event) {
  event.preventDefault();
  const dialog = $('#lockfile-options-dialog');
  const context = projectUI.lockfileOptionsContext;
  if (context && context.hash === location.hash && context.card.isConnected !== false && projectUsesLockfileTools(context.card)) {
    $('[data-project-generate-lockfiles]', context.card).checked = $('#lockfile-options-enabled').checked;
    const ignorePlatform = $('[data-project-ignore-composer-platform]', context.card);
    if (ignorePlatform) ignorePlatform.checked = $('#lockfile-options-enabled').checked && $('#lockfile-ignore-composer-platform').checked;
    updateProjectLockfileOptions(context.card);
  }
  projectUI.lockfileOptionsContext = null;
  dialog.close();
}

function updateComposerPlatformOption() {
  const available = projectUI.lockfileOptionsContext && projectUsesScannerTools(projectUI.lockfileOptionsContext.card, ['composer']);
  $('#lockfile-composer-platform-options').hidden = !available;
  $('#lockfile-ignore-composer-platform').disabled = !available || !$('#lockfile-options-enabled').checked;
}

function changeProjectScannerTool(input) {
  const card = input.closest('[data-repository-profile]');
  updateProjectLockfileOptions(card);
  if (input.checked && ['npm','composer'].includes(input.dataset.projectScannerTool)) openLockfileOptions(card);
}

function readProjectScannerProfile(card) {
  const selected = additional => {
    const checked = $$('[data-project-scanner-tool]:checked', card)
      .filter(input => input.dataset.profileAdditional === String(additional)).map(input => input.dataset.projectScannerTool);
    const preserved = $$('[data-profile-preserved-tool]', card)
      .filter(input => input.dataset.profilePreservedTool && input.dataset.profileAdditional === String(additional)).map(input => input.dataset.profilePreservedTool);
    return [...new Set([...checked, ...preserved])];
  };
  const generate = Boolean($('[data-project-generate-lockfiles]', card)?.checked);
  return {mode:$('[data-project-scanner-mode]', card).value, tools:selected(false), additional_tools:selected(true), ...(generate ? {generate_lockfiles:true} : {}), ...(generate && $('[data-project-ignore-composer-platform]', card)?.checked ? {ignore_composer_platform:true} : {})};
}

function changeProjectScannerMode(select) {
  const card = select.closest('[data-repository-profile]');
  const local = card.dataset.scannerLocation === 'local';
  $('[data-profile-custom]', card).hidden = select.value !== 'custom';
  const automatic = $('[data-profile-auto]', card), extras = $('[data-profile-extras]', card);
  if (automatic) automatic.hidden = select.value !== 'auto';
  if (extras) extras.hidden = select.value !== 'auto';
  updateProjectLockfileOptions(card);
  $('[data-profile-mode-hint]', card).textContent = scannerModeHint(select.value, local);
}

function updateRepositoryProfileVisibility(input) {
  if (input.matches('[data-repository-url]')) {
    $('[data-repository-profile]', input.closest('.project-repository')).hidden = !input.value.trim();
  } else if (input.name === 'local_path') {
    const panel = $('[data-local-scanner-profile]', input.closest('form'));
    if (panel) panel.hidden = !input.value.trim();
  }
}

function projectNeedsCodeScan(project) {
  return Object.values(project.scanner_profiles || {}).some(profile => profile.mode !== 'disabled' && profile.needs_scan);
}

function assessmentNoticesHTML(key, title, notices) {
  if (!notices.length) return '';
  const count = t(notices.length === 1 ? 'noticeCountOne' : 'noticeCount').replace('{count}', formatResultNumber(notices.length));

  return `<details class="assessment-notices" data-notice-group="${esc(key)}" ${expandedNoticeGroups.has(key) ? 'open' : ''}>
    <summary>${icon('info')}<span class="assessment-notices-title">${esc(t(title))}</span><span class="assessment-notice-count">${esc(count)}</span><span class="assessment-notices-chevron" aria-hidden="true"></span></summary>
    <ul class="assessment-notice-list">${notices.map(notice => `<li class="assessment-notice-item"><strong>${esc(t(notice.title))}</strong><p>${esc(notice.message)}</p>${notice.editProject ? `<button type="button" class="button secondary small" data-action="edit-project" data-id="${esc(notice.editProject)}">${t('editProject')}</button>` : notice.settings ? `<a class="button secondary small" href="#settings">${t('settings')}</a>` : ''}</li>`).join('')}</ul>
  </details>`;
}

function scannerRunNotices(run) {
  const notices = [];
  if (!run?.scanner_jobs?.length) return notices;
  if (run.scanner_jobs.some(job => job.generated_lockfile)) notices.push({title:'noticeGeneratedLockfile', message:t('scannerGeneratedLockfileWarning')});
  if (run.scanner_jobs.some(job => job.ignored_composer_platform)) notices.push({title:'noticeIgnoredComposerPlatform', message:t('scannerIgnoredComposerPlatformWarning')});
  const intentionallyDisabled = run.scanner_jobs.every(job => job.status === 'skipped' && job.reason === 'repository_disabled');
  if (canDismissWorkflow(run) && !run.scanners_completed && !intentionallyDisabled) notices.push({title:'noticeNoScannerCompleted', message:t('scannerNoWork')});
  if (run.retained_scanner_findings) notices.push({title:'noticeRetainedFindings', message:t('scannerRetained').replace('{count}', formatResultNumber(run.retained_scanner_findings))});

  return notices;
}

function projectAssessmentNotices(project) {
  const latestRun = project.runs?.[0], fullRun = latestFullRun(project);
  const notices = [], incomplete = run => run && ['partial','failed','interrupted','stopped'].includes(run.status);
  const setupNeeded = fullRun?.status === 'partial' && (project.assets || []).some(asset => !asset.ecosystem && fullRun.steps.some(step => step.id === 'osv:' + asset.id && osvSetupNeeded(fullRun, step)));
  const updateNeeded = (fullRun?.steps || []).some(step => databaseUpdateNeeded(fullRun, step));
  const coverageSetup = onlyCoverageSetupIncomplete(fullRun);
  if (projectNeedsCodeScan(project)) notices.push({title:'noticeScannerSettings', message:t('scannerProfileNeedsScan')});
  if (setupNeeded) notices.push({title:'osvSetupNeeded', message:t('osvSetupGuidance'), editProject:project.id});
  if (updateNeeded) notices.push({title:'databaseUpdateNeeded', message:t('databaseUpdateGuidance'), settings:true});
  if (!coverageSetup && incomplete(fullRun)) notices.push({title:'noticeIncompleteAssessment', message:t('incomplete')});
  if (scopedAssessment(latestRun || {}) && incomplete(latestRun)) {
    const codeScan = latestRun.mode === 'code';
    notices.push({title:codeScan ? 'noticeIncompleteCodeScan' : 'noticeIncompleteScopedAssessment', message:t(codeScan ? 'codeScanIncomplete' : 'scopedSyncIncomplete')});
  }
  if (!coverageSetup && projectNeedsAssessment(project)) notices.push({title:'noticeInventoryChanged', message:t('techStackResyncHint')});
  else if (!coverageSetup && project.assessed_revision && project.assessed_revision !== project.revision) notices.push({title:'noticeInventoryChanged', message:t('inventoryChanged')});
  notices.push(...scannerRunNotices(latestRun));

  return assessmentNoticesHTML(`project:${project.id}:${project.revision}:${latestRun?.id || ''}`, 'assessmentNotices', notices);
}

function scannerRunSummary(run) {
  return assessmentNoticesHTML(`run:${run.id}`, 'scannerNotices', scannerRunNotices(run));
}

function scannerSettingsHTML(names) {
  return scannerDefinitions().map(({id:name,label}) => {
    const key = esc(name), id = 'scanner-status-' + key;
    return `<div class="scanner-option">
      <div class="scanner-option-heading">
        <label class="check-row"><input type="checkbox" name="scanner_${key}" ${names[name]?'checked':''} data-scanner-check="${key}" aria-describedby="${id}"><span><strong>${esc(label)}</strong></span></label>
        <div class="scanner-option-actions">
          <button type="button" class="button secondary small scanner-recheck" id="scanner-recheck-${key}" data-action="check-scanner" data-scanner="${key}" ${names[name]?'':'hidden'}>${t('scannerCheckAgain')}</button>
          <button type="button" class="button small scanner-more-info" data-action="scanner-info" data-scanner="${key}" aria-haspopup="dialog" aria-controls="scanner-info-dialog" aria-label="${esc(label + ': ' + t('scannerMoreInfo'))}">${icon('info')}${t('scannerMoreInfo')}</button>
        </div>
      </div>
      <div class="scanner-check" id="${id}" aria-live="polite" hidden></div>
    </div>`;
  }).join('');
}

function scannerGuidanceHTML(name, result) {
  const {platform,status} = result;
  let guidance = '';
  if (status === 'permission') {
    guidance = `<p>${t(platform === 'windows' ? 'scannerPermissionsWindows' : 'scannerPermissionsUnix')}</p>`;
    if (platform === 'darwin') guidance += `<p>${t('scannerPermissionsDarwin')}</p><a href="https://support.apple.com/en-us/102445" target="_blank" rel="noreferrer">${t('scannerPermissionGuide')} ↗</a>`;
    if (platform === 'windows') guidance += `<a href="https://learn.microsoft.com/windows/security/identity-protection/access-control/access-control" target="_blank" rel="noreferrer">${t('scannerPermissionGuide')} ↗</a>`;
  } else if (platform && status !== 'ready') {
    const installs = scannerInstallations[name];
    const [hint,command,url] = installs ? installs[platform] || installs.common : ['scannerFutureInstall', '', safeURL(scannerDefinitions().find(tool => tool.id === name)?.docs_url)];
    const pathHint = {darwin:'scannerPathDarwin',windows:'scannerPathWindows'}[platform] || 'scannerPathLinux';
    guidance = `<p>${t(hint)}</p>${command?`<code class="scanner-command">${esc(command)}</code>`:''}<p>${t(pathHint)}</p><a href="${url}" target="_blank" rel="noreferrer">${t('scannerInstallGuide')} ↗</a>`;
  }
  return guidance;
}

function scannerResultHTML(name, result) {
  const status = result.status;
  const statusKey = name === 'composer-lock' && status === 'ready' ? 'scannerComposerLockReady' : name === 'composer-lock' && status === 'database' ? 'scannerComposerLockNeedsData' : status === 'checking' ? 'scannerChecking' : scannerStatusKeys[status] || 'scannerFailed';
  return `<p class="scanner-status ${status === 'ready' ? 'ready' : status === 'checking' ? '' : 'warning'}">${t(statusKey)}</p>`;
}

function scannerInfoHTML(name, result) {
  if (name === 'composer-lock') {
    return `${result ? scannerResultHTML(name, result) : ''}<p>${esc(t('scannerComposerLockHint'))}</p><p>${esc(t('scannerComposerLockSetup'))}</p><button type="button" class="button secondary small" data-action="configure-packagist">${esc(t('scannerComposerLockConfigure'))}</button>`;
  }
  let details = `<p>${t('scannerCheckFirst')}</p>`;
  if (result) {
    details = scannerResultHTML(name, result);
    if (name === 'snyk' && result.status === 'ready') details += `<p>${t('scannerSnykReady')}</p>`;
    if (result.path) details += `<code class="scanner-path">${esc(result.path)}</code>`;
    if (result.message || result.detail) details += `<p>${esc(messageText(result.message || result.detail))}</p>`;
    if (result.status !== 'checking') details += scannerGuidanceHTML(name, result);
  }
  return details + (name === 'snyk' ? snykSetupHTML() : '');
}

function updateScannerInfo(name) {
  const dialog = $('#scanner-info-dialog');
  if (dialog.open && dialog.dataset.scanner === name) $('#scanner-info-body').innerHTML = scannerInfoHTML(name, scannerCheckResults.get(name));
}

function openScannerInfo(name) {
  if (!scannerDefinitions().some(tool => tool.id === name)) return;
  const dialog = $('#scanner-info-dialog');
  dialog.dataset.scanner = name;
  $('#scanner-info-title').textContent = t('scannerInfoTitle').replace('{tool}', scannerLabel(name));
  $('[data-scanner-info-close]', dialog).setAttribute('aria-label', t('close'));
  $('#scanner-info-body').innerHTML = scannerInfoHTML(name, scannerCheckResults.get(name));
  localize(dialog);
  showDialog(dialog);
}

function openPackagistConfiguration() {
  $('#scanner-info-dialog').close();
  const picker = $('#osv-ecosystem-picker');
  if (!picker) return;
  picker.scrollIntoView({block:'center'});
  picker.open = true;
  const search = $('[data-scope-search]', picker);
  search.value = 'Packagist';
  filterScopeChoices(search);
  search.focus({preventScroll:true});
}

async function checkScanner(input) {
  const name = input.dataset.scannerCheck;
  const panel = $('#scanner-status-' + name);
  if (!panel) return;
  const request = String(Number(panel.dataset.request || 0) + 1);
  panel.dataset.request = request;
  panel.hidden = !input.checked;
  const recheck = $('#scanner-recheck-' + name);
  recheck.hidden = !input.checked;
  recheck.disabled = input.checked;
  if (!input.checked) {
    scannerCheckResults.delete(name);
    panel.textContent = '';
    updateScannerInfo(name);
    return;
  }
  scannerCheckResults.set(name, {status:'checking'});
  panel.textContent = t('scannerChecking');
  updateScannerInfo(name);
  let result;
  try {
    result = await invoke('CheckScanner', name);
  } catch {
    result = {status:'failed'};
  }
  if (panel.isConnected && panel.dataset.request === request) {
    scannerCheckResults.set(name, result);
    panel.innerHTML = scannerResultHTML(name, result);
    recheck.disabled = false;
    updateScannerInfo(name);
  }
}

export { applyLockfileOptions, changeProjectScannerMode, changeProjectScannerTool, checkScanner, githubScannerProfile, localRepositoryProfileFor, openLockfileOptions, openPackagistConfiguration, openScannerInfo, projectAssessmentNotices, projectNeedsCodeScan, projectScannerProfileHTML, readProjectScannerProfile, repositoryProfileFor, scannerCheckResults, scannerDefinitions, scannerJobHTML, scannerLabel, scannerRunSummary, scannerSettingsHTML, updateComposerPlatformOption, updateRepositoryProfileVisibility };
