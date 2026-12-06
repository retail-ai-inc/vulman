import { esc, safeURL } from './dom.js';
import { t } from './i18n.js';
import { scanTargetLabel } from '../workflows.js';

function findingVersionLabel(finding) {
  return [finding.version, finding.scan_path, scanTargetLabel(finding.scan_target, finding.scan_repository), finding.generated_lockfile ? t('scannerGeneratedLockfile') : ''].filter(Boolean).join(' · ');
}

function projectRepositories(project) {
  return project?.repository_urls ?? (project?.repository ? [project.repository] : []);
}

function projectRepositoryLinks(project) {
  const links = projectRepositories(project).map(safeURL).filter(Boolean);
  return links.map((href, i) => {
    const label = t('repositoryLink') + (links.length > 1 ? ' ' + (i + 1) : '');
    return `<a class="pill" href="${href}" title="${href}" target="_blank" rel="noreferrer">${esc(label)} ↗</a>`;
  }).join('');
}

function stackKey(projectID,assetID){return JSON.stringify([projectID,assetID]);}

function scanLocationKey(projectID, target) {
  return JSON.stringify([projectID, 'scanner', target]);
}

export { findingVersionLabel, projectRepositories, projectRepositoryLinks, scanLocationKey, stackKey };
