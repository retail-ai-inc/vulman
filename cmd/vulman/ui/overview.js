import { databaseFreshnessWarningHTML } from './configuration/databases.js';
import { infrastructureWidgetHTML, synchronizeInfrastructureWorkspace } from './infrastructure/index.js';
import { activityList, breakdown, projectList, sourcesPanel } from './projects.js';
import { $, esc, icon, route } from './shared/dom.js';
import { t } from './shared/i18n.js';
import { infrastructureUI, session } from './shared/state.js';
import { button, heading } from './shared/view.js';
import { allRuns, syncAllControls } from './workflows.js';

function overviewProjectMetricHTML() {
  synchronizeInfrastructureWorkspace();
  const stack = session.workspace.projects.length, infrastructure = infrastructureUI.snapshot.projects.length;
  const note = infrastructureUI.loaded
    ? t('overviewProjectBreakdown').replace('{stack}',stack).replace('{infrastructure}',infrastructure)
    : t('overviewProjectLoading');

  return `<div class="metric-top"><span>${esc(t('projectCount'))}</span>${icon('projects')}</div><div class="metric-value">${infrastructureUI.loaded ? stack + infrastructure : '—'}</div><div class="metric-note">${esc(note)}</div>`;
}

function updateOverviewProjectMetric() {
  if (!['','overview'].includes(route()[0])) return;
  const metric = $('#overview-project-count');
  if (!metric) return;
  const html = overviewProjectMetricHTML();
  if (metric.innerHTML !== html) metric.innerHTML = html;
}

function renderOverview(){
  const counts = Object.create(null);
  let total = 0;
  for (const project of session.workspace.projects) {
    for (const {severity} of project.findings || []) {
      total++;
      counts[severity] = (counts[severity] || 0) + 1;
    }
  }
  $('#main').innerHTML=`<div id="database-freshness-notice" role="status" aria-live="polite">${databaseFreshnessWarningHTML()}</div>`+heading(t('securityOverview'),t('overviewSub'),(session.workspace.projects.length?syncAllControls(false):'')+button('addProject','new-project',true,'plus'),'VULNERABILITY MANAGEMENT')+`<div class="metrics">${[['totalFindings',total,'allSeverities','vulnerabilities',''],['critical',counts.CRITICAL||0,'criticalNote','vulnerabilities','critical-text'],['high',counts.HIGH||0,'highNote','activity','high-text'],['projectCount',session.workspace.projects.length,'components','projects','']].map(([key,value,note,ico,cls])=>key==='projectCount'?`<div class="metric" id="overview-project-count" aria-live="polite">${overviewProjectMetricHTML()}</div>`:`<div class="metric"><div class="metric-top"><span>${t(key)}</span>${icon(ico)}</div><div class="metric-value ${cls}">${value}</div><div class="metric-note ${cls}">${cls?'<span class="dot"></span>':''}${t(note)}</div></div>`).join('')}</div><div class="dashboard-grid"><div><div class="panel"><div class="panel-head"><div><h2>${t('yourProjects')}</h2><p>${t('projectPanelSub')}</p></div><a class="text-link" href="#projects">${t('viewAll')} ↗</a></div>${projectList(session.workspace.projects.slice(0,5))}<div class="panel-bottom">${icon('check')}${t('localInventory')}</div></div><div class="section-caption"><h2>${t('recentActivity')}</h2><a class="text-link" href="#activity">${t('viewAll')} ↗</a></div><div class="panel">${activityList(allRuns().slice(0,3),true)}</div></div><aside class="dashboard-aside"><div id="infra-overview">${infrastructureWidgetHTML()}</div>${sourcesPanel()}${total?breakdown(counts):`<div class="insight">${icon('leaf')}<div class="eyebrow">${t('schedule').toUpperCase()}</div><h3>${t('quietTitle')}</h3><p>${t('quietText')}</p></div>`}</aside></div>`;}

export { renderOverview, updateOverviewProjectMetric };
