// Startup and routing. Features request refreshes through shared/lifecycle.js.
import { releaseCloudEditor } from './authentication.js';
import { renderSettings } from './configuration/index.js';
import { bindFilters, cancelFindingSearch, filtersHTML, findingsTable } from './findings/index.js';
import { renderInfrastructure } from './infrastructure/index.js';
import { renderOverview } from './overview.js';
import { pollState } from './polling.js';
import { activityList, projectList, renderProject, renderProjectDeletion, renderProjectEditor } from './projects.js';
import { invoke } from './shared/bridge.js';
import { defaultLanguage } from './shared/constants.js';
import { findingSeverities, githubTokenSettingsHash, newProjectHash } from './shared/constants.js';
import { $, esc, icon, route } from './shared/dom.js';
import { formatError, languageOptions, localize, supportedLanguage, t } from './shared/i18n.js';
import { pollInfrastructure, refresh, render } from './shared/lifecycle.js';
import { findingUI, projectUI, session } from './shared/state.js';
import { button, heading, toast } from './shared/view.js';
import { mountActiveSyncs, syncAllControls } from './workflows.js';

async function refreshWorkspace(renderPage=true){session.workspace=await invoke('State');session.language=supportedLanguage(session.workspace.settings.language);localize();if(renderPage)render();}

function renderNav(){const active=route()[0]||'overview';const findingCount=session.workspace.projects.reduce((total,p)=>total+(p.findings?.length||0),0);$('#nav').innerHTML=['overview','projects','infrastructure','vulnerabilities','activity','settings'].map(n=>`${n==='settings'?'<div class="nav-separator"></div>':''}<a class="nav-link ${active===n||(active==='project'&&n==='projects')?'active':''}" href="#${n}">${icon(n)}<span>${t(n)}</span>${n==='projects'&&session.workspace.projects.length?`<span class="nav-count">${session.workspace.projects.length}</span>`:n==='vulnerabilities'&&findingCount?`<span class="nav-count">${findingCount}</span>`:''}</a>`).join('');$('#breadcrumb-page').textContent=t(active==='project'?'projects':active);}

function renderPage(){if(session.pendingPageRender)return;const currentRoute=route();if(!(currentRoute[0]==='infrastructure'&&(currentRoute[1]==='new'||currentRoute[2]==='edit')))releaseCloudEditor();cancelFindingSearch();renderNav();const [page,id,view]=route();if(location.hash===newProjectHash)renderProjectEditor();else if(page==='infrastructure')renderInfrastructure();else if(page==='projects')$('#main').innerHTML=heading(t('projects'),t('projectsSub'),button('addProject','new-project',true,'plus'))+`<div class="panel"><div class="panel-head"><h2>${t('yourProjects')}</h2></div>${projectList(session.workspace.projects, true)}</div>`;else if(page==='vulnerabilities'){$('#main').innerHTML=heading(t('vulnerabilities'),t('vulnsSub'),session.workspace.projects.length?syncAllControls(true):'')+filtersHTML(true)+`<div class="panel" id="finding-results">${findingsTable()}</div>`;bindFilters();}else if(page==='activity')$('#main').innerHTML=heading(t('activity'),t('activitySub'))+`<div class="panel">${activityList()}</div>`;else if(page==='settings')renderSettings();else if(page==='project'){if(view==='edit')renderProjectEditor(id);else if(view==='delete')renderProjectDeletion(id);else renderProject(id);}else renderOverview();mountActiveSyncs();}

function renderNavigation() {
  cancelFindingSearch();
  if (projectUI.lockfileOptionsContext && projectUI.lockfileOptionsContext.hash !== location.hash) {
    projectUI.lockfileOptionsContext = null;
    $('#lockfile-options-dialog').close();
  }
  if (session.pendingPageRender) cancelAnimationFrame(session.pendingPageRender);
  session.pendingPageRender = 0;

  const [page, severity] = route();
  if (page === 'vulnerabilities') findingUI.filter.severity = findingSeverities.includes(severity) ? severity : '';
  if (page && page !== 'overview' && page !== 'vulnerabilities') {
    render();
    if (location.hash === githubTokenSettingsHash) {
      const token = $('#settings-form input[name="token_github"]');
      token?.scrollIntoView({block:'center'});
      token?.focus({preventScroll:true});
    } else if (page === 'settings' && ['openai','claude'].includes(severity)) {
      const field = route()[2] === 'model' ? severity + '_model' : 'token_' + severity;
      const input = $('#settings-form input[name="' + field + '"]');
      input?.scrollIntoView({block:'center'});
      input?.focus({preventScroll:true});
    } else {
      window.scrollTo(0, 0);
    }
    return;
  }

  const hash = location.hash;
  renderNav();
  $('#main').innerHTML = `<p class="loading" role="status">${esc(t('renderingPage'))}</p>`;
  window.scrollTo(0, 0);

  // Let the WebView paint the loading message before generating the page.
  session.pendingPageRender = requestAnimationFrame(() => {
    session.pendingPageRender = requestAnimationFrame(() => {
      session.pendingPageRender = 0;
      if (location.hash !== hash) return;
      try {
        render();
      } catch (err) {
        showPageError(err);
      }
    });
  });
}

function showPageError(err) {
  const title = Object.hasOwn(session.localizations, defaultLanguage) ? t('errorTitle') : 'Vulman';
  $('#main').innerHTML = `<div class="error-page"><h1>${esc(title)}</h1><p>${esc(formatError(err))}</p></div>`;
}

async function boot() {
  try {
    session.localizations = await invoke('Localizations');
    const select = $('#language-select');
    select.innerHTML = languageOptions();
    await refresh(false);
    select.disabled = false;
    renderNavigation();
    if (session.workspace.storage_warning) toast(t(session.workspace.storage_warning), true);
    setInterval(pollState, 2000);
    setInterval(pollInfrastructure, 2000);
  } catch (err) {
    showPageError(err);
  }
}

export { boot, refreshWorkspace, renderNav, renderNavigation, renderPage };
