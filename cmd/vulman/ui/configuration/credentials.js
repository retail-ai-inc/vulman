import { invoke } from '../shared/bridge.js';
import { githubTokenSettingsHash } from '../shared/constants.js';
import { $, esc, icon } from '../shared/dom.js';
import { t } from '../shared/i18n.js';
import { credentialUI, projectUI, session } from '../shared/state.js';
import { toast } from '../shared/view.js';

const credentialLabels = {nvd:'NVD API key', openai:'OpenAI API key', claude:'Claude API key', snyk:'snykTokenLabel', github:'githubTokenLabel'};

const credentialDots = '••••••';

const credentialPreviewRequests = new WeakMap();

function credentialToggleLabel(name, visible) {
  return t(visible ? 'hideCredential' : 'showCredential') + ' · ' + t(credentialLabels[name]);
}

function setCredentialVisibility(field, visible) {
  field.classList.remove('credential-preview-selected');
  const button = $('[data-credential-toggle]', field);
  const label = credentialToggleLabel(button.dataset.credentialToggle, visible);
  button.setAttribute('aria-label', label);
  button.setAttribute('aria-pressed', String(visible));
  button.title = label;
  button.innerHTML = icon(visible ? 'eyeOff' : 'eye');
  if (!visible) {
    credentialPreviewRequests.delete(button);
    $('[data-credential-input]', field).type = 'password';
    const preview = $('.credential-preview', field);
    preview.classList.remove('credential-preview-inline');
    preview.textContent = '';
  }
}

async function toggleCredential(button) {
  const form = button.closest('form');
  if ($('button[type="submit"]', form).disabled) return;
  const field = button.closest('.credential-field');
  const input = $('[data-credential-input]', field);
  const name = button.dataset.credentialToggle;
  const visible = button.getAttribute('aria-pressed') !== 'true';
  const hasSavedKey = input.dataset.credentialSaved === 'true' && !credentialUI.clearing.has(name);
  input.placeholder = !visible && hasSavedKey ? credentialDots : '';
  setCredentialVisibility(field, visible);
  if (!visible) return;

  if (input.value) {
    input.type = 'text';
    return;
  }
  if (credentialUI.clearing.has(name)) {
    $('.credential-preview', field).textContent = t('noSavedCredential');
    return;
  }

  const request = invoke('SavedCredentialPreview', name);
  credentialPreviewRequests.set(button, request);
  const isCurrent = () => button.isConnected && credentialPreviewRequests.get(button) === request && !input.value;
  try {
    const masked = await request;
    if (isCurrent()) {
      input.dataset.credentialSaved = String(Boolean(masked));
      const preview = $('.credential-preview', field);
      preview.classList.toggle('credential-preview-inline', Boolean(masked));
      preview.textContent = masked || t('noSavedCredential');
    }
  } catch {
    if (isCurrent()) {
      setCredentialVisibility(field, false);
      input.placeholder = hasSavedKey ? credentialDots : '';
      toast(t('credentialPreviewError'), true);
    }
  } finally {
    if (credentialPreviewRequests.get(button) === request) credentialPreviewRequests.delete(button);
  }
}

function clearCredential(button) {
  const field = button.closest('.credential-field');
  credentialUI.clearing.add(button.dataset.clearToken);
  const input = $('[data-credential-input]', field);
  input.value = '';
  input.placeholder = '';
  setCredentialVisibility(field, false);
  button.textContent = t('removeKey');
}

function handleCredentialKeydown(event) {
  const control = event.target.closest('[data-credential-input], [data-credential-toggle]');
  if (!control || event.isComposing || session.changingDataDirectory) return false;
  const field = control.closest('.credential-field');
  const input = $('[data-credential-input]', field);
  if (input.value || $('button[type="submit"]', input.form).disabled) return false;

  const selectAll = (event.metaKey || event.ctrlKey) && !event.altKey && !event.shiftKey && event.key.toLowerCase() === 'a';
  if (selectAll && (input.placeholder || $('.credential-preview-inline', field))) {
    event.preventDefault();
    input.focus();
    field.classList.add('credential-preview-selected');
    return true;
  }
  if (!field.classList.contains('credential-preview-selected') || ['Alt', 'Control', 'Meta', 'Shift'].includes(event.key)) return false;

  field.classList.remove('credential-preview-selected');
  if (event.key !== 'Backspace' && event.key !== 'Delete') return false;
  event.preventDefault();
  clearCredential($('[data-clear-token]', field));
  return true;
}

function credentialSettingsHTML() {
  const back = projectUI.tokenSetup && location.hash === githubTokenSettingsHash
    ? `<button type="button" class="button secondary small github-token-return" data-action="return-to-project-form">${t('returnToProjectForm')}</button>`
    : '';
  const fields = Object.entries(credentialLabels).map(([name, label]) => {
    const id = 'credential-' + name;
    const toggleLabel = esc(credentialToggleLabel(name, false));
    const saved = Boolean(session.workspace.saved_token_status?.[name]);
    const hint = name === 'snyk' ? `<p class="credential-hint" id="${id}-hint">${t('snykTokenHint')}</p>` : '';
    return `<div class="credential-field">
      <label for="${id}" class="token-label">${t(label)}<span class="token-configured">${t(session.workspace.token_status[name]?'configured':'notConfigured')}</span></label>
      <div class="credential-input">
        <input type="password" name="token_${name}" id="${id}" data-credential-input data-credential-saved="${saved}" placeholder="${saved ? credentialDots : ''}" autocomplete="new-password" spellcheck="false" autocapitalize="off"${hint ? ` aria-describedby="${id}-hint"` : ''}>
        <output class="credential-preview" id="${id}-preview"></output>
        <button type="button" class="icon-button credential-eye" data-action="toggle-credential" data-credential-toggle="${name}" aria-label="${toggleLabel}" title="${toggleLabel}" aria-controls="${id} ${id}-preview" aria-pressed="false">${icon('eye')}</button>
      </div>
      <button class="clear-token" type="button" data-clear-token="${name}">${t('clear')}</button>
      ${hint}
    </div>`;
  }).join('');
  return `<section class="settings-section"><h3>${t('tokens')}</h3><p>${t('tokensHint')}</p><div class="form-grid">${fields}</div>${back}</section>`;
}

export { clearCredential, credentialLabels, credentialSettingsHTML, handleCredentialKeydown, setCredentialVisibility, toggleCredential };
