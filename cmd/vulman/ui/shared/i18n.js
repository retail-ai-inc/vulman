import { defaultLanguage } from './constants.js';
import { $, $$, esc } from './dom.js';
import { session } from './state.js';

const t = key => session.localizations[session.language]?.messages[key] || session.localizations[defaultLanguage]?.messages[key] || key;

// Messages are translated when rendered so stored workflow history follows the
// selected language. Legacy string-only history remains readable.
function messageText(message, depth = 0) {
  if (typeof message === 'string') return message;
  if (!message || depth > 12) return '';
  if (Array.isArray(message)) return message.map(item => messageText(item, depth + 1)).filter(Boolean).join(' · ');
  if (typeof message.code !== 'string') return '';
  const key = 'error_' + message.code;
  const template = message.code === 'multiple' ? '' :
    session.localizations[session.language]?.messages[key] || session.localizations[defaultLanguage]?.messages[key] || message.fallback || t('error_unexpected');
  const text = template.replace(/\{([a-zA-Z0-9_]+)\}/g, (placeholder, key) =>
    message.params && Object.hasOwn(message.params, key) ? String(message.params[key]) : placeholder);
  const causes = Array.isArray(message.causes) ? message.causes.map(item => messageText(item, depth + 1)).filter(Boolean).join(' · ') : '';
  return [text, causes].filter(Boolean).join(': ');
}

function formatError(error) {
  return messageText(error?.cause) || messageText(error) || error?.message || t('error_unexpected');
}

function runWarnings(run) {
  const warnings = run.warnings || [];
  const messages = run.warning_messages || [];
  return Array.from({length:Math.max(warnings.length, messages.length)}, (_, index) =>
    messageText(messages[index]) || warnings[index] || '');
}

const supportedLanguage = code => Object.hasOwn(session.localizations, code) ? code : defaultLanguage;

const formatLocale = () => session.localizations[session.language]?.locale || session.language;

function languageOptions() {
  return Object.entries(session.localizations).map(([code, localization]) => {
    const value = esc(code);
    return `<option value="${value}" lang="${value}" ${code === session.language ? 'selected' : ''}>${esc(localization.name)}</option>`;
  }).join('');
}

const fmtDate = d => !d || d.startsWith('0001') ? '—' : new Date(d).toLocaleString(formatLocale(),{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});

const validDate = d => d && !d.startsWith('0001');

const severityKey = v => ({CRITICAL:'critical',HIGH:'high',MEDIUM:'medium',LOW:'low',UNKNOWN:'unknown'})[v] || 'unknown';

function localize(root=document){$$('[data-t]',root).forEach(el=>el.textContent=t(el.dataset.t));document.documentElement.lang=session.language;const languageSelect=$('#language-select');languageSelect.value=session.language;languageSelect.setAttribute('aria-label',t('uiLanguage'));}

export { fmtDate, formatError, formatLocale, languageOptions, localize, messageText, runWarnings, severityKey, supportedLanguage, t, validDate };
