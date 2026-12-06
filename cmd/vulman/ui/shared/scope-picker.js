import { $, $$, esc, icon } from './dom.js';
import { t } from './i18n.js';

function scopeSearchHTML(disabled = false, searchKey = 'scopeSearch', emptyKey = 'scopeSearchEmpty') {
  return `<div class="scope-search" role="search">${icon('search')}<input type="search" data-scope-search aria-label="${esc(t(searchKey))}" placeholder="${esc(t(searchKey))}" autocomplete="off" spellcheck="false" ${disabled ? 'disabled' : ''}><button type="button" class="icon-button" data-action="clear-scope-search" aria-label="${esc(t('scopeSearchClear'))}" title="${esc(t('scopeSearchClear'))}" hidden>×</button></div><p class="scope-search-empty" data-scope-empty role="status" aria-live="polite" hidden>${esc(t(emptyKey))}</p>`;
}

function filterScopeChoices(input) {
  const menu = input.closest('.scope-picker-menu');
  if (!menu) return;
  const terms = input.value.normalize('NFKC').toLowerCase().trim().split(/\s+/).filter(Boolean);
  let matches = 0;
  for (const row of $$('.scope-group .scope-choice', menu)) {
    const text = (row.textContent || '').normalize('NFKC').toLowerCase();
    row.hidden = !terms.every(term => text.includes(term));
    if (!row.hidden) matches++;
  }
  for (const group of $$('.scope-group', menu)) {
    group.hidden = !$$('.scope-choice', group).some(row => !row.hidden);
  }
  $('[data-scope-empty]', menu).hidden = !terms.length || matches > 0;
  $('[data-action="clear-scope-search"]', menu).hidden = !input.value.length;
  menu.scrollTop = 0;
  const picker = menu.closest('details.scope-picker');
  if (picker) positionScopePicker(picker);
}

function clearScopeSearch(button) {
  const menu = button.closest('.scope-picker-menu');
  const input = menu && $('[data-scope-search]', menu);
  if (!input) return;
  input.value = '';
  filterScopeChoices(input);
  input.focus({preventScroll:true});
}

function scopePickerToggled(picker) {
  const search = $('[data-scope-search]', picker);
  if (picker.open) {
    positionScopePicker(picker);
    search?.focus({preventScroll:true});
  } else if (search) {
    search.value = '';
    filterScopeChoices(search);
  }
}

function positionScopePicker(picker) {
  if (!picker.open) return;
  const summary = $('summary', picker);
  const menu = $('.scope-picker-menu', picker);
  if (!summary || !menu) return;

  const rect = summary.getBoundingClientRect();
  const margin = 16, gap = 7;
  const below = Math.max(0, window.innerHeight - rect.bottom - gap - margin);
  const above = Math.max(0, rect.top - gap - margin);
  const desired = Math.min(420, menu.scrollHeight);
  const upwards = below < Math.min(200, desired) && above > below;
  menu.style.maxHeight = Math.floor(Math.min(420, upwards ? above : below)) + 'px';
  menu.style.top = upwards ? 'auto' : 'calc(100% + 7px)';
  menu.style.bottom = upwards ? 'calc(100% + 7px)' : 'auto';

  const width = menu.offsetWidth;
  const left = Math.min(Math.max(rect.right - width, margin), Math.max(margin, window.innerWidth - margin - width));
  menu.style.right = Math.round(rect.right - left - width) + 'px';
}

function positionOpenScopePickers(event) {
  if (event?.target?.closest?.('.scope-picker-menu')) return;
  $$('details.scope-picker[open]').forEach(positionScopePicker);
}

function closeAssessmentPicker(event) {
  if (event.type === 'keydown' && event.key === 'Enter' && event.target.matches?.('[data-scope-search]')) {
    event.preventDefault();
    return;
  }

  for (const picker of $$('details.scope-picker[open]')) {
    if (event.type === 'keydown') {
      if (event.key !== 'Escape' || !picker.contains(event.target)) continue;
      picker.open = false;
      $('summary', picker).focus();
    } else if (!picker.contains(event.target)) picker.open = false;
  }
}

export { clearScopeSearch, closeAssessmentPicker, filterScopeChoices, positionOpenScopePickers, positionScopePicker, scopePickerToggled, scopeSearchHTML };
