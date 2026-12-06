import { $, esc, icon } from './dom.js';
import { t } from './i18n.js';
import { session } from './state.js';

function showDialog(dialog, titleKey) {
  const body = $('.dialog-body', dialog);
  if (body) body.setAttribute('tabindex', '0');
  if (dialog.id === 'detail-dialog') {
    const title = $('.dialog-header .eyebrow', dialog);
    if (title) title.textContent = t(titleKey || 'advisoryDetail');
  }

  dialog.showModal();
  if (body) {
    body.scrollTop = 0;
    if (body.scrollHeight > body.clientHeight && !$('[autofocus]', dialog)) body.focus({preventScroll:true});
  }
}

async function confirmAction(message) {
  const dialog = $('#confirm-dialog');
  $('#confirm-message').textContent = message;
  dialog.returnValue = '';
  return new Promise(resolve => {
    dialog.addEventListener('close', () => resolve(dialog.returnValue === 'confirm'), {once:true});
    showDialog(dialog);
  });
}

const pill = (text,cls='') => `<span class="pill ${esc(cls)}">${esc(text)}</span>`;

const button = (label,action,primary=false,ico='') => `<button class="button ${primary?'primary':'secondary'}" data-action="${action}">${ico?icon(ico):''}${esc(t(label))}</button>`;

function toast(message,error=false,kind=''){clearTimeout(session.toastTimer);const el=$('#toast');el.textContent=message;el.className='toast'+(error?' error':'')+(kind==='connection-lost'?' connection-lost':'');el.hidden=false;session.toastTimer=setTimeout(()=>el.hidden=true,6000);}

function heading(title,sub='',actions='',eyebrow=''){return `<div class="page-heading"><div>${eyebrow?`<div class="eyebrow">${esc(eyebrow)}</div>`:''}<h1>${esc(title)}</h1>${sub?`<p class="subtitle">${esc(sub)}</p>`:''}</div><div class="heading-actions">${actions}</div></div>`;}

function empty(title,sub,art='projects',actions=''){return `<div class="empty-state"><div class="empty-art">${icon(art)}</div><h3>${t(title)}</h3><p>${t(sub)}</p>${actions}</div>`;}

function field(name,label,value='',type='text',extra=''){return `<label><span>${t(label)}</span><input type="${type}" name="${name}" value="${esc(value)}" ${extra}></label>`;}

export { button, confirmAction, empty, field, heading, pill, showDialog, toast };
