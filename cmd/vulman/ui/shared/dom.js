const $ = (s, root=document) => root.querySelector(s);

const $$ = (s, root=document) => [...root.querySelectorAll(s)];

const esc = v => String(v ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

const icons = {
  overview:'<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  globe:'<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c-4 4-4 14 0 18 4-4 4-14 0-18Z"/>',
  infrastructure:'<path d="M7 17a4 4 0 0 1-1-7.9A6 6 0 0 1 18 8a4.5 4.5 0 0 1 0 9H7Z"/><path d="M8 21h8m-4-4v4"/>',
  projects:'<path d="M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z"/>',
  vulnerabilities:'<path d="M12 3 3 7v6c0 5 9 9 9 9s9-4 9-9V7Z"/><path d="M12 8v5m0 4h.01"/>',
  activity:'<path d="M3 12h4l3-8 4 16 3-8h4"/>',
  settings:'<path d="m9 3-1 3-3 1 1 3-2 2 2 2-1 3 3 1 1 3h6l1-3 3-1-1-3 2-2-2-2 1-3-3-1-1-3Z"/><circle cx="12" cy="12" r="3"/>',
  refresh:'<path d="M20 7v5h-5M4 17v-5h5"/><path d="M6 7a7 7 0 0 1 12-1l2 3M4 15l2 3a7 7 0 0 0 12-1"/>',
  edit:'<path d="M4 20l1-5L16 4a2.8 2.8 0 0 1 4 4L9 19l-5 1Zm10-14 4 4"/>',
  scanCode:'<path d="m5 4-3.5 3.5L5 11m4.5-7L13 7.5 9.5 11"/><circle cx="15.5" cy="15.5" r="4.5"/><path d="m19 19 3 3"/>',
  plus:'<path d="M12 5v14M5 12h14"/>',
  clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  search:'<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',
  check:'<path d="m5 12 4 4L19 6"/>',
  info:'<circle cx="12" cy="12" r="9"/><path d="M12 11v6m0-10h.01"/>',
  stack:'<path d="m12 3 10 5-10 5L2 8Zm-9 10 9 5 9-5M3 18l9 5 9-5"/>',
  leaf:'<path d="M20 3C6 1 2 8 5 15s16 6 15-12Z"/><path d="M4 22 15 9M9 17V9"/>',
  eye:'<path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6Z"/><circle cx="12" cy="12" r="2.5"/>',
  chevron:'<path d="m6 9 6 6 6-6"/>',
  eyeOff:'<path d="M3 3l18 18M9 6.5a10 10 0 0 1 3-.5c6.5 0 10 6 10 6a15 15 0 0 1-3 3.4M15 17.5a10 10 0 0 1-3 .5c-6.5 0-10-6-10-6a15 15 0 0 1 3-3.4"/>'
};

const icon = n => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${icons[n]||icons.stack}</svg>`;

const route = () => location.hash.slice(1).split('/');

const safeURL = u => {try {const x=new URL(u);return ['https:','http:'].includes(x.protocol)?esc(x.href):'';}catch{return '';}};

export { $, $$, esc, icon, route, safeURL };
