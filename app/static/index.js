import { $, h, json, showError } from './common.js';

const me = await json('auth/me');
$('#name').textContent = me.name;
$('#logout').onclick = async () => {
  location.href = (await json('auth/logout', { method: 'POST' })).redirect;
};

const card = (a) => h('a', { className: 'card', href: `/a/${a.uid}` },
  h('div', { className: 'row' },
    h('span', { className: `badge ${a.mime_type.replace(/\W/g, '-')}` }, a.mime_type),
    a.visibility === 'private' && h('span', { className: 'badge private' }, 'private'),
    a.owner !== me.username && h('span', { className: 'dim' }, `@${a.owner}`),
  ),
  h('strong', {}, a.title),
  a.short_name && h('code', {}, `/${a.short_name}`),
  a.tags.length > 0 && h('div', { className: 'tags' }, a.tags.map((t) => `#${t}`).join(' ')),
  h('time', { className: 'dim' }, new Date(a.updated_at * 1000).toLocaleDateString()),
);

let latest = 0;

async function load() {
  const request = ++latest;
  const artifacts = await json(`artifacts?${new URLSearchParams(new FormData($('#filter')))}`);
  if (request !== latest) return; // the filter changed meanwhile
  $('#grid').replaceChildren(...(artifacts.length
    ? artifacts.map(card)
    : [h('p', { className: 'empty' }, `No artifacts here. Agents publish over MCP at ${location.origin}/mcp`)]));
}

const refresh = () => load().catch(showError($('#grid')));
$('#filter').onchange = refresh;
$('#filter').onsubmit = (e) => { e.preventDefault(); refresh(); };
refresh();

$('#open-upload').onclick = () => $('dialog').showModal();
$('#close-upload').onclick = () => $('dialog').close();
$('#upload').onsubmit = async (e) => {
  e.preventDefault();
  try {
    location.href = `/a/${(await json('artifacts', { method: 'POST', body: new FormData(e.target) })).uid}`;
  } catch (err) {
    $('#upload .error').textContent = err.message;
  }
};
