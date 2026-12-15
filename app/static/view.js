import { $, api, h, json, showError } from './common.js';

const path = `artifacts/${encodeURIComponent(document.body.dataset.uid)}`;

async function load() {
  const [artifact, me] = await Promise.all([json(path), json('auth/me')]);
  document.title = $('h1').textContent = artifact.title;
  $('#byline').textContent = `${artifact.owner} — ${new Date(artifact.updated_at * 1000).toLocaleDateString()}`;
  $('#raw').href = `/_/${path}/raw?download=true`;
  $('#access').value = artifact.visibility;
  $('#access').disabled = $('#delete').hidden = artifact.owner !== me?.username;
  $('header').hidden = false;

  // Scripts run, but in an opaque origin: no cookies, no API. The response's CSP sandbox enforces the same.
  const frame = h('iframe', { title: artifact.title, src: `/_/${path}/raw?render=true` });
  frame.sandbox = 'allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox';
  $('main').replaceChildren(frame);
}

$('#access').onchange = async ({ target }) => {
  const body = new URLSearchParams({ visibility: target.value });
  try {
    await api(path, { method: 'PATCH', body });
  } catch (e) {
    target.value = target.value === 'public' ? 'private' : 'public';
    alert(e.message);
  }
};

$('#delete').onclick = () => {
  if (confirm('Delete this artifact?')) {
    api(path, { method: 'DELETE' }).then(() => { location.href = '/'; }, (e) => alert(e.message));
  }
};

$('#menu').onclick = () => $('#menu').hidePopover();
window.onblur = () => $('#menu').hidePopover(); // clicks inside the iframe don't reach this page

load().catch(showError($('main')));
