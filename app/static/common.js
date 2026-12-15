export const $ = (selector) => document.querySelector(selector);

export function h(tag, props = {}, ...children) {
  const el = Object.assign(document.createElement(tag), props);
  el.append(...children.filter(Boolean));
  return el;
}

export async function api(path, options) {
  const r = await fetch(`/_/${path}`, options);
  if (r.status === 401) {
    location.href = `/_/auth/login?next=${encodeURIComponent(location.pathname)}`;
    return new Promise(() => {}); // leaving the page
  }
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail ?? `Error ${r.status}`);
  return r;
}

export const json = async (path, options) => (await api(path, options)).json();

export const showError = (el) => (e) => el.replaceChildren(h('p', { className: 'empty' }, e.message));
