// ai-artifacts frontend helpers (no inline JS anywhere: CSP is script-src 'self')
document.addEventListener('DOMContentLoaded', () => {
  // human-friendly timestamps
  document.querySelectorAll('[data-ts]').forEach((el) => {
    const ts = parseFloat(el.getAttribute('data-ts'));
    if (!Number.isNaN(ts)) {
      const d = new Date(ts * 1000);
      el.textContent = d.toLocaleDateString(undefined, { day: '2-digit', month: 'short', year: 'numeric' });
      el.title = d.toLocaleString();
    }
  });

  // copy buttons
  document.querySelectorAll('[data-copy]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const text = btn.getAttribute('data-copy');
      try {
        await navigator.clipboard.writeText(text);
      } catch {
        const ta = document.createElement('textarea');
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      const original = btn.textContent;
      btn.textContent = 'Copied ✓';
      setTimeout(() => { btn.textContent = original; }, 1500);
    });
  });

  // upload modal
  const modal = document.getElementById('upload-modal');
  const uploadBtn = document.getElementById('btn-upload');
  if (uploadBtn && modal) {
    const form = modal.querySelector('form');
    if (form) form.action = uploadBtn.getAttribute('data-upload-action') || '/upload';
    uploadBtn.addEventListener('click', () => modal.showModal());
  }
  document.querySelectorAll('[data-close-modal]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const dlg = btn.closest('dialog');
      if (dlg) dlg.close();
    });
  });

  // confirm dialogs (replaces inline onsubmit)
  document.querySelectorAll('[data-confirm]').forEach((el) => {
    el.addEventListener('submit', (ev) => {
      if (!confirm(el.getAttribute('data-confirm') || 'Are you sure?')) ev.preventDefault();
    });
  });

  // html preview sandbox toggle
  const toggle = document.getElementById('html-sandbox-scripts');
  const frame = document.getElementById('html-frame');
  if (toggle && frame) {
    const base = toggle.getAttribute('data-iframe-src');
    toggle.addEventListener('change', () => {
      frame.src = base + (toggle.checked ? '?scripts=1' : '');
    });
  }
});
