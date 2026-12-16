(function () {
  try {
    var stored = localStorage.getItem('diptera.theme.v1');
    var meta = document.querySelector('meta[name="color-scheme"]');
    var mql = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)');
    var resolved = stored === 'light' || stored === 'dark' ? stored : mql && mql.matches ? 'dark' : 'light';
    document.documentElement.dataset.theme = resolved;
    if (meta) {
      meta.setAttribute('content', stored === 'light' || stored === 'dark' ? stored : 'light dark');
    }
  } catch (_) {}
})();
