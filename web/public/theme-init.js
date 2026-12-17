// Static, constant pre-hydration theme script (no user input, no DOM HTML
// injection). Loaded from <head> so the persisted theme is applied before
// first paint and avoids a dark/light flash. Keep in sync with lib/theme.ts.
(function () {
  var theme = 'dark';
  try {
    var stored = window.localStorage.getItem('rt_theme');
    if (stored === 'light' || stored === 'dark' || stored === 'system') {
      theme = stored;
    }
  } catch (e) {
    // localStorage unavailable; fall back to dark.
  }
  var resolved = theme;
  if (theme === 'system') {
    try {
      resolved = window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    } catch (e) {
      resolved = 'dark';
    }
  }
  document.documentElement.setAttribute('data-theme', resolved);
})();
