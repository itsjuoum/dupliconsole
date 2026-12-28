(() => {
  try {
    // A server-rendered user preference wins; otherwise use the browser choice.
    if (document.documentElement.dataset.theme) return;
    const theme = window.localStorage.getItem("dupliconsole-theme");
    if (theme === "light" || theme === "dark") {
      document.documentElement.dataset.theme = theme;
    }
  } catch (_) {
    // Storage unavailable: fall back to the system color scheme.
  }
})();
