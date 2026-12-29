"use strict";

(() => {
  const media = matchMedia("(prefers-color-scheme: dark)");
  const key = "gcfi-panel-theme";
  let preference = null;
  try {
    const saved = localStorage.getItem(key);
    preference = saved === "dark" || saved === "light" ? saved : null;
  } catch {
    // The theme still works when browser storage is unavailable.
  }

  function apply() {
    const dark = (preference || document.documentElement.dataset.defaultTheme || (media.matches ? "dark" : "light")) === "dark";
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    const control = document.getElementById("theme-toggle");
    if (control) {
      const action = dark ? "Activer le thème clair" : "Activer le thème sombre";
      control.setAttribute("aria-label", action);
      control.title = action;
    }
    document.querySelector('meta[name="theme-color"]').content = dark ? "#0b101d" : "#f6f5f3";
  }

  apply();
  document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("theme-toggle").addEventListener("click", () => {
      preference = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
      try {
        localStorage.setItem(key, preference);
      } catch {
        // Keep the choice for the current page.
      }
      apply();
    });
    apply();
  });
  media.addEventListener("change", () => {
    if (!preference) {
      apply();
    }
  });
})();
