"use strict";

(() => {
  const dashboard = document.getElementById("dashboard");
  const status = document.getElementById("dashboard-status");
  const logout = document.getElementById("dashboard-logout");
  const errorMessage = document.getElementById("dashboard-error");
  const loginUrl = new URL("./index.html", window.location.href);

  async function openDashboard() {
    dashboard.hidden = true;
    status.textContent = "Vérification de la session…";
    status.hidden = false;
    try {
      const companyCode = await panelCompany();
      loginUrl.searchParams.set("entreprise", companyCode);
      const account = await api("/session?companyCode=" + encodeURIComponent(companyCode));
      const accountUrl = new URL(loginUrl);
      accountUrl.searchParams.set("vue", "compte");
      const name = account.displayName.trim();
      const initials = name.split(/\s+/).slice(0, 2).map((part) => [...part][0]).join("");
      const avatar = document.getElementById("dashboard-avatar");
      avatar.textContent = initials.toLocaleUpperCase("fr") || "•";
      avatar.setAttribute("aria-label", "Mon compte · " + account.displayName);
      avatar.href = accountUrl;
      document.getElementById("dashboard-account").href = accountUrl;
      document.getElementById("dashboard-name").textContent = name;

      const now = new Date();
      const timeZone = "Africa/Bangui";
      const date = document.getElementById("dashboard-date");
      date.dateTime = new Intl.DateTimeFormat("fr-CA", { dateStyle: "short", timeZone }).format(now);
      date.textContent = new Intl.DateTimeFormat("fr-FR", { dateStyle: "full", timeZone }).format(now);

      status.hidden = true;
      dashboard.hidden = false;
      if (!window.location.hash) {
        document.getElementById("dashboard-title").focus();
      } else {
        document.getElementById(window.location.hash.slice(1))?.scrollIntoView();
      }
    } catch (error) {
      if (error.status === 401 || error.status === 403) {
        window.location.replace(loginUrl);
        return;
      }
      status.textContent = "Impossible de vérifier la session. Rechargez la page pour réessayer.";
    }
  }

  logout.addEventListener("click", async () => {
    logout.disabled = true;
    errorMessage.hidden = true;
    try {
      await api("/logout", { method: "POST" });
    } catch (error) {
      if (error.status !== 401) {
        errorMessage.textContent = "La déconnexion a échoué. Réessayez.";
        errorMessage.hidden = false;
        logout.disabled = false;
        return;
      }
    }
    window.location.replace(loginUrl);
  });

  window.addEventListener("pageshow", (event) => {
    if (event.persisted) {
      void openDashboard();
    }
  });

  void openDashboard();
})();
