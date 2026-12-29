"use strict";

const element = (id) => document.getElementById(id);
const views = ["sign-in", "registration", "account"];
const roleLabels = {
  OWNER: "Propriétaire",
  MANAGER: "Gérant",
  CASHIER: "Caissier",
  RESELLER: "Revendeur"
};
const expirationFormat = new Intl.DateTimeFormat("fr-FR", { dateStyle: "medium", timeStyle: "short" });
let invitationToken = null;

class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function api(path, options) {
  return requestJson("/api/v1/auth" + path, options);
}

async function requestJson(path, { method = "GET", body } = {}) {
  const headers = { Accept: "application/json" };
  if (method === "POST") {
    headers["X-GCFI-Request"] = "1";
  }
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  let response;
  try {
    response = await fetch(path, {
      method,
      headers,
      credentials: "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body)
    });
  } catch {
    throw new ApiError(0, "Connexion au serveur impossible. Réessayez.");
  }

  const result = await response.json().catch(() => null);
  if (!response.ok || result === null) {
    throw new ApiError(response.status, result?.error || "Le serveur n’a pas pu traiter la demande.");
  }
  return result;
}

function message(id, text = "") {
  const feedback = element(id);
  feedback.textContent = text;
  feedback.hidden = !text;
}

function show(view, focus = true) {
  document.body.dataset.view = view;
  document.querySelector('meta[name="theme-color"]').content = view === "account" ? "#0b101d" : "#f6f5f3";
  element("loading").hidden = true;
  for (const id of views) {
    element(id).hidden = id !== view;
  }
  if (focus) {
    element(view + "-title").focus();
  }
}

function clearInvitationResult() {
  element("invitation-result").hidden = true;
  element("invitation-link").value = "";
  element("invitation-expiration").textContent = "";
  message("copy-status");
}

function showLogin(notice = "", email = "", focus = true) {
  invitationToken = null;
  element("registration-form").reset();
  element("invitation-form").reset();
  clearInvitationResult();
  element("login-email").value = email;
  element("login-password").value = "";
  message("login-error");
  message("login-notice", notice);
  show("sign-in", focus);
}

function showAccount(user) {
  element("account-name").textContent = user.displayName;
  element("account-email").textContent = user.email;
  element("account-role").textContent = roleLabels[user.role] || user.role;
  element("invitations").hidden = user.role !== "OWNER";
  message("invitation-error");
  message("logout-error");
  show("account");
}

function openInvitation() {
  const fragment = window.location.hash;
  if (!fragment.startsWith("#token=")) {
    return false;
  }

  invitationToken = new URLSearchParams(fragment.slice(1)).get("token");
  // Keep the token in memory and remove it from the address bar and current history entry.
  history.replaceState(null, "", window.location.pathname + window.location.search);
  if (!/^[A-Za-z0-9_-]{43}$/.test(invitationToken || "")) {
    showLogin("Ce lien d’invitation est incomplet. Demandez un nouveau lien.");
    return true;
  }

  element("registration-form").reset();
  message("registration-error");
  show("registration");
  return true;
}

async function submit(button, errorId, action) {
  if (button.disabled) {
    return;
  }
  message(errorId);
  button.disabled = true;
  try {
    await action();
  } catch (error) {
    message(errorId, error instanceof ApiError ? error.message : "Une erreur est survenue. Réessayez.");
  } finally {
    button.disabled = false;
  }
}

element("login-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const payload = Object.fromEntries(new FormData(form));
  void submit(form.querySelector("button[type=submit]"), "login-error", async () => {
    const { companyCode } = await requestJson("/panel/settings");
    const session = await api("/login", { method: "POST", body: { ...payload, companyCode } });
    form.elements.password.value = "";
    message("login-notice");
    showAccount(session.account);
  });
});

element("registration-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const { name, password, confirmation } = Object.fromEntries(new FormData(form));
  if (password !== confirmation) {
    message("registration-error", "Les mots de passe ne correspondent pas.");
    form.elements.confirmation.focus();
    return;
  }
  if ([...password].length < 15 || new TextEncoder().encode(password).length > 72) {
    message("registration-error", "Saisissez au moins 15 caractères et au plus 72 octets UTF-8.");
    form.elements.password.focus();
    return;
  }

  const token = invitationToken;
  void submit(form.querySelector("button[type=submit]"), "registration-error", async () => {
    if (!token) {
      throw new ApiError(401, "Ouvrez le lien d’invitation transmis par votre administrateur.");
    }
    const user = await api("/register", { method: "POST", body: { token, name, password } });
    showLogin("Votre compte a été créé. Connectez-vous avec votre adresse e-mail et votre mot de passe.", user.email);
  });
});

element("invitation-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const payload = Object.fromEntries(new FormData(form));
  void submit(form.querySelector("button[type=submit]"), "invitation-error", async () => {
    clearInvitationResult();
    let invitation;
    try {
      invitation = await api("/invitations", { method: "POST", body: payload });
    } catch (error) {
      if (error.status === 401) {
        showLogin("Votre session a expiré. Reconnectez-vous.");
        return;
      }
      throw error;
    }

    element("invitation-link").value = invitation.link;
    element("invitation-expiration").textContent =
      "Expire le " + expirationFormat.format(new Date(invitation.expiresAt)) + ". Lien à usage unique.";
    element("invitation-result").hidden = false;
    form.reset();
    element("copy-invitation").focus();
  });
});

element("copy-invitation").addEventListener("click", async () => {
  const link = element("invitation-link");
  try {
    await navigator.clipboard.writeText(link.value);
    message("copy-status", "Lien copié.");
  } catch {
    link.select();
    message("copy-status", "Lien sélectionné. Copiez-le avec votre clavier.");
  }
});

element("logout").addEventListener("click", (event) => {
  void submit(event.currentTarget, "logout-error", async () => {
    try {
      await api("/logout", { method: "POST" });
    } catch (error) {
      if (error.status !== 401) {
        throw error;
      }
    }
    showLogin("Vous êtes déconnecté.");
  });
});

window.addEventListener("hashchange", openInvitation);

async function start() {
  if (openInvitation()) {
    return;
  }
  element("loading").hidden = false;
  try {
    const account = await api("/session");
    if (!invitationToken) {
      showAccount(account);
    }
  } catch (error) {
    if (!invitationToken) {
      showLogin(error.status === 401 ? "" : "La session n’a pas pu être vérifiée.", "", false);
    }
  }
}

void start();
