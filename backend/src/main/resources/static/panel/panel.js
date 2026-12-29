"use strict";

const element = (id) => document.getElementById(id);
const views = ["sign-in", "registration", "account", "public-signup", "verify-signup", "complete-signup", "forgot-password", "reset-password"];
const roleLabels = {
  OWNER: "Propriétaire",
  MANAGER: "Gérant",
  CASHIER: "Caissier",
  RESELLER: "Revendeur"
};
const expirationFormat = new Intl.DateTimeFormat("fr-FR", { dateStyle: "medium", timeStyle: "short" });
let linkToken = null;
let signupChallenge = null;

function message(id, text = "") {
  const feedback = element(id);
  feedback.textContent = text;
  feedback.hidden = !text;
}

function show(view, focus = true) {
  if (document.body.dataset.view === "public-signup" && view !== "public-signup") {
    signupForm.reset();
  }
  for (const button of document.querySelectorAll("[data-password-toggle]")) {
    element(button.getAttribute("aria-controls")).type = "password";
    button.dataset.visible = "false";
    button.setAttribute("aria-label", "Afficher le mot de passe");
    button.title = "Afficher le mot de passe";
  }
  document.body.dataset.view = view;
  document.body.dataset.mode = view === "account" ? "account" : "auth";
  document.querySelector('meta[name="theme-color"]').content = view === "account" || document.documentElement.dataset.theme === "dark" ? "#0b101d" : "#f6f5f3";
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
  linkToken = null;
  signupChallenge = null;
  element("registration-form").reset();
  element("invitation-form").reset();
  clearInvitationResult();
  element("login-email").value = email;
  element("login-password").value = "";
  element("login-form").elements.rememberMe.checked = false;
  message("login-error");
  message("login-notice", notice);
  show("sign-in", focus);
}

function showAccount(user, companyCode) {
  element("dashboard-link").href = "./dashboard.html?entreprise=" + encodeURIComponent(companyCode);
  element("account-name").textContent = user.displayName;
  element("account-email").textContent = user.email;
  element("account-role").textContent = roleLabels[user.role] || user.role;
  element("invitations").hidden = user.role !== "OWNER";
  message("invitation-error");
  message("logout-error");
  show("account");
}

function clearFragment() {
  history.replaceState(null, "", window.location.pathname + window.location.search);
}

const tokenViews = { token: "registration", activate: "complete-signup", reset: "reset-password" };

function openAuthRoute() {
  const fragment = window.location.hash;
  const action = { "#inscription": "public-signup", "#mot-de-passe-oublie": "forgot-password" }[fragment];
  if (action) {
    linkToken = null;
    const form = element(action + "-form");
    form.reset();
    form.elements.email.value = element("login-email").value;
    if (action === "public-signup") {
      signupGeneration++;
      signupChallenge = null;
      showSignupStep(0, false);
    }
    if (action === "forgot-password") {
      message("forgot-password-notice");
    }
    message(action + "-error");
    show(action);
    return true;
  }
  if (fragment === "#connexion") {
    clearFragment();
    showLogin();
    return true;
  }

  const params = new URLSearchParams(fragment.slice(1));
  const key = Object.keys(tokenViews).find((name) => params.has(name));
  if (!key) {
    return false;
  }
  const token = params.get(key);
  clearFragment();
  if (!/^[A-Za-z0-9_-]{43}$/.test(token || "")) {
    showLogin("Ce lien est incomplet. Demandez un nouveau lien.");
    return true;
  }

  linkToken = token;
  const view = tokenViews[key];
  element(view + "-form").reset();
  message(view + "-error");
  show(view);
  return true;
}

function validConfirmation(form, errorId) {
  const password = form.elements.password.value;
  if (password !== form.elements.confirmation.value) {
    message(errorId, "Les mots de passe ne correspondent pas.");
    form.elements.confirmation.focus();
    return false;
  }
  if ([...password].length < 15 || new TextEncoder().encode(password).length > 72) {
    message(errorId, "Saisissez au moins 15 caractères et au plus 72 octets UTF-8.");
    form.elements.password.focus();
    return false;
  }
  return true;
}

for (const toggle of document.querySelectorAll("[data-password-toggle]")) {
  toggle.addEventListener("click", () => {
    const input = element(toggle.getAttribute("aria-controls"));
    const showPassword = input.type === "password";
    input.type = showPassword ? "text" : "password";
    toggle.dataset.visible = String(showPassword);
    const action = showPassword ? "Masquer le mot de passe" : "Afficher le mot de passe";
    toggle.setAttribute("aria-label", action);
    toggle.title = action;
  });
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
    const companyCode = await panelCompany();
    const rememberMe = form.elements.rememberMe.checked;
    const session = await api("/login", { method: "POST", body: { ...payload, companyCode, rememberMe } });
    clearFragment();
    form.elements.password.value = "";
    message("login-notice");
    showAccount(session.account, companyCode);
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

  const token = linkToken;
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

function bindAction(view, handler) {
  const form = element(view + "-form");
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const errorId = view + "-error";
    if (form.elements.confirmation && !validConfirmation(form, errorId)) {
      return;
    }
    void submit(form.querySelector("button[type=submit]"), errorId, async () => {
      await handler(form, Object.fromEntries(new FormData(form)));
    });
  });
}

const signupForm = element("public-signup-form");
const signupSteps = Array.from(signupForm.querySelectorAll("[data-signup-step]"));
const signupProgress = Array.from(element("signup-progress").children);
const signupBack = element("signup-back");
const signupContinue = element("signup-continue");
const signupError = "public-signup-error";
let signupStep = 0;
let signupGeneration = 0;

function showSignupStep(step, focus = true) {
  signupStep = step;
  for (const [index, fieldset] of signupSteps.entries()) {
    const active = index === step;
    fieldset.hidden = !active;
    fieldset.disabled = !active;
    if (active) {
      signupProgress[index].setAttribute("aria-current", "step");
    } else {
      signupProgress[index].removeAttribute("aria-current");
    }
  }
  signupBack.hidden = step === 0;
  signupContinue.textContent = step === signupSteps.length - 1 ? "Recevoir le code" : "Continuer";
  message(signupError);
  if (focus) {
    signupSteps[step].querySelector("h3").focus();
  }
}

signupBack.addEventListener("click", () => showSignupStep(signupStep - 1));

signupForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (signupContinue.disabled) {
    return;
  }
  message(signupError);
  if (signupStep === 1 && !validConfirmation(signupForm, signupError)) {
    return;
  }
  if (signupStep < signupSteps.length - 1) {
    showSignupStep(signupStep + 1);
    return;
  }

  const { email, companyName, name, password, plan } = signupForm.elements;
  const offer = plan.value;
  const generation = signupGeneration;
  signupBack.disabled = true;
  try {
    await submit(signupContinue, signupError, async () => {
      const result = await api("/signup", { method: "POST",
        body: { email: email.value, companyName: companyName.value, name: name.value, password: password.value } });
      if (signupGeneration !== generation || document.body.dataset.view !== "public-signup") {
        return;
      }
      signupChallenge = result.challengeId;
      clearFragment();
      element("signup-offer-summary").textContent = offer + " · 30 jours d’essai gratuit simulé";
      verifySignupForm.reset();
      element("signup-recipient").textContent = email.value.trim().toLowerCase();
      message("signup-delivery-notice");
      message("signup-delivery-error");
      showSignupEmailEdit(false);
      message("verify-signup-error");
      show("verify-signup");
    });
  } finally {
    signupBack.disabled = false;
  }
});

const verifySignupForm = element("verify-signup-form");
const verifySignupButton = verifySignupForm.querySelector("button[type=submit]");
const signupEmailForm = element("signup-email-form");
const editSignupEmail = element("signup-edit-email");
const resendSignupCode = element("signup-resend");

function showSignupEmailEdit(editing) {
  signupEmailForm.hidden = !editing;
  verifySignupForm.hidden = editing;
  element("signup-code-help").hidden = editing;
  element("signup-delivery-actions").hidden = editing;
}

editSignupEmail.addEventListener("click", () => {
  message("signup-delivery-notice");
  message("signup-delivery-error");
  showSignupEmailEdit(true);
  signupEmailForm.elements.email.value = element("signup-recipient").textContent;
  signupEmailForm.elements.email.focus();
});

element("signup-cancel-edit").addEventListener("click", () => {
  message("signup-delivery-error");
  showSignupEmailEdit(false);
  editSignupEmail.focus();
});

async function refreshSignupCode(button, email) {
  if (verifySignupButton.disabled || !signupChallenge) {
    return;
  }
  const challengeId = signupChallenge;
  const cancel = element("signup-cancel-edit");
  message("signup-delivery-notice");
  message("verify-signup-error");
  verifySignupButton.disabled = true;
  editSignupEmail.disabled = true;
  cancel.disabled = true;
  try {
    await submit(button, "signup-delivery-error", async () => {
      const result = await api("/signup/refresh", { method: "POST", body: { challengeId, email } });
      if (signupChallenge !== challengeId) {
        return;
      }
      signupChallenge = result.challengeId;
      if (email !== undefined) {
        element("signup-recipient").textContent = email.trim().toLowerCase();
      }
      verifySignupForm.reset();
      showSignupEmailEdit(false);
      message("signup-delivery-notice", "Nouveau code demandé. Saisissez le dernier code reçu.");
      element("signup-code").focus();
    });
  } finally {
    verifySignupButton.disabled = false;
    editSignupEmail.disabled = false;
    cancel.disabled = false;
  }
}

resendSignupCode.addEventListener("click", () => void refreshSignupCode(resendSignupCode));
signupEmailForm.addEventListener("submit", (event) => {
  event.preventDefault();
  void refreshSignupCode(signupEmailForm.querySelector("button[type=submit]"), signupEmailForm.elements.email.value);
});

bindAction("verify-signup", async (form, { code }) => {
  resendSignupCode.disabled = true;
  editSignupEmail.disabled = true;
  let result;
  try {
    result = await api("/signup/verify", { method: "POST", body: { challengeId: signupChallenge, code } });
  } finally {
    resendSignupCode.disabled = false;
    editSignupEmail.disabled = false;
  }
  signupChallenge = null;
  form.reset();
  const url = new URL("./dashboard.html", window.location.href);
  url.searchParams.set("entreprise", result.companyCode);
  window.location.replace(url.pathname + url.search);
});

bindAction("forgot-password", async (form, data) => {
  message("forgot-password-notice");
  const companyCode = await panelCompany();
  const result = await api("/password/forgot", { method: "POST", body: { ...data, companyCode } });
  message("forgot-password-notice", result.message);
});

bindAction("complete-signup", async (form, { name, companyName, password }) => {
  const result = await api("/signup/complete", { method: "POST",
    body: { token: linkToken, name, companyName, password } });
  form.reset();
  const url = new URL(window.location.href);
  url.searchParams.set("entreprise", result.companyCode);
  history.replaceState(null, "", url.pathname + url.search);
  showLogin("Votre espace a été créé. Connectez-vous avec votre adresse e-mail et votre mot de passe.");
});

bindAction("reset-password", async (form, { password }) => {
  const result = await api("/password/reset", { method: "POST", body: { token: linkToken, password } });
  form.reset();
  showLogin(result.message);
});

window.addEventListener("hashchange", openAuthRoute);

async function start() {
  if (openAuthRoute()) {
    return;
  }
  const waiting = () => views.every((id) => element(id).hidden);
  element("loading").hidden = false;
  try {
    const companyCode = await panelCompany();
    const account = await api("/session?companyCode=" + encodeURIComponent(companyCode));
    if (waiting()) {
      showAccount(account, companyCode);
    }
  } catch (error) {
    if (waiting()) {
      showLogin(error.status === 401 ? "" : "La session n’a pas pu être vérifiée.", "", false);
    }
  }
}

void start();
