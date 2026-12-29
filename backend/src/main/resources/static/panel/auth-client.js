"use strict";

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

async function panelCompany() {
  const company = new URLSearchParams(window.location.search).get("entreprise");
  if (company !== null && /^[a-z0-9][a-z0-9-]{0,62}$/i.test(company)) {
    return company;
  }
  return (await requestJson("/panel/settings")).companyCode;
}
