import { setupDashboard } from "./dashboard.js";
import { setupLab } from "./lab.js";
import { setupTour } from "./tour.js";

const byId = id => document.getElementById(id);
const dialog = byId("auth-dialog");
const authForm = byId("auth-form");
const authFeedback = byId("auth-feedback");
const globalFeedback = byId("global-feedback");
let session = null;
let authMode = "login";

function message(element, text = "", isError = false) {
  element.textContent = text;
  element.hidden = !text;
  element.classList.toggle("error", isError);
}

class ApiError extends Error {
  constructor(status, detail) {
    super(detail);
    this.status = status;
  }
}

async function request(path, { method = "GET", body, needsSession = false } = {}) {
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (needsSession && method !== "GET") headers["X-CSRF-Token"] = session.csrf_token;

  const response = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    cache: "no-store",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (response.status === 204) return null;
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    if (response.status === 401 && needsSession) {
      updateSession(null);
      message(globalFeedback, "Your session has ended. Sign in again to continue.", true);
    }
    const detail = typeof data?.detail === "string" ? data.detail : (
      response.status === 422 ? "Check the fields and try again." : "The request could not be completed."
    );
    throw new ApiError(response.status, detail);
  }
  if (!data) throw new ApiError(502, "The server response could not be read.");
  return data;
}

function updateSession(value) {
  session = value;
  byId("open-auth").hidden = Boolean(value);
  byId("sign-out").hidden = !value;
  const name = byId("account-name");
  name.hidden = !value;
  name.textContent = value?.username || "";
  document.dispatchEvent(new CustomEvent("stride:session", { detail: value }));
}

function chooseMode(mode) {
  authMode = mode;
  const isRegister = mode === "register";
  document.querySelectorAll("[data-auth-mode]").forEach(button => {
    button.setAttribute("aria-pressed", String(button.dataset.authMode === mode));
  });
  byId("auth-title").textContent = isRegister ? "Create a Stride account" : "Sign in to Stride";
  byId("auth-description").textContent = isRegister
    ? "Choose a login password and a separate encryption passphrase."
    : "Use your account to log steps and view weekly totals.";
  byId("register-passphrase").hidden = !isRegister;
  byId("auth-passphrase").required = isRegister;
  byId("auth-passphrase").value = "";
  byId("auth-password").autocomplete = isRegister ? "new-password" : "current-password";
  byId("auth-submit").textContent = isRegister ? "Create account" : "Sign in";
  message(authFeedback);
}

function showAuth() {
  if (dialog.open) return;
  authForm.reset();
  chooseMode("login");
  dialog.showModal();
  byId("auth-username").focus();
}

document.querySelectorAll("[data-sign-in]").forEach(button => button.addEventListener("click", showAuth));
document.querySelectorAll("[data-auth-mode]").forEach(button => {
  button.addEventListener("click", () => chooseMode(button.dataset.authMode));
});
byId("auth-close").addEventListener("click", () => dialog.close());
dialog.addEventListener("close", () => authForm.reset());

const startFirstTour = setupTour();
authForm.addEventListener("submit", async event => {
  event.preventDefault();
  message(authFeedback);
  const mode = authMode;
  const values = Object.fromEntries(new FormData(authForm));
  if (mode === "login") delete values.passphrase;
  const controls = [...authForm.querySelectorAll("input, button"), ...dialog.querySelectorAll("[data-auth-mode]")];
  controls.forEach(control => { control.disabled = true; });
  try {
    const account = await request("/api/" + mode, { method: "POST", body: values });
    dialog.close();
    updateSession(account);
    message(globalFeedback);
    if (mode === "register" && document.body.dataset.page === "dashboard") startFirstTour();
  } catch (error) {
    message(authFeedback, error.message || "Could not reach the Client App.", true);
  } finally {
    controls.forEach(control => { control.disabled = false; });
    byId("auth-password").value = "";
    byId("auth-passphrase").value = "";
  }
});

byId("sign-out").addEventListener("click", async event => {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await request("/api/logout", { method: "POST", needsSession: true });
    updateSession(null);
    message(globalFeedback, "Signed out.");
  } catch (error) {
    message(globalFeedback, error.message || "Could not sign out.", true);
  } finally {
    button.disabled = false;
  }
});

const tools = { request, showAuth, getSession: () => session, message };
if (document.body.dataset.page === "dashboard") setupDashboard(tools);
else setupLab(tools);

request("/api/session").then(account => {
  if (!session) updateSession(account);
}).catch(error => {
  if (error.status !== 401) message(globalFeedback, "Could not restore your session.", true);
});
