import { startRegistration, startAuthentication } from "@simplewebauthn/browser";
import {
  checkInErrorMessage,
  passkeyRegistrationErrorMessage,
  registrationStatusMessage,
} from "./visitor-messages.js";

const base = window.AMERICAN_SPACES_VMS_API_URL || "";
const localDemoMode = window.AMERICAN_SPACES_DEMO_MODE === true;
const VISITOR_SESSION_STORAGE_KEY = "acmtaani.visitor-session";
const CHECKOUT_AVAILABLE_KEY = "acmtaani.checkout-available";
let visitorToken = "";
let inactivityTimer;
const qrToken = new URLSearchParams(location.search).get("qr") || new URLSearchParams(location.search).get("checkin") || "";
const views = ["qr-guide", "welcome", "register", "pin-setup", "returning", "status", "request", "events"];
const demoBanner = document.getElementById("vms-demo-banner");
if (demoBanner) demoBanner.hidden = !window.AMERICAN_SPACES_DEMO_MODE;

function hasQrToken() {
  return Boolean(qrToken);
}

function passkeyRegistrationDiagnostic(event, details = {}) {
  if (!localDemoMode) return;
  console.info("[VMS passkey registration]", { event, ...details });
}

function logPasskeyRegistrationError(error, stage) {
  if (!localDemoMode) return;
  console.error("[VMS passkey registration] failed", {
    stage,
    name: typeof error?.name === "string" ? error.name : "Error",
    message: typeof error?.message === "string" ? error.message : "",
    code: typeof error?.code === "string" || typeof error?.code === "number"
      ? error.code
      : undefined,
    stack: typeof error?.stack === "string" ? error.stack : undefined,
  });
}

function show(view) {
  views.forEach((name) => {
    document.getElementById(name).hidden = name !== view;
  });
}

function clearVisitorState() {
  visitorToken = "";
  clearStoredVisitorSession();
  clearStoredCheckoutToken();
  document.getElementById("register-form").reset();
  document.getElementById("pin-setup-form").reset();
  document.getElementById("return-phone").value = "";
  document.getElementById("return-pin").value = "";
  document.getElementById("status-title").textContent = "You are checked in";
  document.getElementById("status-message").textContent = "";
  document.getElementById("pin-setup-action").hidden = true;
  document.getElementById("checkout-action").hidden = true;
  document.getElementById("checkin-action").hidden = true;
  document.getElementById("request-action").hidden = true;
  document.getElementById("request-form").reset();
  document.getElementById("passkey-register").hidden = true;
  document.getElementById("passkey-help").hidden = true;
  document.getElementById("passkey-revoke").hidden = true;
  show("welcome");
}

function storedVisitorSession() {
  try {
    const value = JSON.parse(sessionStorage.getItem(VISITOR_SESSION_STORAGE_KEY) || "null");
    return value && typeof value.token === "string" ? value : null;
  } catch {
    return null;
  }
}

function storeVisitorSession(token) {
  try {
    sessionStorage.setItem(VISITOR_SESSION_STORAGE_KEY, JSON.stringify({ token }));
  } catch {
    // The current tab can still use the session without persistence.
  }
}

function clearStoredVisitorSession() {
  try {
    sessionStorage.removeItem(VISITOR_SESSION_STORAGE_KEY);
  } catch {
    // The in-memory session remains authoritative.
  }
}

function hasCheckoutCredential() {
  try {
    return sessionStorage.getItem(CHECKOUT_AVAILABLE_KEY) === "1";
  } catch {
    return false;
  }
}

function setCheckoutAvailable(available) {
  try {
    if (available) sessionStorage.setItem(CHECKOUT_AVAILABLE_KEY, "1");
    else sessionStorage.removeItem(CHECKOUT_AVAILABLE_KEY);
  } catch {
    // Ignore storage errors.
  }
}

function clearStoredCheckoutToken() {
  setCheckoutAvailable(false);
}

async function revokeVisitorSession() {
  if (!visitorToken) return;
  try {
    await api("/api/vms/visitor/logout", {}, true);
  } catch {}
}

function resetInactivity() {
  clearTimeout(inactivityTimer);
  inactivityTimer = setTimeout(async () => {
    await revokeVisitorSession();
    clearVisitorState();
  }, 15 * 60 * 1000);
}

["click", "keydown", "touchstart"].forEach((eventName) => {
  document.addEventListener(eventName, resetInactivity, { passive: true });
});

function toast(message) {
  const element = document.getElementById("toast");
  element.textContent = message;
  element.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { element.hidden = true; }, 5000);
}

async function api(path, body = null, bearer = false) {
  const response = await fetch(base + path, {
    method: body === null ? "GET" : "POST",
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...(bearer && visitorToken ? { Authorization: `Bearer ${visitorToken}` } : {}),
      ...(() => {
        const m = document.cookie.match(/(?:^|;\s*)acmtaani-csrf=([^;]+)/);
        const v = m ? decodeURIComponent(m[1]) : "";
        return v ? { "X-CSRF-Token": v } : {};
      })(),
    },
    body: body === null ? null : JSON.stringify(body),
  });
  if (path === "/api/vms/webauthn/register/options") {
    passkeyRegistrationDiagnostic("options-response", {
      status: response.status,
      ok: response.ok,
    });
  } else if (path === "/api/vms/webauthn/register/verify") {
    passkeyRegistrationDiagnostic("verification-response", {
      status: response.status,
      ok: response.ok,
    });
  }
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw Object.assign(new Error(result.message || result.error || "Request failed"), result);
  return result;
}

function statusFromVisit(visit) {
  show("status");
  document.getElementById("pin-setup-action").hidden = true;
  document.getElementById("request-action").hidden = false;
  document.getElementById("passkey-register").hidden = false;
  document.getElementById("passkey-help").hidden = false;
  document.getElementById("passkey-revoke").hidden = false;
  if (visit) {
    document.getElementById("status-title").textContent = "HI, WELCOME BACK!";
    document.getElementById("status-message").textContent =
      `You checked in at ${new Date(visit.check_in_at || visit.checkInAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}. Are you leaving?`;
    document.getElementById("checkout-action").hidden = false;
    document.getElementById("checkin-action").hidden = true;
  } else {
    document.getElementById("status-title").textContent = "READY TO CHECK IN";
    document.getElementById("status-message").textContent =
      "Tap the button below only after you are ready to enter American Corner Mtaani.";
    document.getElementById("checkout-action").hidden = true;
    document.getElementById("checkin-action").hidden = false;
  }
}

async function refreshStatus() {
  const result = await api("/api/vms/status", {}, true);
  statusFromVisit(result.existingVisit);
}

async function restoreVisitorSession() {
  const stored = storedVisitorSession();
  if (!stored) return;
  visitorToken = stored.token;
  try {
    await refreshStatus();
  } catch {
    clearVisitorState();
  }
}

document.querySelectorAll("[data-view]").forEach((button) => {
  button.addEventListener("click", () => {
    show(button.dataset.view);
    if (button.dataset.view === "events") void loadVisitorEvents();
  });
});

document.getElementById("qr-how-to")?.addEventListener("click", () => {
  const details = document.getElementById("qr-how-to-details");
  if (details) details.hidden = !details.hidden;
});

async function loadVisitorEvents() {
  const status = document.getElementById("visitor-events-status");
  const list = document.getElementById("visitor-events-list");
  status.textContent = "Loading published programmes…";
  list.replaceChildren();
  try {
    const result = await api("/api/vms/events");
    if (!Array.isArray(result.events)) throw new Error("Invalid events response.");
    if (!result.events.length) {
      status.textContent = "No programmes are currently published.";
      return;
    }
    status.textContent = "";
    for (const event of result.events) {
      const card = document.createElement("article");
      card.className = "vms-help";
      const title = document.createElement("h2");
      title.textContent = event.is_synthetic && !event.title.startsWith("DEMO —")
        ? `DEMO — ${event.title}`
        : event.title;
      const schedule = document.createElement("p");
      schedule.textContent =
        `${new Date(event.starts_at).toLocaleString()} – ${new Date(event.ends_at).toLocaleString()} · ${event.location}`;
      const description = document.createElement("p");
      description.textContent = event.description;
      const participants = document.createElement("p");
      participants.textContent = `${event.participant_count} registered`;
      const action = document.createElement("button");
      action.type = "button";
      action.className = "vms-secondary";
      action.dataset.programmeRegister = event.id;
      action.textContent = visitorToken ? "REGISTER FOR THIS PROGRAMME" : "SIGN IN TO REGISTER";
      card.append(title, schedule, description, participants, action);
      list.append(card);
    }
  } catch {
    status.textContent = "Published programmes could not be loaded. Please try again.";
  }
}

document.getElementById("visitor-events-list").addEventListener("click", async (event) => {
  const button = event.target.closest("[data-programme-register]");
  if (!button) return;
  if (!visitorToken) {
    show("returning");
    toast("Sign in with your visitor PIN or passkey before registering.");
    return;
  }
  button.disabled = true;
  try {
    await api(`/api/vms/events/${encodeURIComponent(button.dataset.programmeRegister)}/participation`, {}, true);
    button.textContent = "REGISTERED";
    toast("You are registered for this programme.");
  } catch (error) {
    button.disabled = false;
    toast(error.error === "event_registration_closed"
      ? "Registration for this programme is closed."
      : "Programme registration could not be completed. Please try again.");
  }
});

async function refreshCheckoutAvailability() {
  try {
    const result = await api("/api/vms/checkout-status");
    setCheckoutAvailable(Boolean(result.checkoutAvailable));
  } catch {
    // Keep the existing availability state if the check fails.
  }
}

if (!hasQrToken()) show("qr-guide");
void refreshCheckoutAvailability();
resetInactivity();
void restoreVisitorSession();

function setRegisterFieldError(name, message) {
  const form = document.getElementById("register-form");
  const input = form ? form.querySelector(`[name="${name}"]`) : null;
  const error = document.getElementById(`register-${name}-error`);
  if (error) {
    error.textContent = message || "";
    error.hidden = !message;
  }
  if (input) {
    if (message) input.setAttribute("aria-invalid", "true");
    else input.removeAttribute("aria-invalid");
  }
}

function clearRegisterValidation() {
  for (const name of ["fullName", "phone", "email", "ageGroup", "visitPurpose"]) {
    setRegisterFieldError(name, "");
  }
}

function validateRegisterForm(data) {
  let valid = true;
  clearRegisterValidation();
  if (!String(data.fullName || "").trim()) {
    setRegisterFieldError("fullName", "Full name is required.");
    valid = false;
  }
  if (!String(data.phone || "").trim()) {
    setRegisterFieldError("phone", "Phone number is required.");
    valid = false;
  }
  if (data.email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(data.email).trim())) {
    setRegisterFieldError("email", "Enter a valid email address or leave it blank.");
    valid = false;
  }
  if (!data.ageGroup) {
    setRegisterFieldError("ageGroup", "Choose an age group.");
    valid = false;
  }
  if (!data.visitPurpose) {
    setRegisterFieldError("visitPurpose", "Choose a visit purpose.");
    valid = false;
  }
  return valid;
}

for (const name of ["fullName", "phone", "email", "ageGroup", "visitPurpose"]) {
  const field = document.querySelector(`#register-form [name="${name}"]`);
  field?.addEventListener("input", () => setRegisterFieldError(name, ""));
  field?.addEventListener("change", () => setRegisterFieldError(name, ""));
}

document.getElementById("register-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = Object.fromEntries(new FormData(form).entries());
  if (!validateRegisterForm(data)) {
    toast("Please correct the highlighted fields.");
    const firstInvalid = form.querySelector("[aria-invalid='true']");
    firstInvalid?.focus();
    return;
  }
  if (!form.reportValidity()) {
    toast("Please complete all required fields and check your entries.");
    return;
  }
  try {
    const result = await api("/api/vms/register", {
      fullName: data.fullName,
      phone: data.phone,
      email: data.email,
      ageGroup: data.ageGroup,
      visitPurpose: data.visitPurpose,
      mediaRelease: data.mediaRelease === "on",
      qrToken,
    });
    if (result.approvalRequired) {
      clearVisitorState();
      show("status");
      document.getElementById("status-title").textContent = "PENDING STAFF APPROVAL";
      document.getElementById("status-message").textContent = registrationStatusMessage(result);
      document.getElementById("pin-setup-action").hidden = false;
      return;
    }
    document.getElementById("register-form").reset();
    if (result.checkoutAvailable) setCheckoutAvailable(true);
    toast("WELCOME TO AMERICAN CORNER MTAANI! Registration successful.");
    show("status");
    document.getElementById("status-title").textContent = "REGISTRATION SUCCESSFUL";
    document.getElementById("status-message").textContent = registrationStatusMessage(result) +
      (result.checkoutAvailable ? " Keep this page or device to check yourself out when leaving." : "");
    document.getElementById("pin-setup-action").hidden = true;
    document.getElementById("checkin-action").hidden = true;
    document.getElementById("checkout-action").hidden = !result.checkoutAvailable;
    document.getElementById("request-action").hidden = true;
    document.getElementById("passkey-register").hidden = true;
    document.getElementById("passkey-help").hidden = true;
    document.getElementById("passkey-revoke").hidden = true;
  } catch (error) {
    if (error.error === "visitor_already_registered") {
      document.getElementById("return-phone").value = data.phone;
      show("returning");
      toast("This phone number already has a visitor profile. Continue with Returning Visitor.");
      return;
    }
    toast(error.error === "valid_qr_required"
      ? "A current QR code is required. Please ask staff for assistance."
      : error.error === "registration_unavailable"
        ? "Please check the required fields and try again."
        : error.error === "try_again_later"
          ? "Too many registration attempts. Please wait a few minutes before trying again."
          : "Registration could not be completed. Please ask staff for assistance.");
  }
});

document.getElementById("pin-setup-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  if (!form.reportValidity()) {
    toast("Enter your setup code and complete both PIN fields.");
    return;
  }
  const data = Object.fromEntries(new FormData(form).entries());
  if (!/^\d{6,12}$/.test(data.pin)) {
    toast("Your Visitor PIN must contain 6 to 12 digits.");
    return;
  }
  if (data.pin !== data.pinConfirm) {
    toast("The Visitor PIN entries do not match.");
    return;
  }
  try {
    const result = await api("/api/vms/auth/pin/setup", {
      setupToken: data.setupToken,
      pin: data.pin,
    });
    visitorToken = result.visitorToken;
    storeVisitorSession(visitorToken);
    form.reset();
    statusFromVisit(null);
    document.getElementById("status-title").textContent = "ACCOUNT SETUP COMPLETE";
    document.getElementById("status-message").textContent =
      "Your account is ready. You can now check in or sign in with your PIN or a passkey.";
  } catch (error) {
    toast(error.error === "invalid_pin_setup"
      ? "The setup code is invalid, expired, or already used. Ask staff for a new code."
      : "Account setup could not be completed. Please ask staff for assistance.");
  }
});

document.getElementById("pin-login").addEventListener("click", async () => {
  const phone = document.getElementById("return-phone").value.trim();
  const pin = document.getElementById("return-pin").value;
  if (!phone || !pin) {
    toast("Enter your phone number and Visitor PIN.");
    return;
  }
  try {
    const result = await api("/api/vms/auth/pin", {
      phone,
      pin,
    });
    visitorToken = result.visitorToken;
    storeVisitorSession(visitorToken);
    document.getElementById("return-phone").value = "";
    document.getElementById("return-pin").value = "";
    await refreshStatus();
  } catch (error) {
    toast("The phone number or PIN was not accepted.");
  }
});

document.getElementById("passkey-login").addEventListener("click", async () => {
  const phone = document.getElementById("return-phone").value.trim();
  if (!phone) {
    toast("Enter your phone number to use a passkey.");
    return;
  }
  try {
    const optionsResponse = await api("/api/vms/webauthn/auth/options", { phone });
    const authenticationResponse = await startAuthentication({ optionsJSON: optionsResponse.options });
    const result = await api("/api/vms/webauthn/auth/verify", {
      challengeId: optionsResponse.challengeId,
      response: authenticationResponse,
    });
    visitorToken = result.visitorToken;
    storeVisitorSession(visitorToken);
    document.getElementById("return-phone").value = "";
    document.getElementById("return-pin").value = "";
    await refreshStatus();
  } catch (error) {
    toast("Passkey authentication was unavailable or cancelled.");
  }
});

document.getElementById("passkey-register").addEventListener("click", async () => {
  const button = document.getElementById("passkey-register");
  button.disabled = true;
  let stage = "options-request";
  try {
    passkeyRegistrationDiagnostic("options-request-started");
    const optionsResponse = await api("/api/vms/webauthn/register/options", {}, true);
    stage = "startRegistration";
    passkeyRegistrationDiagnostic("startRegistration-started");
    const registrationResponse = await startRegistration({ optionsJSON: optionsResponse.options });
    passkeyRegistrationDiagnostic("credential-response-converted");
    stage = "verification-request";
    passkeyRegistrationDiagnostic("verification-request-started");
    await api("/api/vms/webauthn/register/verify", {
      challengeId: optionsResponse.challengeId,
      response: registrationResponse,
    }, true);
    passkeyRegistrationDiagnostic("verification-succeeded");
    toast("A new passkey was added. Your existing passkeys remain registered.");
  } catch (error) {
    logPasskeyRegistrationError(error, stage);
    toast(passkeyRegistrationErrorMessage(error, localDemoMode));
  } finally {
    button.disabled = false;
  }
});

document.getElementById("checkin-action").addEventListener("click", async () => {
  try {
    await api("/api/vms/check-in", { qrToken, idempotencyKey: crypto.randomUUID() }, true);
    await refreshStatus();
  } catch (error) {
    toast(checkInErrorMessage(error));
  }
});

document.getElementById("checkout-action").addEventListener("click", async () => {
  if (!window.confirm("Are you sure you want to check out?")) return;
  try {
    if (visitorToken) {
      await api("/api/vms/check-out", { confirmed: true }, true);
    } else if (hasCheckoutCredential()) {
      await api("/api/vms/check-out", { confirmed: true }, false);
    } else {
      throw new Error("no_checkout_credential");
    }
    setCheckoutAvailable(false);
    show("status");
    document.getElementById("status-title").textContent = "YOU ARE CHECKED OUT";
    document.getElementById("status-message").textContent =
      "Thank you for visiting American Corner Mtaani.";
    document.getElementById("checkout-action").hidden = true;
    document.getElementById("checkin-action").hidden = true;
  } catch (error) {
    if (
      error?.error === "checkout_credential_revoked" ||
      error?.error === "checkout_credential_used" ||
      error?.error === "checkout_credential_expired" ||
      error?.error === "invalid_checkout_credential"
    ) {
      clearStoredCheckoutToken();
    }
    toast("Check-out could not be completed. Please ask reception for help.");
  }
});

document.getElementById("request-action").addEventListener("click", () => {
  show("request");
});

let pendingVisitorRequestSubmission = null;
document.getElementById("request-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  if (!form.reportValidity()) {
    toast("Choose a request type and complete both text fields.");
    return;
  }
  const data = Object.fromEntries(new FormData(form).entries());
  const payload = {
    requestType: data.requestType,
    subject: data.subject,
    details: data.details,
  };
  const fingerprint = JSON.stringify(payload);
  if (pendingVisitorRequestSubmission?.fingerprint !== fingerprint) {
    pendingVisitorRequestSubmission = {
      fingerprint,
      idempotencyKey: crypto.randomUUID(),
    };
  }
  const submit = document.getElementById("request-submit");
  submit.disabled = true;
  submit.textContent = "SUBMITTING…";
  try {
    const result = await api("/api/vms/visitor/requests", {
      ...payload,
      idempotencyKey: pendingVisitorRequestSubmission.idempotencyKey,
    }, true);
    pendingVisitorRequestSubmission = null;
    form.reset();
    show("status");
    document.getElementById("status-title").textContent = "REQUEST RECORDED";
    document.getElementById("status-message").textContent =
      `Your request reference is ${result.request.id}. Staff can review it in the dashboard. No email was sent.`;
    toast("Your request was recorded for staff.");
  } catch (error) {
    toast(error.error === "forbidden"
      ? "Your visitor session has expired. Sign in again to submit a request."
      : "Your request could not be submitted. Please try again.");
  } finally {
    submit.disabled = false;
    submit.textContent = "SUBMIT REQUEST";
  }
});

document.getElementById("finish-action").addEventListener("click", async () => {
  await revokeVisitorSession();
  clearVisitorState();
});

document.getElementById("recovery-link").addEventListener("click", () => {
  toast("Please ask reception for assistance. PIN recovery is not self-service.");
});

document.getElementById("passkey-revoke").addEventListener("click", async () => {
  try {
    await api("/api/vms/webauthn/revoke", {}, true);
    clearVisitorState();
    toast("Passkeys revoked. Sign in again to continue.");
  } catch {
    toast("Passkeys could not be revoked.");
  }
});
