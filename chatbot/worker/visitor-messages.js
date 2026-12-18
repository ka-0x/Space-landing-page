const PROFILE_READY_MESSAGE = "Registration successful. You are checked in.";
const CAPACITY_WAIT_MESSAGE = "Please wait until space becomes available before checking in.";

function humanMessage(error, code) {
  const message = typeof error?.message === "string" ? error.message.trim() : "";
  return message && message !== code ? message : "";
}

export function registrationStatusMessage(result) {
  if (result.approvalRequired) {
    return "Your profile request was saved. Ask a Secretary or Coordinator to approve your registration in person, then give you a one-time code to finish account setup. This does not independently verify phone ownership. You cannot sign in or check in until setup is complete.";
  }
  if (result.checkedIn) return PROFILE_READY_MESSAGE;

  const capacityMessage = typeof result.capacityMessage === "string"
    ? result.capacityMessage.trim()
    : "";
  return [
    "Your registration was successful, but you have not been checked in.",
    capacityMessage || "The premises has reached its visitor capacity.",
    CAPACITY_WAIT_MESSAGE,
  ].join(" ");
}

export function checkInErrorMessage(error) {
  switch (error?.error) {
    case "capacity_full":
      return [
        "Welcome back.",
        humanMessage(error, "capacity_full") || "The premises has reached its visitor capacity.",
        CAPACITY_WAIT_MESSAGE,
      ].join(" ");
    case "checkin_paused":
      return humanMessage(error, "checkin_paused") ||
        "Check-in is temporarily paused. Please speak to a staff member for assistance.";
    case "checkin_unavailable":
      return "Check-in is not currently available. Please ask a staff member for assistance.";
    case "valid_qr_required":
      return "A current check-in QR code and paired kiosk are required. Please ask staff for assistance.";
    default:
      return "Check-in could not be completed. Please ask a staff member for assistance.";
  }
}

export function passkeyRegistrationErrorMessage(error, localDemoMode = false) {
  if (error?.error === "credential_already_registered") {
    return "This passkey is already registered. Your existing passkeys are unchanged.";
  }
  if (error?.error === "visitor_not_found") {
    return "Your sign-in expired. Sign in again before adding a passkey.";
  }
  if (error?.name === "NotAllowedError") {
    return localDemoMode
      ? "Firefox did not complete passkey setup. It may have been cancelled or timed out; try again or continue with your PIN."
      : "Passkey setup was cancelled. No new passkey was added.";
  }
  if (!localDemoMode) {
    return "Passkey registration could not be confirmed. Check your connection, then try again or continue with your PIN.";
  }

  switch (error?.name) {
    case "AbortError":
      return "Passkey setup was interrupted. Try again or continue with your PIN.";
    case "ConstraintError":
      return "No available authenticator supports the required discoverable passkey. Try another authenticator or continue with your PIN.";
    case "InvalidStateError":
      return "This authenticator already has this passkey registered. Try another authenticator or continue with your PIN.";
    case "NotSupportedError":
      return "This browser or authenticator does not support the requested passkey settings.";
    case "SecurityError":
      return "The browser rejected passkey setup for this page's origin or RP ID. Confirm the local demo address and try again.";
    case "TypeError":
      return "The browser rejected the passkey options. Refresh the page and try again.";
    case "UnknownError":
      return "The authenticator could not create a passkey with these settings. Try another authenticator.";
    default:
      return "The browser could not start passkey registration. Check the local-demo browser console, then try again or continue with your PIN.";
  }
}
