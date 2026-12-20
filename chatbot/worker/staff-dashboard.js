import QRCode from "qrcode";

const base = window.AMERICAN_SPACES_VMS_API_URL || "";
const STAFF_DIRECTORY_PAGE_SIZE = 50;
const STAFF_SESSION_STORAGE_KEY = "acmtaani.staff-session";
let staffToken = "";
let currentStaffId = "";
let staffInactivityTimer;
let kioskPairingClearTimer;
let staffDirectoryOffset = 0;
let staffDirectoryCount = 0;
let staffDirectoryLoading = false;
let staffDirectoryAppendRetry = false;
let staffDirectoryRequestId = 0;
let currentStaffRole = "";
let staffRequestOffset = 0;
let staffRequestCount = 0;
let staffRequestLoading = false;
let staffRequestAppendRetry = false;
let staffRequestRequestId = 0;
let selectedRequestId = "";
let staffActivityOffset = 0;
let staffActivityCount = 0;
let staffActivityLoading = false;
let staffActivityAppendRetry = false;
let staffActivityRequestId = 0;
let staffActivityTargetId = "";

function clearKioskPairingCode(message = "") {
  clearTimeout(kioskPairingClearTimer);
  document.getElementById("kiosk-result").textContent = message;
}

function storedStaffSession() {
  try {
    const value = JSON.parse(sessionStorage.getItem(STAFF_SESSION_STORAGE_KEY) || "null");
    return value && typeof value.token === "string" && value.staff ? value : null;
  } catch {
    return null;
  }
}

function storeStaffSession(token, staff) {
  try {
    sessionStorage.setItem(STAFF_SESSION_STORAGE_KEY, JSON.stringify({ token, staff }));
  } catch {
    // The current tab can still use the session without persistence.
  }
}

function clearStoredStaffSession() {
  try {
    sessionStorage.removeItem(STAFF_SESSION_STORAGE_KEY);
  } catch {
    // The in-memory session remains authoritative.
  }
}

function showStaffSession(staff) {
  currentStaffId = staff.id;
  currentStaffRole = staff.role;
  document.getElementById("staff-name").textContent = `${staff.name} · ${staff.role}`;
  document.getElementById("staff-login").hidden = true;
  document.getElementById("staff-dashboard").hidden = false;
  document.getElementById("staff-nav").hidden = false;
  const canManageKiosks = staff.role === "COORDINATOR";
  const canManageStaff = staff.role === "COORDINATOR";
  const canRegisterVisitors = staff.role === "SECRETARY" || staff.role === "COORDINATOR";
  document.getElementById("coordinator-kiosk-controls").hidden = !canManageKiosks;
  document.getElementById("staff-management").hidden = !canManageStaff;
  document.getElementById("request-coordinator-controls").hidden = !canManageKiosks;
  document.getElementById("coordinator-attendance").hidden = !canManageKiosks;
  document.querySelectorAll(".coordinator-only").forEach((panel) => {
    panel.hidden = !canManageKiosks;
  });
  document.querySelectorAll("#staff-nav a[data-coordinator]").forEach((link) => {
    link.hidden = !canManageKiosks;
  });
  document.getElementById("staff-registration").hidden = !canRegisterVisitors;
}

function clearStaffRequests() {
  staffRequestRequestId += 1;
  staffRequestOffset = 0;
  staffRequestCount = 0;
  staffRequestLoading = false;
  staffRequestAppendRetry = false;
  selectedRequestId = "";
  document.getElementById("staff-request-table").replaceChildren();
  document.getElementById("request-list-status").textContent = "";
  document.getElementById("request-open-count").textContent = "Open: —";
  document.getElementById("request-follow-up-count").textContent = "Needs follow-up: —";
  document.getElementById("request-high-priority-count").textContent = "High priority: —";
  document.getElementById("staff-requests-more").hidden = true;
  document.getElementById("request-details").hidden = true;
  document.getElementById("request-detail-status").textContent = "";
  document.getElementById("request-note-form").reset();
  document.getElementById("request-response-form").reset();
}

function clearStaffDirectory() {
  document.getElementById("staff-management").hidden = true;
  document.getElementById("staff-directory-table").replaceChildren();
  document.getElementById("staff-directory-status").textContent = "";
  document.getElementById("staff-management-message").textContent = "";
  document.getElementById("staff-account-activity").hidden = true;
  document.getElementById("staff-account-activity-heading").textContent = "Account activity";
  document.getElementById("staff-account-activity-status").textContent = "";
  document.getElementById("staff-account-activity-list").replaceChildren();
  const activityAction = document.getElementById("staff-account-activity-action");
  activityAction.hidden = true;
  activityAction.disabled = false;
  activityAction.textContent = "Load more activity";
  staffActivityOffset = 0;
  staffActivityCount = 0;
  staffActivityLoading = false;
  staffActivityAppendRetry = false;
  staffActivityRequestId += 1;
  staffActivityTargetId = "";
  document.getElementById("create-staff-form").reset();
  document.getElementById("create-staff-form").hidden = true;
  document.getElementById("create-staff-error").textContent = "";
  document.getElementById("create-staff-error").hidden = true;
  document.getElementById("create-staff-toggle").textContent = "Create Staff Account";
  currentStaffId = "";
  const action = document.getElementById("staff-directory-action");
  action.hidden = true;
  action.disabled = false;
  action.textContent = "Load more staff";
  staffDirectoryOffset = 0;
  staffDirectoryCount = 0;
  staffDirectoryLoading = false;
  staffDirectoryAppendRetry = false;
  staffDirectoryRequestId += 1;
  clearStaffRequests();
  currentStaffRole = "";
}

function formatAccountDate(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

async function loadStaffDirectory(append = false) {
  if (!staffToken || staffDirectoryLoading) return;
  if (!append) {
    staffDirectoryOffset = 0;
    staffDirectoryCount = 0;
    document.getElementById("staff-directory-table").replaceChildren();
  }
  const requestId = ++staffDirectoryRequestId;
  staffDirectoryLoading = true;
  const status = document.getElementById("staff-directory-status");
  const action = document.getElementById("staff-directory-action");
  status.textContent = append ? "Loading more staff accounts…" : "Loading staff accounts…";
  action.hidden = true;
  action.disabled = true;

  try {
    const result = await api(
      `/api/vms/staff/accounts?limit=${STAFF_DIRECTORY_PAGE_SIZE}&offset=${staffDirectoryOffset}`,
    );
    if (requestId !== staffDirectoryRequestId) return;
    if (!Array.isArray(result.accounts) || typeof result.pagination?.hasMore !== "boolean") {
      throw new Error("Invalid staff directory response.");
    }

    const table = document.getElementById("staff-directory-table");
    for (const account of result.accounts) {
      const row = document.createElement("tr");
      const directoryLabels = ["Name", "Username", "Role"];
      [account.name, account.username, account.role].forEach((value, index) => {
        const cell = document.createElement("td");
        cell.dataset.label = directoryLabels[index];
        cell.textContent = value == null ? "" : String(value);
        row.append(cell);
      });

      const statusCell = document.createElement("td");
      statusCell.dataset.label = "Status";
      const badge = document.createElement("span");
      badge.className = account.active
        ? "staff-account-status staff-account-status--active"
        : "staff-account-status staff-account-status--disabled";
      badge.textContent = account.active ? "Active" : "Disabled";
      statusCell.append(badge);
      row.append(statusCell);

      const createdCell = document.createElement("td");
      createdCell.dataset.label = "Created";
      createdCell.textContent = formatAccountDate(account.created_at);
      row.append(createdCell);

      const updatedCell = document.createElement("td");
      updatedCell.dataset.label = "Updated";
      updatedCell.textContent = formatAccountDate(account.updated_at);
      row.append(updatedCell);

      const actionCell = document.createElement("td");
      actionCell.dataset.label = "Action";
      const activityAction = document.createElement("button");
      activityAction.type = "button";
      activityAction.className = "staff-account-action";
      activityAction.dataset.staffActivityId = account.id;
      activityAction.dataset.staffActivityName = account.name || account.username;
      activityAction.textContent = "View activity";
      actionCell.append(activityAction);
      if (account.id === currentStaffId) {
        const currentAccount = document.createElement("span");
        currentAccount.className = "staff-current-account";
        currentAccount.textContent = "Current account";
        actionCell.append(currentAccount);
      } else {
        const statusAction = document.createElement("button");
        statusAction.type = "button";
        statusAction.className = "staff-account-action";
        statusAction.dataset.staffId = account.id;
        statusAction.dataset.staffActive = String(!account.active);
        statusAction.textContent = account.active ? "Disable" : "Enable";
        statusAction.setAttribute(
          "aria-label",
          `${account.active ? "Disable" : "Enable"} ${account.name}`,
        );
        actionCell.append(statusAction);
      }
      row.append(actionCell);
      table.append(row);
    }

    staffDirectoryCount += result.accounts.length;
    staffDirectoryOffset = result.pagination.nextOffset ??
      staffDirectoryOffset + result.accounts.length;
    staffDirectoryAppendRetry = false;
    if (staffDirectoryCount === 0) {
      status.textContent = "No staff accounts were found.";
    } else {
      status.textContent = result.pagination.hasMore
        ? `Showing ${staffDirectoryCount} staff accounts.`
        : `Showing all ${staffDirectoryCount} staff accounts.`;
    }
    action.hidden = !result.pagination.hasMore;
    action.textContent = "Load more staff";
  } catch {
    if (requestId !== staffDirectoryRequestId) return;
    status.textContent = append && staffDirectoryCount > 0
      ? "Could not load additional staff accounts."
      : "The staff directory could not be loaded.";
    action.hidden = false;
    action.textContent = append && staffDirectoryCount > 0 ? "Retry loading more" : "Retry";
    staffDirectoryAppendRetry = append && staffDirectoryCount > 0;
  } finally {
    if (requestId === staffDirectoryRequestId) {
      staffDirectoryLoading = false;
      action.disabled = false;
    }
  }
}

async function loadStaffAccountActivity(staffId, append = false) {
  if (!staffToken) return;
  if (staffActivityLoading) {
    if (append || staffActivityTargetId === staffId) return;
    staffActivityRequestId += 1;
    staffActivityLoading = false;
  }
  if (!append) {
    staffActivityTargetId = staffId;
    staffActivityOffset = 0;
    staffActivityCount = 0;
    document.getElementById("staff-account-activity-list").replaceChildren();
  }
  const requestId = ++staffActivityRequestId;
  staffActivityLoading = true;
  const status = document.getElementById("staff-account-activity-status");
  const action = document.getElementById("staff-account-activity-action");
  status.textContent = append ? "Loading more account activity…" : "Loading account activity…";
  action.hidden = true;
  action.disabled = true;
  try {
    const result = await api(
      `/api/vms/staff/accounts/activity?staffId=${encodeURIComponent(staffActivityTargetId)}&limit=20&offset=${staffActivityOffset}`,
    );
    if (requestId !== staffActivityRequestId) return;
    if (!Array.isArray(result.events) || typeof result.pagination?.hasMore !== "boolean") {
      throw new Error("Invalid account activity response.");
    }
    const list = document.getElementById("staff-account-activity-list");
    const actionLabels = {
      "staff.created": "Account created",
      "staff.enabled": "Account enabled",
      "staff.disabled": "Account disabled",
    };
    for (const event of result.events) {
      const item = document.createElement("li");
      const actor = event.actor
        ? `${event.actor.name || event.actor.username} (${event.actor.username})`
        : "Unknown actor";
      item.textContent =
        `${actionLabels[event.action] || "Account updated"} by ${actor} · ${formatAccountDate(event.created_at)}`;
      list.append(item);
    }
    staffActivityCount += result.events.length;
    staffActivityOffset = result.pagination.nextOffset ??
      staffActivityOffset + result.events.length;
    staffActivityAppendRetry = false;
    status.textContent = staffActivityCount
      ? `Showing ${staffActivityCount} account event${staffActivityCount === 1 ? "" : "s"}${result.pagination.hasMore ? "." : " total."}`
      : "No account activity has been recorded.";
    action.hidden = !result.pagination.hasMore;
    action.textContent = "Load more activity";
  } catch {
    if (requestId !== staffActivityRequestId) return;
    status.textContent = "Account activity could not be loaded.";
    action.hidden = false;
    action.textContent = append && staffActivityCount > 0
      ? "Retry loading more"
      : "Retry";
    staffActivityAppendRetry = append && staffActivityCount > 0;
  } finally {
    if (requestId === staffActivityRequestId) {
      staffActivityLoading = false;
      action.disabled = false;
    }
  }
}

function requestStatusLabel(value) {
  return ({
    OPEN: "Open",
    ASSIGNED: "Assigned",
    IN_PROGRESS: "In progress",
    RESOLVED: "Resolved",
    CLOSED: "Closed",
  })[value] || value;
}

function requestTypeLabel(value) {
  return ({
    GENERAL: "General",
    PROGRAM: "Program",
    ACCESS: "Access",
    ACCOUNT: "Account",
    OTHER: "Other",
  })[value] || value;
}

async function loadStaffRequests(append = false) {
  if (!staffToken || staffRequestLoading) return;
  if (!append) {
    staffRequestOffset = 0;
    staffRequestCount = 0;
    document.getElementById("staff-request-table").replaceChildren();
  }
  const requestId = ++staffRequestRequestId;
  staffRequestLoading = true;
  const status = document.getElementById("request-list-status");
  const action = document.getElementById("staff-requests-more");
  status.textContent = append ? "Loading more requests…" : "Loading visitor requests…";
  action.hidden = true;
  action.disabled = true;
  const filter = document.getElementById("request-status-filter").value;
  const query = new URLSearchParams({ limit: "50", offset: String(staffRequestOffset) });
  if (filter) query.set("status", filter);
  try {
    const result = await api(`/api/vms/staff/requests?${query}`);
    if (requestId !== staffRequestRequestId) return;
    if (!Array.isArray(result.requests) || !result.pagination ||
        typeof result.pagination.hasMore !== "boolean" || !result.summary) {
      throw new Error("Invalid visitor request response.");
    }
    const summary = result.summary;
    document.getElementById("request-open-count").textContent =
      `Open: ${Number(summary.open || 0)}`;
    document.getElementById("request-follow-up-count").textContent =
      `Needs follow-up: ${Number(summary.followUp || 0)}`;
    document.getElementById("request-high-priority-count").textContent =
      `High priority: ${Number(summary.highPriority || 0)}`;

    const table = document.getElementById("staff-request-table");
    for (const item of result.requests) {
      const row = document.createElement("tr");
      const requestLabels = ["Visitor", "Subject", "Type", "Status", "Priority", "Updated"];
      [
        item.visitor_name,
        item.subject,
        requestTypeLabel(item.request_type),
        requestStatusLabel(item.status),
        item.priority === "HIGH" ? "High" : "Normal",
        formatAccountDate(item.updated_at),
      ].forEach((value, index) => {
        const cell = document.createElement("td");
        cell.dataset.label = requestLabels[index];
        cell.textContent = value == null ? "" : String(value);
        row.append(cell);
      });
      const actionCell = document.createElement("td");
      actionCell.dataset.label = "Action";
      const openButton = document.createElement("button");
      openButton.type = "button";
      openButton.dataset.requestOpen = item.id;
      openButton.textContent = "Open";
      actionCell.append(openButton);
      row.append(actionCell);
      table.append(row);
    }
    staffRequestCount += result.requests.length;
    staffRequestOffset = result.pagination.nextOffset ??
      staffRequestOffset + result.requests.length;
    staffRequestAppendRetry = false;
    status.textContent = staffRequestCount
      ? `Showing ${staffRequestCount} request${staffRequestCount === 1 ? "" : "s"}${result.pagination.hasMore ? "." : " total."}`
      : "No visitor requests match this filter.";
    action.hidden = !result.pagination.hasMore;
    action.textContent = "Load more requests";
  } catch {
    if (requestId !== staffRequestRequestId) return;
    status.textContent = append && staffRequestCount
      ? "Could not load additional requests."
      : "Visitor requests could not be loaded.";
    action.hidden = false;
    action.textContent = append && staffRequestCount ? "Retry loading more" : "Retry";
    staffRequestAppendRetry = append && staffRequestCount > 0;
  } finally {
    if (requestId === staffRequestRequestId) {
      staffRequestLoading = false;
      action.disabled = false;
    }
  }
}

async function loadRequestAssignees(selectedId = "") {
  if (currentStaffRole !== "COORDINATOR") return;
  const select = document.getElementById("request-assignment-select");
  const saveButton = document.getElementById("request-assignment-save");
  select.replaceChildren();
  select.disabled = true;
  saveButton.disabled = true;
  const unassigned = document.createElement("option");
  unassigned.value = "";
  unassigned.textContent = "Unassigned";
  select.append(unassigned);
  try {
    const result = await api("/api/vms/staff/accounts?limit=100&offset=0");
    for (const account of result.accounts || []) {
      if (!account.active) continue;
      const option = document.createElement("option");
      option.value = account.id;
      option.textContent = `${account.name} (${account.role})`;
      select.append(option);
    }
    select.value = selectedId || "";
    select.disabled = false;
    saveButton.disabled = false;
    return true;
  } catch {
    document.getElementById("request-detail-status").textContent =
      "Request loaded, but the staff assignment list could not be loaded.";
    return false;
  }
}

async function openStaffRequest(requestId) {
  selectedRequestId = requestId;
  const panel = document.getElementById("request-details");
  panel.hidden = false;
  document.getElementById("request-detail-status").textContent = "Loading request details…";
  document.getElementById("request-event-history").replaceChildren();
  try {
    const result = await api(`/api/vms/staff/requests/${encodeURIComponent(requestId)}`);
    if (selectedRequestId !== requestId) return;
    const item = result.request;
    if (!item || !Array.isArray(result.events)) throw new Error("Invalid request detail response.");
    document.getElementById("request-detail-visitor").textContent = item.visitor_name || "";
    document.getElementById("request-detail-phone").textContent = item.visitor_phone || "";
    document.getElementById("request-detail-type").textContent = requestTypeLabel(item.request_type);
    document.getElementById("request-detail-priority").textContent =
      item.priority === "HIGH" ? "High" : "Normal";
    document.getElementById("request-detail-created").textContent = formatAccountDate(item.created_at);
    document.getElementById("request-detail-assignee").textContent =
      item.assigned_to_name
        ? `${item.assigned_to_name} (${item.assigned_to_username})`
        : "Unassigned";
    const subjectEl = document.getElementById("request-detail-subject");
    subjectEl.textContent = item.subject || "";
    subjectEl.hidden = !item.subject;
    document.getElementById("request-detail-description").textContent = item.details || "";
    document.getElementById("request-detail-status-select").value = item.status;
    const assigneesLoaded = await loadRequestAssignees(item.assigned_to || "");
    if (selectedRequestId !== requestId) return;
    const labels = {
      submitted: "Request submitted",
      assigned: "Assignment updated",
      status_changed: "Status updated",
      note_added: "Internal note added",
      response_recorded: "Response recorded for visitor",
      escalated: "Priority escalated",
    };
    const history = document.getElementById("request-event-history");
    for (const event of result.events) {
      const row = document.createElement("li");
      const actor = event.actor_type === "staff"
        ? (event.actor_name || event.actor_username || "Staff")
        : (event.actor_name || "Visitor");
      const actorRole = event.actor_role ? ` (${event.actor_role})` : " (role not recorded)";
      const note = event.note ? ` — ${event.note}` : "";
      row.textContent =
        `${labels[event.action] || "Request updated"} by ${actor}${actorRole} · ${formatAccountDate(event.created_at)}${note}`;
      history.append(row);
    }
    document.getElementById("request-detail-status").textContent = assigneesLoaded
      ? ""
      : "Request loaded, but the staff assignment list could not be loaded.";
  } catch {
    if (selectedRequestId !== requestId) return;
    document.getElementById("request-detail-status").textContent =
      "Request details could not be loaded. Close this panel and try again.";
  }
}

async function refreshSelectedRequest(message = "") {
  if (!selectedRequestId) return;
  const requestId = selectedRequestId;
  await loadStaffRequests();
  if (selectedRequestId === requestId) {
    await openStaffRequest(requestId);
    if (message) document.getElementById("request-detail-status").textContent = message;
  }
}

function resetStaffInactivity() {
  clearTimeout(staffInactivityTimer);
  if (!staffToken) return;
  staffInactivityTimer = setTimeout(async () => {
    try { await api("/api/vms/staff/logout", {}); } catch {}
    staffToken = "";
    clearStoredStaffSession();
    document.getElementById("staff-dashboard").hidden = true;
    document.getElementById("staff-login").hidden = false;
    document.getElementById("staff-password").value = "";
    document.getElementById("coordinator-kiosk-controls").hidden = true;
    document.getElementById("staff-registration").hidden = true;
    clearStaffDirectory();
    clearKioskPairingCode();
    toast("Your staff session expired due to inactivity.");
  }, 30 * 60 * 1000);
}

["click", "keydown", "touchstart"].forEach((eventName) => {
  document.addEventListener(eventName, resetStaffInactivity, { passive: true });
});

async function restoreStaffSession() {
  const stored = storedStaffSession();
  if (!stored) return;
  staffToken = stored.token;
  try {
    await refresh();
    showStaffSession(stored.staff);
    resetStaffInactivity();
    await loadStaffRequests();
    await loadMyAttendance();
    if (stored.staff.role === "COORDINATOR") {
      await loadStaffDirectory();
      await refreshKiosks();
      await Promise.all([loadTeamAttendance(), loadStaffProgrammes(), loadStaffReports()]);
    }
  } catch {
    staffToken = "";
    clearStoredStaffSession();
    document.getElementById("staff-dashboard").hidden = true;
    document.getElementById("staff-login").hidden = false;
    document.getElementById("staff-password").value = "";
    document.getElementById("coordinator-kiosk-controls").hidden = true;
    document.getElementById("staff-registration").hidden = true;
    clearStaffDirectory();
    clearKioskPairingCode();
  }
}

function toast(message) {
  const element = document.getElementById("staff-toast");
  element.textContent = message;
  element.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { element.hidden = true; }, 5000);
}

async function api(path, body = null) {
  const response = await fetch(base + path, {
    method: body === null ? "GET" : "POST",
    headers: {
      "Content-Type": "application/json",
      ...(staffToken ? { Authorization: `Bearer ${staffToken}` } : {}),
    },
    body: body === null ? null : JSON.stringify(body),
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw Object.assign(new Error(result.message || result.error || "Request failed"), result);
  return result;
}

function dateTimeLocalToUtc(value) {
  const parsed = new Date(`${value}:00.000Z`);
  if (!value || Number.isNaN(parsed.getTime())) throw new Error("Enter a valid UTC time.");
  return parsed.toISOString();
}

async function loadMyAttendance() {
  const status = document.getElementById("attendance-status");
  const list = document.getElementById("my-attendance-list");
  status.textContent = "Loading attendance…";
  list.replaceChildren();
  try {
    const result = await api("/api/vms/staff/attendance?limit=20");
    if (!Array.isArray(result.attendance)) throw new Error("Invalid attendance response.");
    for (const record of result.attendance) {
      const item = document.createElement("li");
      item.textContent =
        `${record.attendance_date} · in ${record.clock_in_at} · out ${record.clock_out_at || "still open"}${record.corrected ? " · corrected" : ""}`;
      list.append(item);
    }
    status.textContent = result.attendance.length ? "" : "No attendance records yet.";
  } catch {
    status.textContent = "Your attendance records could not be loaded.";
  }
}

async function loadTeamAttendance() {
  const status = document.getElementById("team-attendance-status");
  const list = document.getElementById("team-attendance-list");
  status.textContent = "Loading open staff attendance…";
  list.replaceChildren();
  try {
    const result = await api("/api/vms/staff/attendance/open");
    if (!Array.isArray(result.attendance)) throw new Error("Invalid team attendance response.");
    if (!result.attendance.length) {
      status.textContent = "No staff attendance records are currently open.";
      return true;
    }
    status.textContent = "";
    for (const record of result.attendance) {
      const panel = document.createElement("details");
      const summary = document.createElement("summary");
      summary.textContent =
        `${record.staff_name} (${record.staff_role}) · ${record.attendance_date} · ${record.status}`;
      const timestamps = document.createElement("p");
      timestamps.textContent = `Clock-in ${record.clock_in_at} · Clock-out ${record.clock_out_at || "open"}`;
      const form = document.createElement("form");
      form.className = "staff-account-form";
      const fields = document.createElement("div");
      fields.className = "staff-account-form-grid";
      const clockInLabel = document.createElement("label");
      clockInLabel.textContent = "Corrected clock-in (UTC)";
      const clockIn = document.createElement("input");
      clockIn.type = "datetime-local";
      clockIn.required = true;
      clockIn.value = record.clock_in_at.slice(0, 16);
      clockInLabel.append(clockIn);
      const clockOutLabel = document.createElement("label");
      clockOutLabel.textContent = "Corrected clock-out (UTC, optional)";
      const clockOut = document.createElement("input");
      clockOut.type = "datetime-local";
      clockOut.value = record.clock_out_at ? record.clock_out_at.slice(0, 16) : "";
      clockOutLabel.append(clockOut);
      fields.append(clockInLabel, clockOutLabel);
      const reasonLabel = document.createElement("label");
      reasonLabel.textContent = "Correction reason";
      const reason = document.createElement("textarea");
      reason.maxLength = 500;
      reason.required = true;
      reason.rows = 2;
      reasonLabel.append(reason);
      const submit = document.createElement("button");
      submit.type = "submit";
      submit.className = "vms-secondary";
      submit.textContent = "Save audited correction";
      const feedback = document.createElement("p");
      feedback.setAttribute("role", "status");
      form.append(fields, reasonLabel, submit, feedback);
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        submit.disabled = true;
        try {
          await api("/api/vms/staff/attendance/correct", {
            id: record.id,
            expected: {
              staff_id: record.staff_id,
              clock_in_at: record.clock_in_at,
              attendance_date: record.attendance_date,
              clock_out_at: record.clock_out_at,
              state_version: record.state_version,
            },
            clock_in_at: dateTimeLocalToUtc(clockIn.value),
            clock_out_at: clockOut.value ? dateTimeLocalToUtc(clockOut.value) : null,
            reason: reason.value.trim(),
          });
          const teamAttendanceLoaded = await loadTeamAttendance();
          if (teamAttendanceLoaded) {
            document.getElementById("team-attendance-status").textContent =
              "Attendance correction saved and audited.";
          }
          await loadMyAttendance();
          await loadStaffReports();
        } catch (error) {
          feedback.textContent = error.error === "attendance_state_changed"
            ? "This record changed. Refresh the team list before retrying."
            : error.error === "self_correction_not_allowed"
              ? "Coordinators cannot correct their own attendance."
              : "Correction could not be saved. Check timestamps and reason.";
          submit.disabled = false;
        }
      });
      panel.append(summary, timestamps, form);
      list.append(panel);
    }
    return true;
  } catch {
    status.textContent = "Team attendance could not be loaded.";
    return false;
  }
}

function programmeDateLabel(value) {
  return `${new Date(value).toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

async function loadStaffProgrammes() {
  const status = document.getElementById("programme-status-message");
  const list = document.getElementById("staff-programme-list");
  status.textContent = "Loading events…";
  list.replaceChildren();
  try {
    const result = await api("/api/vms/staff/events");
    if (!Array.isArray(result.events)) throw new Error("Invalid event response.");
    if (!result.events.length) {
      status.textContent = "No programme events yet.";
      return;
    }
    status.textContent = "";
    for (const event of result.events) {
      const card = document.createElement("article");
      card.className = "staff-request-details";
      const title = document.createElement("h3");
      title.textContent = event.is_synthetic && !event.title.startsWith("DEMO —")
        ? `DEMO — ${event.title}`
        : event.title;
      const description = document.createElement("p");
      description.textContent =
        `${programmeDateLabel(event.starts_at)} – ${programmeDateLabel(event.ends_at)} · ${event.location} · ${event.status} · ${event.participant_count} participants`;
      const summary = document.createElement("p");
      summary.textContent = event.description;
      const actions = document.createElement("div");
      actions.className = "staff-admin-form-actions";
      const edit = document.createElement("button");
      edit.type = "button";
      edit.className = "vms-secondary";
      edit.textContent = "Edit";
      edit.addEventListener("click", () => {
        document.getElementById("programme-id").value = event.id;
        document.getElementById("programme-title").value = event.title;
        document.getElementById("programme-description").value = event.description;
        document.getElementById("programme-location").value = event.location;
        document.getElementById("programme-starts").value = event.starts_at.slice(0, 16);
        document.getElementById("programme-ends").value = event.ends_at.slice(0, 16);
        document.getElementById("programme-status").value = event.status;
        document.getElementById("programme-synthetic").checked = event.is_synthetic === 1;
      });
      const participants = document.createElement("button");
      participants.type = "button";
      participants.className = "vms-secondary";
      participants.textContent = "View participation";
      participants.addEventListener("click", () => void loadProgrammeParticipants(event.id));
      actions.append(edit, participants);
      card.append(title, description, summary, actions);
      list.append(card);
    }
  } catch {
    status.textContent = "Programme events could not be loaded.";
  }
}

async function loadProgrammeParticipants(eventId) {
  const panel = document.getElementById("programme-participants");
  const list = document.getElementById("programme-participant-list");
  panel.hidden = false;
  list.replaceChildren();
  try {
    const result = await api(`/api/vms/staff/events/${encodeURIComponent(eventId)}`);
    for (const participant of result.participants) {
      const item = document.createElement("li");
      item.textContent = `${participant.full_name} · ${participant.status}`;
      if (participant.status === "REGISTERED") {
        const mark = document.createElement("button");
        mark.type = "button";
        mark.className = "vms-secondary";
        mark.textContent = "Mark attended";
        mark.addEventListener("click", async () => {
          mark.disabled = true;
          try {
            await api(
              `/api/vms/staff/events/${encodeURIComponent(eventId)}/participants/${encodeURIComponent(participant.id)}/attendance`,
              {},
            );
            await loadProgrammeParticipants(eventId);
            await loadStaffProgrammes();
            await loadStaffReports();
          } catch {
            mark.disabled = false;
            document.getElementById("programme-status-message").textContent =
              "Participation could not be updated.";
          }
        });
        item.append(" ", mark);
      }
      list.append(item);
    }
    if (!result.participants.length) {
      const empty = document.createElement("li");
      empty.textContent = "No visitor registrations for this event.";
      list.append(empty);
    }
  } catch {
    const error = document.createElement("li");
    error.textContent = "Event participation could not be loaded.";
    list.append(error);
  }
}

async function loadStaffReports() {
  const status = document.getElementById("reports-status");
  status.textContent = "Loading operational reports…";
  for (const id of ["reports-summary", "reports-visits", "reports-requests", "reports-audit"]) {
    document.getElementById(id).replaceChildren();
  }
  try {
    const result = await api("/api/vms/staff/reports");
    const summary = document.getElementById("reports-summary");
    for (const [label, value] of Object.entries(result.totals)) {
      const item = document.createElement("span");
      item.textContent = `${label.replace(/[A-Z]/g, (letter) => ` ${letter.toLowerCase()}`)}: ${value}`;
      summary.append(item);
    }
    for (const visit of result.dailyVisits) {
      const item = document.createElement("li");
      item.textContent = `${visit.date} UTC · ${visit.visits} visits`;
      document.getElementById("reports-visits").append(item);
    }
    for (const request of result.requestStatuses) {
      const item = document.createElement("li");
      item.textContent = `${request.status}: ${request.count}`;
      document.getElementById("reports-requests").append(item);
    }
    for (const event of result.recentAudit) {
      const item = document.createElement("li");
      item.textContent =
        `${event.created_at} · ${event.staff_name || event.actor_type} · ${event.action} · ${event.entity_type || "system"}`;
      document.getElementById("reports-audit").append(item);
    }
    status.textContent = `Live staging data refreshed ${new Date(result.generatedAt).toLocaleString()}.`;
  } catch {
    status.textContent = "Operational reports could not be loaded.";
  }
}

async function login() {
  const error = document.getElementById("staff-login-error");
  try {
    const result = await api("/api/vms/staff/login", {
      username: document.getElementById("staff-username").value,
      password: document.getElementById("staff-password").value,
    });
    staffToken = result.token;
    storeStaffSession(staffToken, result.staff);
    showStaffSession(result.staff);
    const canManageKiosks = result.staff.role === "COORDINATOR";
    const canManageStaff = result.staff.role === "COORDINATOR";
    document.getElementById("staff-management").hidden = !canManageStaff;
    resetStaffInactivity();
    await refresh();
    await loadStaffRequests();
    await loadMyAttendance();
    if (canManageStaff) await loadStaffDirectory();
    if (canManageKiosks) await refreshKiosks();
    if (canManageKiosks) {
      await Promise.all([loadTeamAttendance(), loadStaffProgrammes(), loadStaffReports()]);
    }
  } catch {
    error.textContent = "The username or password was not accepted.";
    error.hidden = false;
  }
}

const demoBanner = document.getElementById("vms-demo-banner");
if (demoBanner) demoBanner.hidden = !window.AMERICAN_SPACES_DEMO_MODE;

function escapeHtml(value) {
  const element = document.createElement("div");
  element.textContent = value == null ? "" : String(value);
  return element.innerHTML;
}

async function refresh() {
  const data = await api("/api/vms/staff/dashboard");
  document.getElementById("occupancy").textContent = data.occupancy;
  document.getElementById("available").textContent = data.available;
  document.getElementById("today").textContent = data.totalVisitorsToday;
  document.getElementById("first-today").textContent = data.firstTimeVisitorsToday;
  document.getElementById("session-state").textContent =
    `Session: ${data.session.state}${data.session.reopenAt ? ` · Reopens ${data.session.reopenAt}` : ""}`;
  document.getElementById("capacity").value = data.capacity;
  document.getElementById("full-message").value = data.session.fullMessage;
  document.getElementById("paused-message").value = data.session.pausedMessage;

  document.getElementById("active-table").innerHTML = data.activeVisitors.map((visitor) => `
    <tr>
      <td data-label="Name">${escapeHtml(visitor.full_name)}</td>
      <td data-label="Phone">${escapeHtml(visitor.phone)}</td>
      <td data-label="Check-in">${escapeHtml(visitor.check_in_at)}</td>
      <td data-label="Action"><button type="button" data-checkout="${escapeHtml(visitor.id)}">Check out</button></td>
    </tr>`).join("");

  document.getElementById("activity-table").innerHTML = data.recentCheckIns.map((visit) => `
    <tr>
      <td data-label="Name">${escapeHtml(visit.full_name)}</td>
      <td data-label="Status">${escapeHtml(visit.status)}</td>
      <td data-label="Check-in">${escapeHtml(visit.check_in_at)}</td>
      <td data-label="Check-out">${escapeHtml(visit.check_out_at || "—")}</td>
    </tr>`).join("");
}

async function searchVisitors() {
  const query = document.getElementById("visitor-search").value;
  const data = await api(`/api/vms/staff/visitors?q=${encodeURIComponent(query)}`);
  function checkoutTokenStatus(visitor) {
    if (!visitor.has_checkout_token) return "None";
    if (visitor.checkout_token_revoked_at) return "Revoked";
    if (visitor.checkout_token_consumed_at) return "Consumed";
    if (!visitor.checkout_token_expires_at || new Date(visitor.checkout_token_expires_at) <= new Date()) return "Expired";
    return "Active";
  }
  document.getElementById("visitor-table").innerHTML = data.visitors.map((visitor) => `
    <tr>
      <td data-label="Name">${escapeHtml(visitor.full_name)}</td>
      <td data-label="Phone">${escapeHtml(visitor.phone)}</td>
      <td data-label="Approval">${!visitor.registration_approved_at
        ? "Pending staff approval"
        : visitor.auth_setup_required
          ? "Approved · PIN setup required"
          : "Approved"}</td>
      <td data-label="Status">${visitor.check_in_at ? "INSIDE" : "OUT"}</td>
      <td data-label="Checkout token">${escapeHtml(checkoutTokenStatus(visitor))}</td>
      <td data-label="Action">
        ${visitor.registration_approved_at
          ? `<button type="button" data-checkin="${escapeHtml(visitor.id)}">Check in</button>
             ${visitor.check_in_at ? `<button type="button" data-checkout="${escapeHtml(visitor.id)}">Check out</button>` : ""}
             ${visitor.active_visit_id && visitor.has_checkout_token && !visitor.checkout_token_revoked_at && !visitor.checkout_token_consumed_at && visitor.checkout_token_expires_at && new Date(visitor.checkout_token_expires_at) > new Date() ? `<button type="button" data-revoke-checkout="${escapeHtml(visitor.active_visit_id)}">Revoke checkout token</button>` : ""}
             ${visitor.auth_setup_required ? `<button type="button" data-pin-setup="${escapeHtml(visitor.id)}">Issue setup code</button>` : ""}`
          : `<button type="button" data-registration-approval="${escapeHtml(visitor.id)}">Approve in person</button>`}
      </td>
    </tr>`).join("");
}

async function refreshKiosks() {
    const data = await api("/api/vms/staff/kiosks");
    const list = document.getElementById("kiosk-list");
    list.replaceChildren();
    for (const kiosk of data.kiosks) {
      const row = document.createElement("div");
      const description = document.createElement("span");
      const state = kiosk.revoked_at
        ? "revoked"
        : kiosk.paired_at
          ? (kiosk.active ? "paired" : "inactive")
          : "awaiting pairing";
      description.textContent = `${kiosk.name} · ${state} · ${kiosk.id}`;
      row.append(description);
      if (!kiosk.revoked_at) {
        const revokeButton = document.createElement("button");
        revokeButton.type = "button";
        revokeButton.textContent = "Revoke";
        revokeButton.dataset.revokeKiosk = kiosk.id;
        row.append(revokeButton);
      }
      list.append(row);
    }
}

document.getElementById("staff-login-button").addEventListener("click", login);
void restoreStaffSession();
document.getElementById("attendance-clock-in").addEventListener("click", async () => {
  const status = document.getElementById("attendance-status");
  try {
    await api("/api/vms/staff/attendance/clock-in", {});
    status.textContent = "Clock-in recorded.";
    await loadMyAttendance();
  } catch (error) {
    status.textContent = error.error === "attendance_already_open"
      ? "You already have an open attendance record."
      : "Clock-in could not be recorded.";
  }
});
document.getElementById("attendance-clock-out").addEventListener("click", async () => {
  const status = document.getElementById("attendance-status");
  try {
    await api("/api/vms/staff/attendance/clock-out", {});
    status.textContent = "Clock-out recorded.";
    await loadMyAttendance();
  } catch (error) {
    status.textContent = error.error === "attendance_not_open"
      ? "You do not have an open attendance record."
      : "Clock-out could not be recorded.";
  }
});
document.getElementById("attendance-refresh").addEventListener("click", () => {
  void loadMyAttendance();
});
document.getElementById("attendance-team-refresh").addEventListener("click", () => {
  void loadTeamAttendance();
});
document.getElementById("reports-refresh").addEventListener("click", () => {
  void loadStaffReports();
});
document.getElementById("programme-new").addEventListener("click", () => {
  document.getElementById("programme-form").reset();
  document.getElementById("programme-id").value = "";
  document.getElementById("programme-status").value = "DRAFT";
});
document.getElementById("programme-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  if (!form.reportValidity()) return;
  const status = document.getElementById("programme-status-message");
  status.textContent = "Saving programme…";
  try {
    const eventId = document.getElementById("programme-id").value;
    const body = {
      title: document.getElementById("programme-title").value,
      description: document.getElementById("programme-description").value,
      location: document.getElementById("programme-location").value,
      startsAt: dateTimeLocalToUtc(document.getElementById("programme-starts").value),
      endsAt: dateTimeLocalToUtc(document.getElementById("programme-ends").value),
      status: document.getElementById("programme-status").value,
      isSynthetic: document.getElementById("programme-synthetic").checked,
    };
    await api(
      eventId ? `/api/vms/staff/events/${encodeURIComponent(eventId)}` : "/api/vms/staff/events",
      body,
    );
    form.reset();
    document.getElementById("programme-id").value = "";
    document.getElementById("programme-status").value = "DRAFT";
    status.textContent = "Programme saved.";
    await loadStaffProgrammes();
    await loadStaffReports();
  } catch (error) {
    status.textContent = error.error === "invalid_event"
      ? "Check the date order and label synthetic records with “DEMO —”."
      : "Programme could not be saved.";
  }
});
document.getElementById("staff-password").addEventListener("keydown", (event) => {
  if (event.key === "Enter") login();
});

document.getElementById("staff-password-toggle")?.addEventListener("click", () => {
  const input = document.getElementById("staff-password");
  const button = document.getElementById("staff-password-toggle");
  const show = input.type === "password";
  input.type = show ? "text" : "password";
  button.textContent = show ? "Hide password" : "Show password";
  button.setAttribute("aria-pressed", String(show));
});

document.getElementById("staff-logout").addEventListener("click", async () => {
  try { await api("/api/vms/staff/logout", {}); } catch {}
  clearTimeout(staffInactivityTimer);
  staffToken = "";
  clearStoredStaffSession();
  document.getElementById("staff-dashboard").hidden = true;
  document.getElementById("staff-login").hidden = false;
  document.getElementById("staff-password").value = "";
  document.getElementById("coordinator-kiosk-controls").hidden = true;
  document.getElementById("staff-registration").hidden = true;
  clearStaffDirectory();
  clearKioskPairingCode();
});

document.getElementById("staff-directory-action").addEventListener("click", () => {
  loadStaffDirectory(staffDirectoryAppendRetry || staffDirectoryCount > 0);
});

document.getElementById("create-staff-toggle").addEventListener("click", () => {
  const form = document.getElementById("create-staff-form");
  form.hidden = !form.hidden;
  document.getElementById("create-staff-toggle").textContent =
    form.hidden ? "Create Staff Account" : "Close Staff Account Form";
  document.getElementById("create-staff-error").hidden = true;
  if (!form.hidden) document.getElementById("create-staff-name").focus();
});

document.getElementById("create-staff-cancel").addEventListener("click", () => {
  const form = document.getElementById("create-staff-form");
  form.reset();
  form.hidden = true;
  document.getElementById("create-staff-error").textContent = "";
  document.getElementById("create-staff-error").hidden = true;
  document.getElementById("create-staff-toggle").textContent = "Create Staff Account";
});

document.getElementById("create-staff-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  if (!form.reportValidity()) return;

  const nameInput = document.getElementById("create-staff-name");
  const usernameInput = document.getElementById("create-staff-username");
  const passwordInput = document.getElementById("create-staff-password");
  const confirmInput = document.getElementById("create-staff-confirm-password");
  const error = document.getElementById("create-staff-error");
  const submit = document.getElementById("create-staff-submit");
  const name = nameInput.value.trim();
  const username = usernameInput.value.trim().toLowerCase();
  const password = passwordInput.value;
  const confirmPassword = confirmInput.value;
  if (
    !name ||
    name.length > 120 ||
    !/^[a-z0-9][a-z0-9._-]{2,99}$/.test(username) ||
    password.length < 12 ||
    password.length > 200 ||
    password !== password.trim() ||
    /[\u0000-\u001f\u007f]/.test(password)
  ) {
    error.textContent = "Check the name, username format, and password requirements.";
    error.hidden = false;
    return;
  }
  if (password !== confirmPassword) {
    error.textContent = "The passwords do not match.";
    error.hidden = false;
    return;
  }

  error.textContent = "";
  error.hidden = true;
  submit.disabled = true;
  submit.textContent = "Creating…";
  document.getElementById("staff-management-message").textContent = "Creating Secretary account…";
  try {
    const result = await api("/api/vms/staff/accounts/create", {
      name,
      username,
      password,
      confirmPassword,
      role: "SECRETARY",
    });
    if (
      result.ok !== true ||
      result.account?.role !== "SECRETARY" ||
      result.account?.username !== username
    ) {
      throw new Error("invalid_staff_account_response");
    }
    form.reset();
    form.hidden = true;
    document.getElementById("create-staff-toggle").textContent = "Create Staff Account";
    document.getElementById("staff-management-message").textContent =
      `Secretary account ${username} was created.`;
    await loadStaffDirectory();
  } catch (requestError) {
    const message = requestError.error === "username_exists"
      ? "That username is already in use."
      : requestError.error === "invalid_staff_account"
        ? "Check the account fields and password requirements."
        : requestError.error === "password_confirmation_mismatch"
          ? "The passwords do not match."
        : requestError.error === "forbidden"
          ? "Only Coordinators can create staff accounts."
          : "The Secretary account could not be created.";
    error.textContent = message;
    error.hidden = false;
    document.getElementById("staff-management-message").textContent = "";
  } finally {
    submit.disabled = false;
    submit.textContent = "Create Secretary";
  }
});

document.getElementById("staff-directory-table").addEventListener("click", async (event) => {
  const activityButton = event.target.closest("[data-staff-activity-id]");
  if (activityButton) {
    const panel = document.getElementById("staff-account-activity");
    panel.hidden = false;
    document.getElementById("staff-account-activity-heading").textContent =
      `Account activity: ${activityButton.dataset.staffActivityName}`;
    await loadStaffAccountActivity(activityButton.dataset.staffActivityId);
    return;
  }

  const button = event.target.closest("[data-staff-id]");
  if (!button || button.disabled) return;
  const active = button.dataset.staffActive === "true";
  const staffId = button.dataset.staffId;
  const action = active ? "enable" : "disable";
  const accountName = button.getAttribute("aria-label")?.replace(/^(Enable|Disable) /, "") || "this account";
  const confirmation = active
    ? `Re-enable ${accountName}? Previously revoked sessions will remain invalid.`
    : `Disable ${accountName}? All current staff sessions for this account will be revoked.`;
  if (!window.confirm(confirmation)) return;

  button.disabled = true;
  button.textContent = "Saving…";
  document.getElementById("staff-management-message").textContent =
    `${action === "enable" ? "Enabling" : "Disabling"} staff account…`;
  try {
    const result = await api("/api/vms/staff/accounts/set-active", { staffId, active });
    if (result.active !== active) throw new Error("invalid_staff_status_response");
    document.getElementById("staff-management-message").textContent =
      `Staff account ${active ? "enabled" : "disabled"}.`;
    await loadStaffDirectory();
  } catch (requestError) {
    const message = requestError.error === "cannot_disable_self"
      ? "You cannot disable your own account."
      : requestError.error === "last_active_coordinator"
        ? "The last active Coordinator account cannot be disabled."
        : requestError.error === "staff_account_not_found"
          ? "That staff account no longer exists."
          : "The staff account status could not be changed.";
    document.getElementById("staff-management-message").textContent = message;
  }
});

document.getElementById("staff-account-activity-close").addEventListener("click", () => {
  document.getElementById("staff-account-activity").hidden = true;
  staffActivityRequestId += 1;
  staffActivityLoading = false;
});

document.getElementById("staff-account-activity-action").addEventListener("click", () => {
  loadStaffAccountActivity(
    staffActivityTargetId,
    staffActivityAppendRetry || staffActivityCount > 0,
  );
});

document.getElementById("staff-requests-refresh").addEventListener("click", () => {
  loadStaffRequests();
});
document.getElementById("request-status-filter").addEventListener("change", () => {
  loadStaffRequests();
});
document.getElementById("staff-requests-more").addEventListener("click", () => {
  loadStaffRequests(staffRequestAppendRetry || staffRequestCount > 0);
});
document.getElementById("staff-request-table").addEventListener("click", (event) => {
  const button = event.target.closest("[data-request-open]");
  if (button) void openStaffRequest(button.dataset.requestOpen);
});
document.getElementById("request-detail-close").addEventListener("click", () => {
  selectedRequestId = "";
  document.getElementById("request-details").hidden = true;
});

async function submitRequestChange(path, body, button, successMessage) {
  if (!selectedRequestId || button.disabled) return false;
  button.disabled = true;
  const originalText = button.textContent;
  button.textContent = "Saving…";
  document.getElementById("request-detail-status").textContent = "";
  try {
    await api(`/api/vms/staff/requests/${encodeURIComponent(selectedRequestId)}/${path}`, body);
    toast(successMessage);
    await refreshSelectedRequest(successMessage);
    return true;
  } catch (error) {
    const message = error.error === "forbidden"
      ? "Your role does not allow this action."
      : error.error === "request_not_found"
        ? "This request no longer exists."
        : error.error === "request_update_conflict"
          ? "This request changed elsewhere. Refresh and try again."
          : error.error === "staff_account_not_found"
            ? "Choose an active staff account."
            : "The request could not be updated. Check the entries and try again.";
    document.getElementById("request-detail-status").textContent = message;
    return false;
  } finally {
    button.disabled = false;
    button.textContent = originalText;
  }
}

document.getElementById("request-status-save").addEventListener("click", (event) => {
  submitRequestChange(
    "status",
    { status: document.getElementById("request-detail-status-select").value },
    event.currentTarget,
    "Request status updated.",
  );
});
document.getElementById("request-assignment-save").addEventListener("click", (event) => {
  submitRequestChange(
    "assignment",
    { assignedTo: document.getElementById("request-assignment-select").value || null },
    event.currentTarget,
    "Request assignment updated.",
  );
});
document.getElementById("request-escalate").addEventListener("click", (event) => {
  if (!window.confirm("Escalate this request to high priority?")) return;
  submitRequestChange("escalate", {}, event.currentTarget, "Request priority escalated.");
});
document.getElementById("request-note-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  if (!form.reportValidity()) return;
  const button = document.getElementById("request-note-submit");
  const note = document.getElementById("request-note").value;
  void submitRequestChange("notes", { note }, button, "Internal note added")
    .then((saved) => { if (saved) form.reset(); });
});
document.getElementById("request-response-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  if (!form.reportValidity()) return;
  const button = document.getElementById("request-response-submit");
  const response = document.getElementById("request-response").value;
  void submitRequestChange("responses", { response }, button, "Response recorded in the system")
    .then((saved) => { if (saved) form.reset(); });
});

document.getElementById("open-session").addEventListener("click", async () => {
  await api("/api/vms/staff/session/open", {});
  await refresh();
  toast("Check-in session opened.");
});
document.getElementById("pause-session").addEventListener("click", async () => {
  await api("/api/vms/staff/session/pause", {});
  await refresh();
  toast("Check-in session paused.");
});
document.getElementById("close-session").addEventListener("click", async () => {
  await api("/api/vms/staff/session/close", {});
  await refresh();
  toast("Check-in session closed.");
});
document.getElementById("save-settings").addEventListener("click", async () => {
  await api("/api/vms/staff/settings", {
    capacity: Number(document.getElementById("capacity").value),
    fullMessage: document.getElementById("full-message").value,
    pausedMessage: document.getElementById("paused-message").value,
  });
  await refresh();
  toast("Visitor access settings saved.");
});

document.getElementById("rotate-qr").addEventListener("click", async () => {
  const result = await api("/api/vms/staff/qr/rotate", { minutes: 15 });
  const url = new URL("../visitor.html", location.href);
  url.searchParams.set("qr", result.token);
  if (window.AMERICAN_SPACES_DEMO_MODE) url.searchParams.set("demo", "1");
  await QRCode.toCanvas(document.getElementById("qr-canvas"), url.href, {
    width: 220,
    margin: 2,
    errorCorrectionLevel: "M",
  });
  document.getElementById("qr-url").textContent = url.href;
  document.getElementById("qr-result").hidden = false;
  toast("A 15-minute QR session was created.");
});

let onsiteActiveVersion = null;
let onsiteRequestInFlight = false;

async function openOnsiteCheckinLink(replace = false, popup = null) {
  if (onsiteRequestInFlight) return;
  onsiteRequestInFlight = true;
  const target = document.getElementById("onsite-result");
  target.textContent = replace ? "Replacing on-site link…" : "Opening on-site check-in…";
  try {
    const result = await api("/api/vms/staff/checkin-link", replace
      ? { replace: true, minutes: 60, version: onsiteActiveVersion }
      : { minutes: 60 });
    target.replaceChildren();
    if (result.existing) {
      onsiteActiveVersion = result.version || onsiteActiveVersion;
      const message = document.createElement("p");
      message.textContent =
        "An on-site check-in link is already active. Reuse the previously shared URL. Generate a replacement only if that URL is lost.";
      target.append(message);
      if (result.expiresAt) {
        const expiry = document.createElement("p");
        expiry.textContent = `Active until ${new Date(result.expiresAt).toLocaleString()}.`;
        target.append(expiry);
      }
      const replaceButton = document.createElement("button");
      replaceButton.type = "button";
      replaceButton.className = "vms-secondary";
      replaceButton.textContent = "Replace active link";
      replaceButton.addEventListener("click", () => {
        const nextPopup = window.open("about:blank", "_blank");
        void openOnsiteCheckinLink(true, nextPopup);
      });
      target.append(replaceButton);
      if (popup && !popup.closed) popup.close();
      toast("An on-site link is already active.");
      return;
    }
    if (result.url) {
      onsiteActiveVersion = result.version || onsiteActiveVersion;
      const link = document.createElement("p");
      link.textContent = result.url;
      const expiry = document.createElement("p");
      expiry.textContent = result.expiresAt
        ? `Expires ${new Date(result.expiresAt).toLocaleString()}.`
        : "";
      const copyButton = document.createElement("button");
      copyButton.type = "button";
      copyButton.className = "vms-secondary";
      copyButton.textContent = "Copy link";
      copyButton.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(result.url);
          toast("On-site check-in link copied.");
        } catch {
          toast("Copy failed. Select and copy the link manually.");
        }
      });
      target.append(link, expiry, copyButton);
      if (popup && !popup.closed) {
        popup.location.href = result.url;
      } else {
        window.open(result.url, "_blank", "noopener");
      }
      try { await navigator.clipboard.writeText(result.url); } catch {}
      toast("On-site check-in link opened.");
    }
  } catch (error) {
    if (popup && !popup.closed) popup.close();
    target.replaceChildren();
    const message = document.createElement("p");
    if (error && error.error === "checkin_link_conflict") {
      if (error.version) onsiteActiveVersion = error.version;
      message.textContent = "Another on-site check-in link was created at the same time. Try again.";
      target.append(message);
      if (error.expiresAt) {
        const expiry = document.createElement("p");
        expiry.textContent = `Active until ${new Date(error.expiresAt).toLocaleString()}.`;
        target.append(expiry);
      }
      const retryButton = document.createElement("button");
      retryButton.type = "button";
      retryButton.className = "vms-secondary";
      retryButton.textContent = "Retry replacement";
      retryButton.addEventListener("click", () => {
        const nextPopup = window.open("about:blank", "_blank");
        void openOnsiteCheckinLink(true, nextPopup);
      });
      target.append(retryButton);
    } else {
      message.textContent = "On-site check-in could not be opened.";
      target.append(message);
    }
    toast(error && error.error === "forbidden"
      ? "Only staff can open on-site check-in."
      : "On-site check-in could not be opened.");
  } finally {
    onsiteRequestInFlight = false;
  }
}

document.getElementById("open-onsite-checkin").addEventListener("click", () => {
  const popup = window.open("about:blank", "_blank");
  void openOnsiteCheckinLink(false, popup);
});

document.getElementById("provision-kiosk").addEventListener("click", async () => {
  try {
    const name = document.getElementById("kiosk-name").value;
    const result = await api("/api/vms/staff/kiosk/provision", { name });
    const target = document.getElementById("kiosk-result");
    target.textContent =
      `One-time pairing code for device ${result.kioskId}: ${result.pairingCode}. ` +
      `Enter it on the intended iPad before ${new Date(result.expiresAt).toLocaleTimeString()}.`;
    clearTimeout(kioskPairingClearTimer);
    kioskPairingClearTimer = setTimeout(() => {
      target.textContent = "The one-time pairing code expired.";
    }, Math.max(0, new Date(result.expiresAt).getTime() - Date.now()));
    await refreshKiosks();
  } catch (error) {
    toast(error.error === "forbidden" ? "Only Coordinators can provision kiosks." : "Kiosk provisioning failed.");
  }
});

document.getElementById("staff-register-form")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  if (!form.reportValidity()) return;
  const data = Object.fromEntries(new FormData(form).entries());
  const status = document.getElementById("staff-register-status");
  try {
    const result = await api("/api/vms/staff/register", {
      fullName: data.fullName,
      phone: data.phone,
      email: data.email,
      ageGroup: data.ageGroup,
      visitPurpose: data.visitPurpose,
      mediaRelease: data.mediaRelease === "on",
    });
    form.reset();
    status.textContent = `Visitor registered: ${result.visitor.fullName}. Staff approval required.`;
    toast("Visitor registered by staff.");
  } catch (error) {
    status.textContent = error.error === "visitor_already_registered"
      ? "This phone number already has a visitor profile."
      : "Staff-assisted registration could not be completed.";
  }
});

document.getElementById("visitor-search-button").addEventListener("click", searchVisitors);
document.getElementById("visitor-search").addEventListener("keydown", (event) => {
  if (event.key === "Enter") searchVisitors();
});

document.addEventListener("click", async (event) => {
  const checkIn = event.target.closest("[data-checkin]");
  const checkOut = event.target.closest("[data-checkout]");
  const revokeCheckout = event.target.closest("[data-revoke-checkout]");
  const revokeKiosk = event.target.closest("[data-revoke-kiosk]");
  const approveRegistration = event.target.closest("[data-registration-approval]");
  const setupPin = event.target.closest("[data-pin-setup]");
  try {
    if (approveRegistration) {
      if (!window.confirm(
        "Confirm that you met the visitor in person and approve their registration. This does not independently verify phone ownership.",
      )) return;
      const result = await api(
        `/api/vms/staff/visitors/${encodeURIComponent(approveRegistration.dataset.registrationApproval)}/registration-approval`,
        { outcome: "approved" },
      );
      window.prompt(
        "Give this one-time code to the visitor in person. It expires in 15 minutes.",
        result.pinSetupToken,
      );
      toast("Registration approved. The visitor must finish PIN setup before signing in.");
      await searchVisitors();
    }
    if (setupPin) {
      const result = await api(
        `/api/vms/staff/visitors/${encodeURIComponent(setupPin.dataset.pinSetup)}/pin-setup`,
        {},
      );
      window.prompt(
        "Give this one-time code to the visitor in person. It expires in 15 minutes.",
        result.pinSetupToken,
      );
      toast("One-time PIN setup code issued.");
      await searchVisitors();
    }
    if (checkIn) {
      await api("/api/vms/staff/manual-check-in", {
        visitorId: checkIn.dataset.checkin,
        idempotencyKey: crypto.randomUUID(),
      });
      toast("Visitor checked in.");
    }
    if (checkOut) {
      if (!window.confirm("Confirm check-out for this visitor?")) return;
      const enteredReason = window.prompt(
        "Reason for manual check-out (required, maximum 500 characters):",
      );
      if (enteredReason === null) return;
      const reason = enteredReason.trim();
      if (!reason) {
        toast("Enter a reason before checking out this visitor.");
        return;
      }
      if (reason.length > 500) {
        toast("The check-out reason must be 500 characters or fewer.");
        return;
      }
      await api("/api/vms/staff/manual-check-out", {
        visitorId: checkOut.dataset.checkout,
        confirmed: true,
        reason,
      });
      toast("Visitor checked out.");
    }
    if (revokeCheckout) {
      if (revokeCheckout.disabled) return;
      if (!window.confirm("Revoke this visitor's checkout token? The visitor will no longer be able to self-check-out.")) return;
      revokeCheckout.disabled = true;
      try {
        await api(`/api/vms/staff/visits/${encodeURIComponent(revokeCheckout.dataset.revokeCheckout)}/revoke-checkout-token`, {});
        toast("Checkout token revoked.");
      } catch (error) {
        revokeCheckout.disabled = false;
        toast(error.error === "forbidden" ? "You are not authorized to revoke checkout tokens." : "Checkout token could not be revoked.");
        return;
      }
      await searchVisitors();
    }
    if (revokeKiosk) {
      await api("/api/vms/staff/kiosk/revoke", {
        kioskId: revokeKiosk.dataset.revokeKiosk,
      });
      clearKioskPairingCode();
      await refreshKiosks();
      toast("Kiosk revoked. A new pairing is required to use it again.");
    }
    if (checkIn || checkOut) {
      await refresh();
      await searchVisitors();
    }
  } catch (error) {
    toast(error.error === "capacity_full"
      ? "The space is currently full."
      : error.error === "reason_required"
        ? "Enter a reason before checking out this visitor."
        : error.error === "reason_too_long"
          ? "The check-out reason must be 500 characters or fewer."
          : error.error === "invalid_reason"
            ? "Enter a valid check-out reason."
            : error.error === "registration_already_approved"
              ? "This registration is already approved."
              : error.error === "registration_approval_conflict"
                ? "This visitor changed. Refresh the list before trying again."
            : "The staff action could not be completed.");
  }
});
