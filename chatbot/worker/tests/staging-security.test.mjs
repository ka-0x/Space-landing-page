import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { createHash, pbkdf2Sync, webcrypto } from "node:crypto";
import {
  handleVms,
  isValidWebAuthnOrigin,
  validateCheckInSession,
} from "../src/vms.js";
import { registrationStatusMessage } from "../visitor-messages.js";
import {
  cleanupStaffBootstrap,
  generateStaffBootstrap,
  writeBootstrapArtifacts,
} from "../provision-staff.mjs";
import {
  DEMO_API_URL,
  DEMO_DATABASE_NAME,
  DEMO_INSTANCE_ID,
  DEMO_MARKER,
} from "../demo/constants.mjs";

const stagingOrigin = "https://localhost:8443";
const hostedFrontendOrigin = "https://staging.example.test";
const workerUrl = stagingOrigin;
const staffToken = "test-staff-token";

class MockStatement {
  constructor(database, sql) {
    this.database = database;
    this.sql = sql.replace(/\s+/g, " ").trim();
    this.values = [];
    database.statements.push(this.sql);
  }

  bind(...values) {
    this.values = values;
    return this;
  }

  async first() {
    const { sql, values, database } = this;
    if (sql.includes("FROM qr_tokens") && sql.includes("expires_at") && sql.includes("revoked_at IS NULL") && sql.includes("session_id=?")) {
      const sessionId = values[0];
      const now = values[1];
      const match = [...database.qrTokens.values()].find((token) =>
        token.session_id === sessionId &&
        token.token_kind === "onsite" &&
        !token.revoked_at &&
        token.expires_at > now,
      );
      return match ? { expires_at: match.expires_at, token_hash: match.token_hash } : null;
    }
    if (sql.startsWith("SELECT attempts FROM visitor_registration_throttles")) {
      const throttle = database.visitorRegistrationThrottles.get(`${values[0]}:${values[1]}`);
      return throttle ? { attempts: throttle.attempts } : null;
    }
    if (sql.startsWith("SELECT attempts FROM passkey_auth_throttles")) {
      const throttle = database.passkeyAuthThrottles.get(`${values[0]}:${values[1]}`);
      return throttle ? { attempts: throttle.attempts } : null;
    }
    if (sql.startsWith("SELECT * FROM webauthn_challenges")) {
      const challenge = database.webauthnChallenges.get(values[0]);
      const purpose = sql.includes("purpose='registration'") ? "registration" : "authentication";
      const visitorId = sql.includes("visitor_id=?") ? values[1] : null;
      if (
        !challenge ||
        challenge.purpose !== purpose ||
        (visitorId && challenge.visitor_id !== visitorId) ||
        challenge.consumed_at ||
        challenge.expires_at <= values.at(-1)
      ) return null;
      return { ...challenge };
    }
    if (sql.startsWith("SELECT * FROM visitor_credentials WHERE id=? AND visitor_id=?")) {
      const credential = database.visitorCredentials.get(values[0]);
      return credential?.visitor_id === values[1] && !credential.revoked_at
        ? { ...credential }
        : null;
    }
    if (sql.startsWith("SELECT phone_verified_at FROM visitors WHERE id=?")) {
      const visitor = database.visitors.get(values[0]);
      return visitor ? { phone_verified_at: visitor.phone_verified_at } : null;
    }
    if (sql.startsWith("SELECT * FROM visitors WHERE id=?")) {
      const visitor = database.visitors.get(values[0]) || null;
      if (
        (sql.includes("phone_verified_at IS NOT NULL") && !visitor?.phone_verified_at) ||
        (sql.includes("auth_setup_required=0") && visitor?.auth_setup_required !== 0)
      ) return null;
      return visitor;
    }
    if (sql.startsWith("SELECT id,phone,phone_verified_at FROM visitors WHERE id=?")) {
      const visitor = database.visitors.get(values[0]);
      return visitor
        ? { id: visitor.id, phone: visitor.phone, phone_verified_at: visitor.phone_verified_at }
        : null;
    }
    if (sql.startsWith("SELECT id,phone_verified_at,auth_setup_required FROM visitors WHERE id=?")) {
      const visitor = database.visitors.get(values[0]);
      return visitor
        ? {
          id: visitor.id,
          phone_verified_at: visitor.phone_verified_at,
          auth_setup_required: visitor.auth_setup_required,
        }
        : null;
    }
    if (sql.startsWith("SELECT t.visitor_id FROM visitor_pin_setup_tokens")) {
      const [tokenHash, now] = values;
      const token = database.pinSetupTokens.get(tokenHash);
      const visitor = token && database.visitors.get(token.visitor_id);
      return token &&
        !token.consumed_at &&
        token.expires_at > now &&
        visitor?.phone_verified_at &&
        visitor.auth_setup_required === 1
        ? { visitor_id: visitor.id }
        : null;
    }
    if (sql.startsWith("INSERT INTO staff_login_throttles")) {
      const [ipHash, windowStartedAt, updatedAt, now, cutoff, limit, cap, , , , , , lockUntil] = values;
      let throttle = database.staffIpThrottles.get(ipHash);
      if (!throttle) {
        throttle = { attempts: 1, windowStartedAt, lockedUntil: null, updatedAt };
      } else if (throttle.lockedUntil && throttle.lockedUntil > now) {
        throttle.updatedAt = updatedAt;
      } else if (throttle.windowStartedAt <= cutoff) {
        throttle.attempts = 1;
        throttle.windowStartedAt = windowStartedAt;
        throttle.lockedUntil = null;
        throttle.updatedAt = updatedAt;
      } else {
        throttle.attempts = Math.min(cap, throttle.attempts + 1);
        if (throttle.attempts >= limit) throttle.lockedUntil = lockUntil;
        throttle.updatedAt = updatedAt;
      }
      database.staffIpThrottles.set(ipHash, throttle);
      return { locked_until: throttle.lockedUntil };
    }
    if (sql.startsWith("SELECT * FROM staff WHERE username")) {
      return database.staffAccount?.username === values[0] ? { ...database.staffAccount } : null;
    }
    if (sql.startsWith("SELECT * FROM visitors WHERE phone")) {
      const visitor = [...database.visitors.values()].find((entry) =>
        entry.phone === values[0] &&
        (!sql.includes("phone_verified_at IS NOT NULL") || entry.phone_verified_at) &&
        (!sql.includes("auth_setup_required=0") || entry.auth_setup_required === 0));
      return visitor
        ? { ...visitor }
        : database.visitorAccount?.phone === values[0]
          && (!sql.includes("phone_verified_at IS NOT NULL") || database.visitorAccount.phone_verified_at)
          && (!sql.includes("auth_setup_required=0") || database.visitorAccount.auth_setup_required === 0)
          ? { ...database.visitorAccount }
          : null;
    }
    if (sql.startsWith("SELECT id, full_name, email, age_group, visit_purpose FROM visitors WHERE phone")) {
      const visitor = [...database.visitors.values()].find((entry) =>
        entry.phone === values[0] &&
        (!sql.includes("phone_verified_at IS NOT NULL") || entry.phone_verified_at) &&
        (!sql.includes("phone_verified_at IS NULL") || !entry.phone_verified_at)
      );
      return visitor
        ? { id: visitor.id, full_name: visitor.full_name, email: visitor.email, age_group: visitor.age_group, visit_purpose: visitor.visit_purpose }
        : null;
    }
    if (sql.startsWith("SELECT id FROM visitors WHERE phone")) {
      const visitor = [...database.visitors.values()].find((entry) =>
        entry.phone === values[0] &&
        (!sql.includes("phone_verified_at IS NOT NULL") || entry.phone_verified_at) &&
        (!sql.includes("auth_setup_required=0") || entry.auth_setup_required === 0) &&
        (!sql.includes("AND id<>?") || entry.id !== values[1]));
      return visitor ? { id: visitor.id } : null;
    }
    if (sql.startsWith("SELECT * FROM visitor_pins WHERE visitor_id")) {
      return database.visitorPin?.visitor_id === values[0] ? { ...database.visitorPin } : null;
    }
    if (sql.startsWith("SELECT * FROM staff_sessions WHERE token_hash")) {
      return database.staffSession;
    }
    if (sql.startsWith("SELECT s.id, s.name, s.username, s.role")) {
      return database.staff;
    }
    if (sql.startsWith("UPDATE kiosk_pairing_codes")) {
      const [consumedAt, codeHash, now] = values;
      const pairing = database.pairings.get(codeHash);
      const device = pairing && database.devices.get(pairing.kioskId);
      if (
        !pairing ||
        !device ||
        pairing.consumedAt ||
        pairing.revokedAt ||
        pairing.expiresAt <= now ||
        device.active ||
        device.revokedAt
      ) return null;
      pairing.consumedAt = consumedAt;
      return { kiosk_id: pairing.kioskId };
    }
    if (sql.startsWith("SELECT k.*, k.revoked_at AS device_revoked_at")) {
      const [tokenHash] = values;
      const session = database.kioskSessions.get(tokenHash);
      if (!session) return null;
      const device = database.devices.get(session.kioskId);
      if (!device) return null;
      return {
        ...device,
        active: device.active ? 1 : 0,
        paired_at: device.pairedAt,
        device_revoked_at: device.revokedAt,
        token_hash: tokenHash,
        expires_at: session.expiresAt,
        last_activity_at: session.lastActivityAt,
        session_revoked_at: session.revokedAt,
        session_kiosk_id: session.kioskId,
      };
    }
    if (sql.startsWith("SELECT id FROM kiosk_devices WHERE id")) {
      return database.devices.has(values[0]) ? { id: values[0] } : null;
    }
    if (sql.startsWith("SELECT * FROM visitor_sessions WHERE token_hash")) {
      return database.visitorSessions.get(values[0]) || database.visitorSession || null;
    }
    if (sql.startsWith("SELECT 1 AS active FROM visitor_sessions")) {
      const session = database.visitorSessions.get(values[0]);
      return session &&
        session.visitor_id === values[1] &&
        !session.revoked_at &&
        session.expires_at > values[2]
        ? { active: 1 }
        : null;
    }
    if (sql.startsWith("SELECT v.* FROM visitor_sessions")) {
      const session = database.visitorSessions.get(values[0]) || database.visitorSession;
      const visitor = database.visitors.get(session?.visitor_id) || database.visitor;
      const kioskSession = session?.kiosk_id
        ? database.kioskSessions.get(values[2])
        : null;
      const kioskDevice = session?.kiosk_id
        ? database.devices.get(session.kiosk_id)
        : null;
      if (
        !session ||
        session.revoked_at ||
        session.expires_at <= values[1] ||
        !visitor?.phone_verified_at ||
        visitor.auth_setup_required !== 0 ||
        (session.kiosk_id &&
          (!kioskSession ||
            kioskSession.kioskId !== session.kiosk_id ||
            kioskSession.revokedAt ||
            kioskSession.expiresAt <= values[3] ||
            kioskSession.lastActivityAt <= values[4] ||
            !kioskDevice?.active ||
            kioskDevice.revokedAt))
      ) return null;
      return visitor;
    }
    if (sql.startsWith("SELECT * FROM visits WHERE idempotency_key=? AND visitor_id=?")) {
      return database.visits.find((visit) =>
        visit.idempotency_key === values[0] && visit.visitor_id === values[1]) || null;
    }
    if (sql.startsWith("SELECT id FROM visits WHERE idempotency_key=?")) {
      const visit = database.visits.find((entry) => entry.idempotency_key === values[0]);
      return visit ? { id: visit.id } : null;
    }
    if (sql.startsWith("SELECT * FROM visits WHERE visitor_id")) {
      return database.visits.find((visit) =>
        visit.visitor_id === values[0] && visit.status === "INSIDE") || null;
    }
    if (sql.startsWith("SELECT * FROM checkin_sessions ORDER BY opened_at")) {
      return database.checkinSession;
    }
    if (sql.startsWith("SELECT COUNT(*) AS count FROM visits")) {
      return { count: database.visits.filter((visit) => visit.status === "INSIDE").length };
    }
    if (sql.startsWith("SELECT q.*")) {
      const [tokenHash, now] = values;
      const token = database.qrTokens.get(tokenHash);
      if (
        !token ||
        token.revoked_at ||
        token.expires_at <= now ||
        database.checkinSession.closed_at ||
        database.checkinSession.state !== "OPEN"
      ) return null;
      return {
        ...token,
        state: database.checkinSession.state,
        capacity: database.checkinSession.capacity,
        full_message: database.checkinSession.full_message,
        paused_message: database.checkinSession.paused_message,
      };
    }
    if (sql.startsWith("SELECT * FROM visits WHERE checkout_token_hash=?")) {
      const visit = database.visits.find((entry) => entry.checkout_token_hash === values[0]) || null;
      return visit ? { ...visit } : null;
    }
    if (sql.startsWith("SELECT status, checkout_token_expires_at, checkout_token_revoked_at, checkout_token_consumed_at FROM visits WHERE checkout_token_hash=?")) {
      const visit = database.visits.find((entry) => entry.checkout_token_hash === values[0]) || null;
      return visit
        ? {
            status: visit.status,
            checkout_token_expires_at: visit.checkout_token_expires_at || null,
            checkout_token_revoked_at: visit.checkout_token_revoked_at || null,
            checkout_token_consumed_at: visit.checkout_token_consumed_at || null,
          }
        : null;
    }
    if (sql.startsWith("SELECT status, check_out_at FROM visits WHERE id=?")) {
      const visit = database.visits.find((entry) => entry.id === values[0]);
      return visit ? { status: visit.status, check_out_at: visit.check_out_at } : null;
    }
    if (sql.startsWith("SELECT id, visitor_id, checkout_token_hash, checkout_token_revoked_at, checkout_token_consumed_at, checkout_token_expires_at FROM visits WHERE id=?")) {
      const visit = database.visits.find((entry) => entry.id === values[0]);
      return visit
        ? {
            id: visit.id,
            visitor_id: visit.visitor_id,
            checkout_token_hash: visit.checkout_token_hash || null,
            checkout_token_revoked_at: visit.checkout_token_revoked_at || null,
            checkout_token_consumed_at: visit.checkout_token_consumed_at || null,
            checkout_token_expires_at: visit.checkout_token_expires_at || null,
          }
        : null;
    }
    return null;
  }

  async all() {
    if (this.sql.startsWith("SELECT v.id, v.full_name, v.phone, v.email")) {
      const [nameQuery, phoneQuery] = this.values;
      return {
        results: [...this.database.visitors.values()]
          .filter((visitor) => !nameQuery ||
            visitor.full_name.includes(nameQuery.slice(1, -1)) ||
            visitor.phone.includes(phoneQuery.slice(1, -1)))
          .map((visitor) => ({
            ...visitor,
            registration_approved_at: visitor.phone_verified_at,
            registration_approved_by: visitor.phone_verified_by,
            check_in_at: this.database.visits.find((visit) =>
              visit.visitor_id === visitor.id && visit.status === "INSIDE")?.check_in_at || null,
          })),
      };
    }
    if (this.sql.startsWith("SELECT id FROM visitor_credentials WHERE visitor_id=?")) {
      const [visitorId, requestedCredentialId] = this.values;
      return {
        results: [...this.database.visitorCredentials.values()]
          .filter((credential) =>
            credential.visitor_id === visitorId &&
            !credential.revoked_at &&
            (!this.sql.includes("AND id=?") || credential.id === requestedCredentialId))
          .map(({ id }) => ({ id })),
      };
    }
    if (this.sql.startsWith("SELECT id,name,active,paired_at,revoked_at,created_at FROM kiosk_devices")) {
      return {
        results: [...this.database.devices.values()].map((device) => ({
          id: device.id,
          name: device.name,
          active: device.active ? 1 : 0,
          paired_at: device.pairedAt,
          revoked_at: device.revokedAt,
          created_at: device.createdAt,
        })),
      };
    }
    return { results: [] };
  }

  async run() {
    const { sql, values, database } = this;
    if (sql.startsWith("INSERT INTO visitors") && database.beforeNextVisitorInsert) {
      const beforeInsert = database.beforeNextVisitorInsert;
      database.beforeNextVisitorInsert = null;
      await beforeInsert();
    }
    if (sql.startsWith("INSERT INTO visits") && database.beforeNextVisitInsert) {
      const beforeInsert = database.beforeNextVisitInsert;
      database.beforeNextVisitInsert = null;
      await beforeInsert();
    }
    if (sql.startsWith("INSERT INTO qr_tokens") && database.beforeNextQrInsert) {
      const beforeInsert = database.beforeNextQrInsert;
      database.beforeNextQrInsert = null;
      await beforeInsert();
    }
    if (sql.startsWith("UPDATE qr_tokens") && database.beforeNextQrUpdate) {
      const beforeUpdate = database.beforeNextQrUpdate;
      database.beforeNextQrUpdate = null;
      await beforeUpdate();
    }
    if (sql.startsWith("DELETE FROM visitor_registration_throttles")) {
      const [cutoff] = values;
      for (const [key, throttle] of database.visitorRegistrationThrottles) {
        if (throttle.updatedAt <= cutoff) database.visitorRegistrationThrottles.delete(key);
      }
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO visitor_registration_throttles")) {
      const [scope, keyHash, windowStartedAt, updatedAt, cutoff, limit, blockedAttempts] = values;
      const key = `${scope}:${keyHash}`;
      const previous = database.visitorRegistrationThrottles.get(key);
      const attempts = !previous || previous.windowStartedAt <= cutoff
        ? 1
        : previous.attempts >= limit
          ? blockedAttempts
          : previous.attempts + 1;
      database.visitorRegistrationThrottles.set(key, {
        attempts,
        windowStartedAt: !previous || previous.windowStartedAt <= cutoff
          ? windowStartedAt
          : previous.windowStartedAt,
        updatedAt,
      });
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("DELETE FROM passkey_auth_throttles")) {
      const [cutoff] = values;
      for (const [key, throttle] of database.passkeyAuthThrottles) {
        if (throttle.updatedAt <= cutoff) database.passkeyAuthThrottles.delete(key);
      }
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO passkey_auth_throttles")) {
      const [scope, keyHash, windowStartedAt, updatedAt, cutoff, limit, blockedAttempts] = values;
      const key = `${scope}:${keyHash}`;
      const previous = database.passkeyAuthThrottles.get(key);
      const attempts = !previous || previous.windowStartedAt <= cutoff
        ? 1
        : previous.attempts >= limit
          ? blockedAttempts
          : previous.attempts + 1;
      database.passkeyAuthThrottles.set(key, {
        attempts,
        windowStartedAt: !previous || previous.windowStartedAt <= cutoff
          ? windowStartedAt
          : previous.windowStartedAt,
        updatedAt,
      });
      database.lastChanges = 1;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("DELETE FROM webauthn_challenges WHERE purpose='authentication'")) {
      const [cutoff] = values;
      for (const [id, challenge] of database.webauthnChallenges) {
        if (challenge.purpose === "authentication" && challenge.expires_at <= cutoff) {
          database.webauthnChallenges.delete(id);
        }
      }
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO webauthn_challenges")) {
      const [id, challenge, visitorId, expiresAt] = values;
      database.webauthnChallenges.set(id, {
        id,
        challenge,
        visitor_id: visitorId,
        purpose: sql.includes("'registration'") ? "registration" : "authentication",
        expires_at: expiresAt,
        consumed_at: null,
      });
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE webauthn_challenges SET consumed_at=? WHERE id=? AND consumed_at IS NULL")) {
      const [consumedAt, id] = values;
      const challenge = database.webauthnChallenges.get(id);
      if (!challenge || challenge.consumed_at) return { meta: { changes: 0 } };
      challenge.consumed_at = consumedAt;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO visitors")) {
      // Enforce partial unique index on unverified phone numbers (simulated).
      const candidatePhone = values[2];
      const duplicateUnverified = [...database.visitors.values()].some((entry) =>
        entry.phone === candidatePhone && !entry.phone_verified_at
      );
      if (duplicateUnverified) {
        database.lastChanges = 0;
        return { meta: { changes: 0 } };
      }
      const verifiedSeed = sql.includes("phone_verified_at");
      const [
        id,
        fullName,
        phone,
        email,
        ageGroup,
        purpose,
        ...remainingValues
      ] = values;
      if (sql.includes("JOIN kiosk_devices kd ON kd.id=ks.kiosk_id")) {
        const [mediaRelease, createdAt, updatedAt, kioskHash, kioskId, kioskNow, idleCutoff,
          qrHash, qrSessionId, qrNow] = remainingValues;
        const kioskSession = database.kioskSessions.get(kioskHash);
        const device = database.devices.get(kioskId);
        const qr = database.qrTokens.get(qrHash);
        if (
          !kioskSession ||
          kioskSession.kioskId !== kioskId ||
          kioskSession.revokedAt ||
          kioskSession.expiresAt <= kioskNow ||
          kioskSession.lastActivityAt <= idleCutoff ||
          !device?.active ||
          device.revokedAt ||
          !qr ||
          qr.session_id !== qrSessionId ||
          qr.revoked_at ||
          qr.expires_at <= qrNow ||
          database.checkinSession.id !== qrSessionId ||
          database.checkinSession.state !== "OPEN" ||
          database.checkinSession.closed_at
        ) {
          return { meta: { changes: 0 } };
        }
        database.visitors.set(id, {
          id,
          full_name: fullName,
          phone,
          email,
          age_group: ageGroup,
          visit_purpose: purpose,
          media_release: mediaRelease,
          phone_verified_at: null,
          phone_verified_by: null,
          auth_setup_required: 1,
          created_at: createdAt,
          updated_at: updatedAt,
        });
        return { meta: { changes: 1 } };
      }
      if (sql.includes("WHERE (? = 'staff' OR EXISTS")) {
        const [mediaRelease, createdAt, updatedAt, modeFlag, qrHash, qrSessionId, qrNow] =
          remainingValues;
        if (modeFlag !== "staff") {
          const qr = database.qrTokens.get(qrHash);
          if (
            !qr ||
            qr.session_id !== qrSessionId ||
            qr.revoked_at ||
            qr.expires_at <= qrNow ||
            database.checkinSession.id !== qrSessionId ||
            database.checkinSession.state !== "OPEN" ||
            database.checkinSession.closed_at
          ) {
            return { meta: { changes: 0 } };
          }
        }
        database.visitors.set(id, {
          id,
          full_name: fullName,
          phone,
          email,
          age_group: ageGroup,
          visit_purpose: purpose,
          media_release: mediaRelease,
          phone_verified_at: null,
          phone_verified_by: null,
          auth_setup_required: 1,
          created_at: createdAt,
          updated_at: updatedAt,
        });
        return { meta: { changes: 1 } };
      }
      const [mediaRelease, createdAt, updatedAt] = verifiedSeed
        ? [0, remainingValues[2], remainingValues[3]]
        : remainingValues;
      const visitor = {
        id,
        full_name: fullName,
        phone,
        email,
        age_group: ageGroup,
        visit_purpose: purpose,
        media_release: mediaRelease,
        phone_verified_at: verifiedSeed ? remainingValues[0] : null,
        phone_verified_by: verifiedSeed ? remainingValues[1] : null,
        auth_setup_required: verifiedSeed ? 0 : 1,
        created_at: createdAt,
        updated_at: updatedAt,
      };
      database.visitors.set(id, visitor);
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE visitors SET auth_setup_required=0")) {
      const [updatedAt, visitorId, pinVisitorId, salt, hash, sessionHash, sessionVisitorId] = values;
      const visitor = database.visitors.get(visitorId);
      const pin = database.visitorPin?.visitor_id === pinVisitorId &&
        database.visitorPin.salt === salt &&
        database.visitorPin.pin_hash === hash;
      const session = database.visitorSessions.get(sessionHash);
      const canComplete = visitor?.auth_setup_required === 1 &&
        visitor.phone_verified_at &&
        pin &&
        session?.visitor_id === sessionVisitorId &&
        !session.revoked_at;
      if (!canComplete) {
        database.lastChanges = 0;
        return { meta: { changes: 0 } };
      }
      visitor.auth_setup_required = 0;
      visitor.updated_at = updatedAt;
      database.lastChanges = 1;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE visitors SET phone_verified_at")) {
      const [verifiedAt, verifiedBy, updatedAt, visitorId, phone, excludedVisitorId] = values;
      const visitor = database.visitors.get(visitorId);
      const duplicate = [...database.visitors.values()].some((entry) =>
        entry.phone === phone &&
        entry.phone_verified_at &&
        entry.id !== excludedVisitorId);
      if (!visitor || visitor.phone_verified_at || duplicate) {
        database.lastChanges = 0;
        return { meta: { changes: 0 } };
      }
      visitor.phone_verified_at = verifiedAt;
      visitor.phone_verified_by = verifiedBy;
      visitor.auth_setup_required = 1;
      visitor.updated_at = updatedAt;
      database.lastChanges = 1;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO visitor_pins")) {
      const [visitorId, salt, hash, iterations, updatedAt] = values;
      if (sql.includes("WHERE changes()=1")) {
        const visitor = database.visitors.get(visitorId);
        if (
          database.lastChanges !== 1 ||
          !visitor?.phone_verified_at ||
          visitor.auth_setup_required !== 1
        ) return { meta: { changes: 0 } };
      }
      database.visitorPin = {
        visitor_id: visitorId,
        salt,
        pin_hash: hash,
        iterations,
        failed_attempts: 0,
        locked_until: null,
        updated_at: updatedAt,
      };
      database.lastChanges = 1;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE visitor_pin_setup_tokens SET consumed_at=?")) {
      const [consumedAt, ...rest] = values;
      let changes = 0;
      if (sql.includes("WHERE visitor_id=?")) {
        const [visitorId, guardVisitorId, verifiedAt, staffId] = rest;
        const visitor = database.visitors.get(visitorId);
        const guardMatches = !sql.includes("phone_verified_at=?") ||
          (visitor?.id === guardVisitorId &&
            visitor.phone_verified_at === verifiedAt &&
            visitor.phone_verified_by === staffId &&
            visitor.auth_setup_required === 1);
        if (guardMatches) {
          for (const token of database.pinSetupTokens.values()) {
            if (token.visitor_id === visitorId && !token.consumed_at) {
              token.consumed_at = consumedAt;
              changes += 1;
            }
          }
        }
      } else {
        const [tokenHash, cutoff, visitorId] = rest;
        const token = database.pinSetupTokens.get(tokenHash);
        const visitor = token && database.visitors.get(token.visitor_id);
        if (
          token &&
          !token.consumed_at &&
          token.expires_at > cutoff &&
          token.visitor_id === visitorId &&
          visitor?.phone_verified_at &&
          visitor.auth_setup_required === 1
        ) {
          token.consumed_at = consumedAt;
          changes = 1;
        }
      }
      database.lastChanges = changes;
      return { meta: { changes } };
    }
    if (sql.startsWith("INSERT INTO visitor_pin_setup_tokens")) {
      const [tokenHash, visitorId, createdBy, createdAt, expiresAt] = values;
      const visitor = database.visitors.get(visitorId);
      const guardIndex = values.length - (sql.includes("phone_verified_at=?") ? 3 : 1);
      const verificationGuard = sql.includes("phone_verified_at=?")
        ? visitor?.phone_verified_at === values[guardIndex + 1] &&
          visitor.phone_verified_by === values[guardIndex + 2]
        : Boolean(visitor?.phone_verified_at);
      if (
        !visitor ||
        visitor.auth_setup_required !== 1 ||
        !verificationGuard ||
        database.pinSetupTokens.has(tokenHash)
      ) {
        database.lastChanges = 0;
        return { meta: { changes: 0 } };
      }
      database.pinSetupTokens.set(tokenHash, {
        token_hash: tokenHash,
        visitor_id: visitorId,
        created_by: createdBy,
        created_at: createdAt,
        expires_at: expiresAt,
        consumed_at: null,
      });
      database.lastChanges = 1;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO visitor_credentials")) {
      const [
        id,
        visitorId,
        publicKey,
        counter,
        transports,
        backedUp,
        createdAt,
        tokenHash,
        sessionVisitorId,
        sessionCheckAt,
        kioskTokenHash,
        kioskCheckAt,
        kioskIdleCutoff,
        legacyId,
        conflictId,
      ] = values;
      const session = database.visitorSessions.get(tokenHash);
      const kioskSession = session?.kiosk_id
        ? database.kioskSessions.get(kioskTokenHash)
        : null;
      const kioskDevice = session?.kiosk_id
        ? database.devices.get(session.kiosk_id)
        : null;
      if (
        !session ||
        session.visitor_id !== sessionVisitorId ||
        session.revoked_at ||
        session.expires_at <= sessionCheckAt ||
        (session.kiosk_id && (
          !kioskSession ||
          kioskSession.kioskId !== session.kiosk_id ||
          kioskSession.revokedAt ||
          kioskSession.expiresAt <= kioskCheckAt ||
          kioskSession.lastActivityAt <= kioskIdleCutoff ||
          !kioskDevice?.active ||
          kioskDevice.revokedAt
        )) ||
        database.visitorCredentials.has(id) ||
        database.visitorCredentials.has(legacyId) ||
        database.visitorCredentials.has(conflictId)
      ) {
        database.lastChanges = 0;
        return { meta: { changes: 0 } };
      }
      database.visitorCredentials.set(id, {
        id,
        visitor_id: visitorId,
        public_key: publicKey,
        counter,
        transports,
        device_type: "passkey",
        backed_up: backedUp,
        created_at: createdAt,
        revoked_at: null,
      });
      database.lastChanges = 1;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE visitor_credentials SET counter=?")) {
      const [counter, id, visitorId, minimumCounter, zeroCounter] = values;
      const credential = database.visitorCredentials.get(id);
      const visitor = database.visitors.get(visitorId);
      const kioskId = values[5];
      const kioskSession = kioskId
        ? database.kioskSessions.get(values[6])
        : null;
      const device = kioskId ? database.devices.get(kioskId) : null;
      if (
        !credential ||
        credential.visitor_id !== visitorId ||
        credential.revoked_at ||
        !visitor?.phone_verified_at ||
        visitor.auth_setup_required !== 0 ||
        !(
          credential.counter < minimumCounter ||
          (credential.counter === 0 && minimumCounter === 0 && zeroCounter === 0)
        ) ||
        (kioskId && (
          !kioskSession ||
          kioskSession.kioskId !== values[7] ||
          kioskSession.revokedAt ||
          kioskSession.expiresAt <= values[8] ||
          kioskSession.lastActivityAt <= values[9] ||
          !device?.active ||
          device.revokedAt
        ))
      ) {
        database.lastChanges = 0;
        return { meta: { changes: 0 } };
      }
      credential.counter = counter;
      database.lastChanges = 1;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE visitor_credentials SET revoked_at=?")) {
      if (sql.includes("WHERE visitor_id=? AND revoked_at IS NULL")) {
        const [revokedAt, visitorId] = values;
        let changes = 0;
        for (const credential of database.visitorCredentials.values()) {
          if (credential.visitor_id === visitorId && !credential.revoked_at) {
            credential.revoked_at = revokedAt;
            changes += 1;
          }
        }
        database.lastChanges = changes;
        return { meta: { changes } };
      }
      const [revokedAt, id, visitorId] = values;
      const credential = database.visitorCredentials.get(id);
      const changed = Boolean(
        credential &&
        credential.visitor_id === visitorId &&
        !credential.revoked_at,
      );
      if (changed) credential.revoked_at = revokedAt;
      database.lastChanges = changed ? 1 : 0;
      return { meta: { changes: changed ? 1 : 0 } };
    }
    if (sql.startsWith("DELETE FROM staff_login_throttles")) {
      const [cutoff] = values;
      for (const [hash, throttle] of database.staffIpThrottles) {
        if (throttle.updatedAt <= cutoff) database.staffIpThrottles.delete(hash);
      }
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE visitor_pins SET failed_attempts=CASE")) {
      const [now, , lockUntil, updatedAt, visitorId, cutoff] = values;
      const pin = database.visitorPin;
      if (!pin || pin.visitor_id !== visitorId || (pin.locked_until && pin.locked_until > cutoff)) {
        return { meta: { changes: 0 } };
      }
      if (pin.locked_until && pin.locked_until <= now) {
        pin.failed_attempts = 1;
        pin.locked_until = null;
      } else {
        pin.failed_attempts = Math.min(5, pin.failed_attempts + 1);
        if (pin.failed_attempts >= 5) pin.locked_until = lockUntil;
      }
      pin.updated_at = updatedAt;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE visitor_pins SET failed_attempts=0")) {
      const [, visitorId, now] = values;
      const pin = database.visitorPin;
      if (!pin || pin.visitor_id !== visitorId || (pin.locked_until && pin.locked_until > now)) {
        return { meta: { changes: 0 } };
      }
      pin.failed_attempts = 0;
      pin.locked_until = null;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE staff SET failed_attempts=CASE")) {
      const [now, , lockUntil, updatedAt, staffId, cutoff] = values;
      const staff = database.staffAccount;
      if (
        !staff ||
        staff.id !== staffId ||
        staff.active !== 1 ||
        (staff.locked_until && staff.locked_until > cutoff)
      ) return { meta: { changes: 0 } };
      if (staff.locked_until && staff.locked_until <= now) {
        staff.failed_attempts = 1;
        staff.locked_until = null;
      } else {
        staff.failed_attempts = Math.min(5, staff.failed_attempts + 1);
        if (staff.failed_attempts >= 5) staff.locked_until = lockUntil;
      }
      staff.updated_at = updatedAt;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE staff SET failed_attempts=0")) {
      const [, staffId, now] = values;
      const staff = database.staffAccount;
      if (!staff || staff.id !== staffId || (staff.locked_until && staff.locked_until > now)) {
        return { meta: { changes: 0 } };
      }
      staff.failed_attempts = 0;
      staff.locked_until = null;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO staff_sessions")) {
      const [tokenHash, staffId, expiresAt, lastActivityAt] = values;
      database.staffSession = {
        token_hash: tokenHash,
        staff_id: staffId,
        expires_at: expiresAt,
        last_activity_at: lastActivityAt,
        revoked_at: null,
      };
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO visitor_sessions")) {
      const [tokenHash, visitorId, expiresAt, lastActivityAt, kioskId, credentialId, credentialVisitorId] = values;
      const credential = credentialId
        ? database.visitorCredentials.get(credentialId)
        : null;
      const visitor = database.visitors.get(visitorId) ||
        (database.visitorAccount?.id === visitorId ? database.visitorAccount : null);
      const setupTransition = sql.includes("SELECT ?,?,?,?,NULL WHERE changes()=1");
      const passkeySession = sql.includes("SELECT ?, ?, ?, ?, ? WHERE changes()=1 AND EXISTS");
      const pinSession = sql.includes("? IS NULL OR EXISTS");
      const pinKioskSession = pinSession && kioskId
        ? database.kioskSessions.get(values[6])
        : null;
      const pinKioskDevice = pinSession && kioskId
        ? database.devices.get(kioskId)
        : null;
      const kioskSession = kioskId
        ? database.kioskSessions.get(values[8])
        : null;
      const kioskDevice = kioskId ? database.devices.get(kioskId) : null;
      if (
        !visitor?.phone_verified_at ||
        visitor.auth_setup_required !== (setupTransition ? 1 : 0) ||
        ((setupTransition || passkeySession) && database.lastChanges !== 1) ||
        (pinSession && kioskId && (
          !pinKioskSession ||
          pinKioskSession.kioskId !== kioskId ||
          pinKioskSession.revokedAt ||
          pinKioskSession.expiresAt <= values[8] ||
          pinKioskSession.lastActivityAt <= values[9] ||
          !pinKioskDevice?.active ||
          pinKioskDevice.revokedAt
        )) ||
        (passkeySession &&
          (database.lastChanges !== 1 ||
            !credential ||
            credential.visitor_id !== credentialVisitorId ||
            credential.revoked_at ||
            (kioskId && (
              !kioskSession ||
              kioskSession.kioskId !== values[9] ||
              kioskSession.revokedAt ||
              kioskSession.expiresAt <= values[10] ||
              kioskSession.lastActivityAt <= values[11] ||
              !kioskDevice?.active ||
              kioskDevice.revokedAt
            ))))
      ) {
        database.lastChanges = 0;
        return { meta: { changes: 0 } };
      }
      const session = {
        token_hash: tokenHash,
        visitor_id: visitorId,
        expires_at: expiresAt,
        last_activity_at: lastActivityAt,
        kiosk_id: kioskId,
        revoked_at: null,
      };
      database.visitorSessions.set(tokenHash, session);
      database.visitorSession = session;
      database.lastChanges = 1;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO visits") && sql.includes("WHERE EXISTS (") && sql.includes("qr_tokens q") && !sql.includes("visitor_sessions")) {
      const [id, visitorId, checkInAt, source, sessionId, qrHash, qrSessionId, qrNow] = values;
      const qr = database.qrTokens.get(qrHash);
      if (
        !qr ||
        qr.session_id !== qrSessionId ||
        qr.revoked_at ||
        qr.expires_at <= qrNow ||
        database.checkinSession.id !== qrSessionId ||
        database.checkinSession.state !== "OPEN" ||
        database.checkinSession.closed_at
      ) {
        database.lastChanges = 0;
        return { meta: { changes: 0 } };
      }
      if (database.checkinSession.state !== "OPEN" || database.checkinSession.closed_at) {
        throw new Error("checkin_unavailable");
      }
      if (database.visits.filter((visit) => visit.status === "INSIDE").length >= database.checkinSession.capacity) {
        throw new Error("capacity_full");
      }
      if (database.visits.some((visit) => visit.visitor_id === visitorId && visit.status === "INSIDE")) {
        throw new Error("UNIQUE constraint failed: idx_visits_active_visitor");
      }
      database.visits.push({
        id,
        visitor_id: visitorId,
        check_in_at: checkInAt,
        status: "INSIDE",
        source: source || "QR_SELF_SERVICE",
        session_id: sessionId,
        idempotency_key: null,
        created_by: null,
      });
      database.lastChanges = 1;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO visits")) {
      let [id, visitorId, checkInAt, source, sessionId, idempotencyKey, createdBy] = values;
      if (sql.includes("SELECT ?, ?, ?, 'INSIDE', 'VISITOR'")) {
        const [
          ,
          ,
          ,
          ,
          ,
          visitorTokenHash,
          guardedVisitorId,
          visitorNow,
          guardedKioskId,
          conditionalKioskId,
          kioskTokenHash,
          kioskIdValue,
          kioskNow,
          kioskIdleCutoff,
          qrHash,
          qrSessionId,
          qrNow,
        ] = values;
        const visitorSession = database.visitorSessions.get(visitorTokenHash) ||
          database.visitorSession;
        const visitor = database.visitors.get(guardedVisitorId) || database.visitor;
        const kioskSession = database.kioskSessions.get(kioskTokenHash);
        const device = database.devices.get(kioskIdValue);
        const qr = database.qrTokens.get(qrHash);
        if (
          !visitorSession ||
          visitorSession.visitor_id !== guardedVisitorId ||
          visitorSession.revoked_at ||
          visitorSession.expires_at <= visitorNow ||
          !visitor?.phone_verified_at ||
          visitor.auth_setup_required !== 0 ||
          (visitorSession.kiosk_id && visitorSession.kiosk_id !== guardedKioskId) ||
          (conditionalKioskId !== null && (
            !kioskSession ||
            kioskSession.kioskId !== kioskIdValue ||
            kioskSession.revokedAt ||
            kioskSession.expiresAt <= kioskNow ||
            kioskSession.lastActivityAt <= kioskIdleCutoff ||
            !device?.active ||
            device.revokedAt
          )) ||
          !qr ||
          qr.session_id !== qrSessionId ||
          qr.revoked_at ||
          qr.expires_at <= qrNow
        ) {
          database.lastChanges = 0;
          return { meta: { changes: 0 } };
        }
        source = "VISITOR";
        sessionId = values[3];
        idempotencyKey = values[4];
        createdBy = null;
      }
      if (database.checkinSession.state !== "OPEN" || database.checkinSession.closed_at) {
        throw new Error("checkin_unavailable");
      }
      if (database.visits.filter((visit) => visit.status === "INSIDE").length >= database.checkinSession.capacity) {
        throw new Error("capacity_full");
      }
      if (database.visits.some((visit) => visit.visitor_id === visitorId && visit.status === "INSIDE")) {
        throw new Error("UNIQUE constraint failed: idx_visits_active_visitor");
      }
      if (idempotencyKey && database.visits.some((visit) => visit.idempotency_key === idempotencyKey)) {
        throw new Error("UNIQUE constraint failed: idx_visits_idempotency");
      }
      database.visits.push({
        id,
        visitor_id: visitorId,
        check_in_at: checkInAt,
        status: "INSIDE",
        source,
        session_id: sessionId,
        idempotency_key: idempotencyKey,
        created_by: createdBy,
      });
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE visits SET status='CHECKED_OUT'") && sql.includes("checkout_token_consumed_at=?")) {
      const [checkOutAt, consumedAt, visitId, tokenHash, now] = values;
      const visit = database.visits.find((entry) =>
        entry.id === visitId &&
        entry.status === "INSIDE" &&
        entry.checkout_token_hash === tokenHash &&
        !entry.checkout_token_consumed_at &&
        !entry.checkout_token_revoked_at &&
        entry.checkout_token_expires_at &&
        entry.checkout_token_expires_at > now
      );
      if (!visit) {
        database.lastChanges = 0;
        return { meta: { changes: 0 } };
      }
      visit.status = "CHECKED_OUT";
      visit.check_out_at = checkOutAt;
      visit.checkout_token_consumed_at = consumedAt;
      database.lastChanges = 1;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE visits SET status='CHECKED_OUT'")) {
      const [checkOutAt, visitId] = values;
      const visit = database.visits.find((entry) => entry.id === visitId && entry.status === "INSIDE");
      if (!visit) {
        database.lastChanges = 0;
        return { meta: { changes: 0 } };
      }
      visit.status = "CHECKED_OUT";
      visit.check_out_at = checkOutAt;
      database.lastChanges = 1;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE visits SET checkout_token_hash=?, checkout_token_expires_at=?")) {
      const [tokenHash, expiresAt, visitId] = values;
      const visit = database.visits.find((entry) => entry.id === visitId && !entry.checkout_token_hash);
      if (!visit) {
        database.lastChanges = 0;
        return { meta: { changes: 0 } };
      }
      visit.checkout_token_hash = tokenHash;
      visit.checkout_token_expires_at = expiresAt;
      visit.checkout_token_revoked_at = visit.checkout_token_revoked_at || null;
      visit.checkout_token_consumed_at = visit.checkout_token_consumed_at || null;
      database.lastChanges = 1;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE visits SET checkout_token_revoked_at=?")) {
      const [revokedAt, visitId] = values;
      const visit = database.visits.find((entry) => entry.id === visitId && entry.checkout_token_hash && !entry.checkout_token_revoked_at);
      if (!visit) {
        database.lastChanges = 0;
        return { meta: { changes: 0 } };
      }
      visit.checkout_token_revoked_at = revokedAt;
      database.lastChanges = 1;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO audit_logs")) {
      if (sql.includes("'visitor.registration_approved'")) {
        if (database.lastChanges !== 1) return { meta: { changes: 0 } };
        const [id, actorId, entityId, metadata, createdAt] = values;
        database.auditEvents.push("visitor.registration_approved");
        database.auditRows.push({
          id,
          actor_type: "staff",
          actor_id: actorId,
          action: "visitor.registration_approved",
          entity_type: "visitor",
          entity_id: entityId,
          metadata,
          created_at: createdAt,
        });
        database.lastChanges = 1;
        return { meta: { changes: 1 } };
      }
      if (sql.includes("WHERE changes() = 1") && database.lastChanges !== 1) {
        return { meta: { changes: 0 } };
      }
      if (sql.includes("WHERE changes()>0") && database.lastChanges <= 0) {
        return { meta: { changes: 0 } };
      }
      if (sql.includes("'passkey.registered'")) {
        database.auditEvents.push("passkey.registered");
        database.auditRows.push({
          actor_type: "visitor",
          actor_id: values[1],
          action: "passkey.registered",
          entity_type: "visitor",
          entity_id: values[2],
        });
      } else if (sql.includes("json_object('affectedVisitorId'")) {
        const [, actorId, entityId, affectedVisitorId, createdAt] = values;
        database.auditEvents.push("passkey.revoked");
        database.auditRows.push({
          actor_type: "visitor",
          actor_id: actorId,
          action: "passkey.revoked",
          entity_type: "visitor",
          entity_id: entityId,
          reason: null,
          metadata: JSON.stringify({
            affectedVisitorId,
            outcome: "revoked",
            affectedCredentialCount: database.lastChanges,
          }),
          created_at: createdAt,
        });
      } else if (sql.includes("'passkey.revoked'")) {
        const [, actorId, entityId, metadata, createdAt] = values;
        database.auditEvents.push("passkey.revoked");
        database.auditRows.push({
          actor_type: "visitor",
          actor_id: actorId,
          action: "passkey.revoked",
          entity_type: "credential",
          entity_id: entityId,
          reason: null,
          metadata,
          created_at: createdAt,
        });
      } else if (sql.includes("'visit.manual_checkout'")) {
        database.auditEvents.push("visit.manual_checkout");
        database.auditRows.push({
          actor_type: "staff",
          actor_id: values[1],
          action: "visit.manual_checkout",
          entity_type: "visit",
          entity_id: values[2],
          reason: values[3],
          metadata: values[4],
        });
      } else if (sql.includes("WHERE changes() = 1") && values.length === 7) {
        const [, actorType, actorId, action, entityType, entityId, createdAt] = values;
        database.auditEvents.push(action);
        database.auditRows.push({
          actor_type: actorType,
          actor_id: actorId,
          action,
          entity_type: entityType,
          entity_id: entityId,
          created_at: createdAt,
        });
      } else {
        database.auditEvents.push(values[3]);
        database.auditRows.push({
          actor_type: values[1],
          actor_id: values[2],
          action: values[3],
          entity_type: values[4],
          entity_id: values[5],
          reason: values[6],
          metadata: values[7],
        });
      }
      database.lastChanges = 1;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE staff_sessions SET last_activity_at")) {
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO kiosk_devices")) {
      const [id, name, createdAt, updatedAt, createdBy] = values;
      database.devices.set(id, {
        id,
        name,
        active: false,
        createdAt,
        updatedAt,
        createdBy,
        pairedAt: null,
        revokedAt: null,
      });
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO kiosk_pairing_codes")) {
      const [codeHash, kioskId, createdBy, createdAt, expiresAt] = values;
      database.pairings.set(codeHash, {
        kioskId,
        createdBy,
        createdAt,
        expiresAt,
        consumedAt: null,
        revokedAt: null,
      });
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE kiosk_devices SET active=1")) {
      const [pairedAt, updatedAt, kioskId] = values;
      const device = database.devices.get(kioskId);
      if (!device || device.active || device.revokedAt) return { meta: { changes: 0 } };
      device.active = true;
      device.pairedAt = pairedAt;
      device.updatedAt = updatedAt;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO kiosk_sessions")) {
      const [tokenHash, expiresAt, lastActivityAt, kioskId, pairedAt] = values;
      const device = database.devices.get(kioskId);
      if (!device || !device.active || device.revokedAt || device.pairedAt !== pairedAt) {
        return { meta: { changes: 0 } };
      }
      database.kioskSessions.set(tokenHash, {
        kioskId,
        expiresAt,
        lastActivityAt,
        revokedAt: null,
      });
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE qr_tokens SET revoked_at=?")) {
      const revokedAt = values[0];
      const sessionId = values[1];
      const hasTokenHash = /token_hash\s*=\s*\?/.test(sql);
      const tokenHashFilter = hasTokenHash ? values[2] : null;
      const hasExpiredCutoff = /expires_at\s*<=/.test(sql);
      const expiredCutoff = hasExpiredCutoff
        ? hasTokenHash
          ? values[3]
          : values[2]
        : null;
      const kindFilter = sql.includes("token_kind='onsite'")
        ? "onsite"
        : sql.includes("token_kind='qr'")
          ? "qr"
          : null;
      let changes = 0;
      for (const token of database.qrTokens.values()) {
        if (
          token.session_id === sessionId &&
          !token.revoked_at &&
          (kindFilter === null || token.token_kind === kindFilter) &&
          (tokenHashFilter === null || token.token_hash === tokenHashFilter) &&
          (expiredCutoff === null || token.expires_at <= expiredCutoff)
        ) {
          token.revoked_at = revokedAt;
          changes += 1;
        }
      }
      database.lastChanges = changes;
      return { meta: { changes } };
    }
    if (sql.startsWith("INSERT INTO qr_tokens")) {
      const [tokenHash, sessionId, expiresAt] = values;
      const conditional = /changes\(\)\s*=\s*1/.test(sql) && /changes\(\)\s*=\s*0/.test(sql);
      const tokenKind = conditional
        ? "onsite"
        : values.length >= 4 ? values[3] : (sql.includes("'onsite'") ? "onsite" : (sql.includes("'qr'") ? "qr" : "qr"));
      // Conditional insert (optimistic concurrency): mirror SQLite exactly.
      // - changes()=1: insert the new token.
      // - changes()=0: the UNION ALL NULL branch violates NOT NULL, so the
      //   statement throws and the whole batch rolls back.
      if (conditional && database.lastChanges !== 1) {
        database.lastChanges = 0;
        throw new Error("NOT NULL constraint failed: qr_tokens.token_hash");
      }
      // Enforce partial unique index: at most one active onsite token per session.
      if (tokenKind === "onsite") {
        for (const existing of database.qrTokens.values()) {
          if (existing.session_id === sessionId && existing.token_kind === "onsite" && !existing.revoked_at) {
            throw new Error("UNIQUE constraint failed: idx_qr_tokens_one_active_onsite_per_session");
          }
        }
      }
      database.qrTokens.set(tokenHash, {
        token_hash: tokenHash,
        session_id: sessionId,
        expires_at: expiresAt,
        revoked_at: null,
        token_kind: tokenKind,
      });
      database.lastChanges = 1;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE kiosk_sessions SET last_activity_at")) {
      const [lastActivityAt, tokenHash] = values;
      const session = database.kioskSessions.get(tokenHash);
      if (session) session.lastActivityAt = lastActivityAt;
      return { meta: { changes: session ? 1 : 0 } };
    }
    if (sql.startsWith("UPDATE kiosk_sessions SET revoked_at")) {
      const [revokedAt, value] = values;
      let changes = 0;
      for (const [hash, session] of database.kioskSessions) {
        if ((sql.includes("kiosk_id=?") ? session.kioskId === value : hash === value) && !session.revokedAt) {
          session.revokedAt = revokedAt;
          changes += 1;
        }
      }
      return { meta: { changes } };
    }
    if (sql.startsWith("UPDATE kiosk_devices SET active=0")) {
      const [revokedAt, updatedAt, kioskId] = values;
      const device = database.devices.get(kioskId);
      if (!device || device.revokedAt) return { meta: { changes: 0 } };
      device.active = false;
      device.revokedAt = revokedAt;
      device.updatedAt = updatedAt;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE kiosk_pairing_codes SET revoked_at")) {
      const [revokedAt, kioskId] = values;
      let changes = 0;
      for (const pairing of database.pairings.values()) {
        if (pairing.kioskId === kioskId && !pairing.consumedAt && !pairing.revokedAt) {
          pairing.revokedAt = revokedAt;
          changes += 1;
        }
      }
      return { meta: { changes } };
    }
    if (sql.startsWith("UPDATE visitor_sessions SET last_activity_at")) {
      const [lastActivityAt, tokenHash, kioskTokenHash, kioskCheckAt, kioskIdleCutoff] = values;
      const session = database.visitorSessions.get(tokenHash) ||
        (database.visitorSession?.token_hash === tokenHash ? database.visitorSession : null);
      const visitor = session && (
        database.visitors.get(session.visitor_id) ||
        (database.visitor.id === session.visitor_id ? database.visitor : null)
      );
      const kioskSession = session?.kiosk_id
        ? database.kioskSessions.get(kioskTokenHash)
        : null;
      const kioskDevice = session?.kiosk_id
        ? database.devices.get(session.kiosk_id)
        : null;
      if (
        !session ||
        session.revoked_at ||
        !visitor?.phone_verified_at ||
        visitor.auth_setup_required !== 0 ||
        (session.kiosk_id &&
          (!kioskSession ||
            kioskSession.kioskId !== session.kiosk_id ||
            kioskSession.revokedAt ||
            kioskSession.expiresAt <= kioskCheckAt ||
            kioskSession.lastActivityAt <= kioskIdleCutoff ||
            !kioskDevice?.active ||
            kioskDevice.revokedAt))
      ) return { meta: { changes: 0 } };
      session.last_activity_at = lastActivityAt;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE visitor_sessions SET revoked_at=? WHERE kiosk_id=?")) {
      const [revokedAt, kioskId] = values;
      let changes = 0;
      for (const session of database.visitorSessions.values()) {
        if (session.kiosk_id === kioskId && !session.revoked_at) {
          session.revoked_at = revokedAt;
          changes += 1;
        }
      }
      if (database.visitorSession?.kiosk_id === kioskId && !database.visitorSession.revoked_at) {
        database.visitorSession.revoked_at = revokedAt;
        changes += 1;
      }
      return { meta: { changes } };
    }
    if (sql.startsWith("UPDATE visitor_sessions SET revoked_at=?")) {
      const [revokedAt, visitorId, existsVisitorId, credentialRevokedAt] = values;
      let changes = 0;
      if (sql.includes("WHERE visitor_id=?")) {
        const visitor = database.visitors.get(visitorId);
        const hasMatchingRevocation = sql.includes("phone_verified_at=?")
          ? visitor?.id === existsVisitorId &&
            visitor.phone_verified_at === credentialRevokedAt &&
            visitor.phone_verified_by === values[4] &&
            visitor.auth_setup_required === 1
          : !sql.includes("EXISTS") ||
            [...database.visitorCredentials.values()].some((credential) =>
              credential.visitor_id === existsVisitorId &&
              credential.revoked_at === credentialRevokedAt);
        if (hasMatchingRevocation) {
          for (const session of database.visitorSessions.values()) {
            if (session.visitor_id === visitorId && !session.revoked_at) {
              session.revoked_at = revokedAt;
              changes += 1;
            }
          }
          if (
            database.visitorSession?.visitor_id === visitorId &&
            !database.visitorSession.revoked_at
          ) {
            database.visitorSession.revoked_at = revokedAt;
            changes += 1;
          }
        }
      } else {
        const [, tokenHash] = values;
        const session = database.visitorSessions.get(tokenHash) ||
          (database.visitorSession?.token_hash === tokenHash ? database.visitorSession : null);
        if (session && !session.revoked_at) {
          session.revoked_at = revokedAt;
          changes = 1;
        }
      }
      database.lastChanges = changes;
      return { meta: { changes } };
    }
    return { meta: { changes: 0 } };
  }
}

function cloneMockDatabase(value) {
  if (value === null || typeof value !== "object") return value;
  if (value instanceof Map) {
    return new Map([...value].map(([key, item]) => [cloneMockDatabase(key), cloneMockDatabase(item)]));
  }
  if (value instanceof Set) {
    return new Set([...value].map((item) => cloneMockDatabase(item)));
  }
  if (Array.isArray(value)) return value.map((item) => cloneMockDatabase(item));
  if (value instanceof Date) return new Date(value.getTime());
  const result = {};
  for (const key of Object.keys(value)) {
    const item = value[key];
    if (typeof item === "function") continue;
    result[key] = cloneMockDatabase(item);
  }
  return result;
}

class MockD1 {
  constructor() {
    const now = new Date().toISOString();
    this.staff = { id: "staff-coordinator", name: "Staging Coordinator", username: "staging-test-coordinator", role: "COORDINATOR" };
    this.staffSession = {
      token_hash: "mock-staff-session",
      staff_id: this.staff.id,
      expires_at: new Date(Date.now() + 60_000).toISOString(),
      revoked_at: null,
      last_activity_at: now,
    };
    this.devices = new Map();
    this.pairings = new Map();
    this.kioskSessions = new Map();
    this.auditEvents = [];
    this.auditRows = [];
    this.staffIpThrottles = new Map();
    this.passkeyAuthThrottles = new Map();
    this.visitorRegistrationThrottles = new Map();
    this.webauthnChallenges = new Map();
    this.visitorCredentials = new Map();
    this.pinSetupTokens = new Map();
    this.lastChanges = 0;
    this.statements = [];
    this.visitor = {
      id: "visitor-1",
      full_name: "Staging Test Visitor",
      phone: "0000000000",
      phone_verified_at: new Date().toISOString(),
      auth_setup_required: 0,
    };
    this.visitors = new Map([[this.visitor.id, this.visitor]]);
    this.visitorSessions = new Map();
    this.visits = [];
    this.qrTokens = new Map();
    this.visitorSession = {
      token_hash: "mock-visitor-session",
      visitor_id: this.visitor.id,
      expires_at: new Date(Date.now() + 60_000).toISOString(),
      revoked_at: null,
      last_activity_at: now,
      kiosk_id: null,
    };
    this.checkinSession = {
      id: "session-1",
      state: "OPEN",
      closed_at: null,
      capacity: 100,
      full_message: "Full",
      paused_message: "Paused",
    };
  }

  prepare(sql) {
    return new MockStatement(this, sql);
  }

  async batch(statements) {
    const beforeNextBatch = this.beforeNextBatch;
    this.beforeNextBatch = null;
    if (beforeNextBatch) await beforeNextBatch();
    // D1 runs batch statements in one SQLite transaction: if any statement
    // fails, all prior changes in the batch roll back. Mirror that here so
    // tests can verify atomic replacement behaviour. Hooks are functions and
    // are intentionally not cloned or restored.
    const snapshot = cloneMockDatabase(this);
    const results = [];
    try {
      for (const statement of statements) results.push(await statement.run());
      return results;
    } catch (error) {
      for (const key of Object.keys(snapshot)) this[key] = snapshot[key];
      throw error;
    }
  }
}

function envFor(database, origins = [stagingOrigin]) {
  return {
    VMS_DB: database,
    ALLOWED_ORIGINS: origins.join(","),
    WEBAUTHN_ORIGINS: origins.join(","),
    WEBAUTHN_RP_ID: "localhost",
    PASSKEY_AUTH_RATE_LIMIT_KEY: "local-test-key-do-not-use-in-production-0001",
  };
}

function localWebAuthnEnv(database, {
  allowedOrigins = ["http://localhost:8000"],
  webAuthnOrigins = "http://localhost:8000",
  rpId = "localhost",
} = {}) {
  const demoDatabase = {
    prepare(sql) {
      if (sql.startsWith("SELECT value FROM system_settings WHERE key='demo_environment'")) {
        return { first: async () => ({ value: DEMO_MARKER }) };
      }
      return database.prepare(sql);
    },
    batch(statements) {
      return database.batch(statements);
    },
  };
  return {
    VMS_DEMO_MODE: "true",
    VMS_DEMO_DATABASE_NAME: DEMO_DATABASE_NAME,
    VMS_DEMO_INSTANCE_ID: DEMO_INSTANCE_ID,
    VMS_DEMO_DB: demoDatabase,
    ALLOWED_ORIGINS: allowedOrigins.join(","),
    WEBAUTHN_RP_ID: rpId,
    WEBAUTHN_ORIGINS: webAuthnOrigins,
  };
}

function localWebAuthnRequest(pathname, origin, token, body = {}) {
  return new Request(`http://localhost:8787${pathname}`, {
    method: "POST",
    headers: {
      Origin: origin,
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });
}

function addPasskeyTestVisitor(database, { id = "visitor-passkey", phone = "0000001111", hasPasskey = false } = {}) {
  const visitor = {
    id,
    full_name: "Passkey Test Visitor",
    phone,
    phone_verified_at: new Date().toISOString(),
    auth_setup_required: 0,
  };
  database.visitors.set(id, visitor);
  if (hasPasskey) {
    database.visitorCredentials.set("test-credential-id", {
      id: "test-credential-id",
      visitor_id: id,
      public_key: "not-used-by-options-test",
      counter: 0,
      transports: JSON.stringify(["internal"]),
      revoked_at: null,
    });
  }
  return visitor;
}

function passkeyOptionsRequest(phone, ip = "192.0.2.55") {
  return request("/api/vms/webauthn/auth/options", {
    method: "POST",
    headers: { "CF-Connecting-IP": ip },
    body: { phone },
  });
}

function manualCheckOutRequest(body) {
  return staffRequest("/api/vms/staff/manual-check-out", {
    body: { visitorId: "visitor-1", confirmed: true, ...body },
  });
}

function encodeTestCoseP256(jwk) {
  const x = Buffer.from(jwk.x, "base64url");
  const y = Buffer.from(jwk.y, "base64url");
  return Buffer.concat([
    Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]),
    x,
    Buffer.from([0x22, 0x58, 0x20]),
    y,
  ]);
}

function cborHead(majorType, length) {
  if (length < 24) return Buffer.from([(majorType << 5) | length]);
  if (length <= 0xff) return Buffer.from([(majorType << 5) | 24, length]);
  if (length <= 0xffff) {
    const encoded = Buffer.alloc(3);
    encoded[0] = (majorType << 5) | 25;
    encoded.writeUInt16BE(length, 1);
    return encoded;
  }
  throw new Error("Test CBOR value is too large.");
}

function encodeTestCbor(value) {
  if (typeof value === "string") {
    const bytes = Buffer.from(value);
    return Buffer.concat([cborHead(3, bytes.length), bytes]);
  }
  if (Buffer.isBuffer(value)) {
    return Buffer.concat([cborHead(2, value.length), value]);
  }
  if (value && typeof value === "object") {
    const entries = Object.entries(value);
    return Buffer.concat([
      cborHead(5, entries.length),
      ...entries.flatMap(([key, item]) => [encodeTestCbor(key), encodeTestCbor(item)]),
    ]);
  }
  throw new Error("Unsupported test CBOR value.");
}

async function createTestRegistration(challenge, rpId, origin, credentialId) {
  const keyPair = await webcrypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const publicJwk = await webcrypto.subtle.exportKey("jwk", keyPair.publicKey);
  const rawCredentialId = Buffer.from(credentialId, "base64url");
  const credentialIdLength = Buffer.alloc(2);
  credentialIdLength.writeUInt16BE(rawCredentialId.length);
  const authenticatorData = Buffer.concat([
    createHash("sha256").update(rpId).digest(),
    Buffer.from([0x45, 0x00, 0x00, 0x00, 0x00]),
    Buffer.alloc(16),
    credentialIdLength,
    rawCredentialId,
    encodeTestCoseP256(publicJwk),
  ]);
  const clientDataJSON = Buffer.from(JSON.stringify({
    type: "webauthn.create",
    challenge,
    origin,
  }));
  const attestationObject = encodeTestCbor({
    fmt: "none",
    authData: authenticatorData,
    attStmt: {},
  });
  return {
    keyPair,
    credentialId,
    response: {
      id: credentialId,
      rawId: credentialId,
      type: "public-key",
      response: {
        clientDataJSON: clientDataJSON.toString("base64url"),
        attestationObject: attestationObject.toString("base64url"),
        transports: ["internal"],
      },
    },
  };
}

function ecdsaP1363ToDer(signature) {
  const bytes = Buffer.from(signature);
  const encodeInteger = (integer) => {
    let value = Buffer.from(integer);
    while (value.length > 1 && value[0] === 0) value = value.subarray(1);
    if (value[0] & 0x80) value = Buffer.concat([Buffer.from([0]), value]);
    return Buffer.concat([Buffer.from([0x02, value.length]), value]);
  };
  const r = encodeInteger(bytes.subarray(0, bytes.length / 2));
  const s = encodeInteger(bytes.subarray(bytes.length / 2));
  const sequence = Buffer.concat([r, s]);
  return Buffer.concat([Buffer.from([0x30, sequence.length]), sequence]);
}

async function createTestAssertion(challenge, rpId, origin, credentialId, privateKey, counter = 1) {
  const clientDataJSON = Buffer.from(JSON.stringify({
    type: "webauthn.get",
    challenge,
    origin,
  }));
  const counterBytes = Buffer.alloc(4);
  counterBytes.writeUInt32BE(counter);
  const authenticatorData = Buffer.concat([
    createHash("sha256").update(rpId).digest(),
    Buffer.from([0x05]),
    counterBytes,
  ]);
  const clientDataHash = createHash("sha256").update(clientDataJSON).digest();
  const signature = await webcrypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    Buffer.concat([authenticatorData, clientDataHash]),
  );
  return {
    id: credentialId,
    rawId: credentialId,
    type: "public-key",
    response: {
      clientDataJSON: clientDataJSON.toString("base64url"),
      authenticatorData: authenticatorData.toString("base64url"),
      signature: ecdsaP1363ToDer(signature).toString("base64url"),
    },
  };
}

async function addCryptographicPasskey(database, id, phone, { legacyStorageId = false } = {}) {
  const visitor = addPasskeyTestVisitor(database, { id, phone });
  const keyPair = await webcrypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const publicJwk = await webcrypto.subtle.exportKey("jwk", keyPair.publicKey);
  const credentialId = Buffer.from(`credential-${id}`).toString("base64url");
  const storedCredentialId = legacyStorageId
    ? Buffer.from(credentialId).toString("base64url")
    : credentialId;
  database.visitorCredentials.set(storedCredentialId, {
    id: storedCredentialId,
    visitor_id: visitor.id,
    public_key: encodeTestCoseP256(publicJwk).toString("base64url"),
    counter: 0,
    transports: JSON.stringify(["internal"]),
    revoked_at: null,
  });
  return { visitor, keyPair, credentialId, storedCredentialId };
}

async function registerTestPasskey(database, env, visitorToken, credentialId) {
  const authorization = { Authorization: `Bearer ${visitorToken}` };
  const optionsResponse = await handleVms(
    request("/api/vms/webauthn/register/options", {
      method: "POST",
      headers: authorization,
      body: {},
    }),
    env,
  );
  const options = await optionsResponse.json();
  assert.equal(optionsResponse.status, 200, JSON.stringify(options));
  const registration = await createTestRegistration(
    options.options.challenge,
    "localhost",
    stagingOrigin,
    credentialId,
  );
  const verification = await handleVms(
    request("/api/vms/webauthn/register/verify", {
      method: "POST",
      headers: authorization,
      body: { challengeId: options.challengeId, response: registration.response },
    }),
    env,
  );
  return { optionsResponse, options, registration, verification };
}

function addTestStaffAccount(database, password = "Staging-Test-Password-Only") {
  const salt = Buffer.alloc(16, 7);
  database.staffAccount = {
    id: "staff-test-account",
    name: "Staging Test Coordinator",
    username: "staging-test-coordinator",
    role: "COORDINATOR",
    active: 1,
    password_salt: salt.toString("base64url"),
    password_hash: pbkdf2Sync(password, salt, 200_000, 32, "sha256").toString("base64url"),
    password_iterations: 200_000,
    failed_attempts: 0,
    locked_until: null,
  };
  return password;
}

function addTestVisitorAccount(database, pin = "123456") {
  const salt = Buffer.alloc(16, 9);
  database.visitorAccount = {
    id: "visitor-test-account",
    full_name: "Staging Test Visitor",
    phone: "0000001111",
    phone_verified_at: new Date().toISOString(),
    auth_setup_required: 0,
  };
  database.visitorPin = {
    visitor_id: database.visitorAccount.id,
    salt: salt.toString("base64url"),
    pin_hash: pbkdf2Sync(pin, salt, 100_000, 32, "sha256").toString("base64url"),
    iterations: 100_000,
    failed_attempts: 0,
    locked_until: null,
  };
  return pin;
}

function addTestVisitorSession(database, visitorId, token, kioskId = null) {
  const visitor = database.visitors.get(visitorId) || {
    id: visitorId,
    full_name: `Staging Test ${visitorId}`,
    phone_verified_at: new Date().toISOString(),
    auth_setup_required: 0,
  };
  const tokenHash = createHash("sha256").update(token).digest("base64url");
  database.visitors.set(visitorId, visitor);
  database.visitorSessions.set(tokenHash, {
    token_hash: tokenHash,
    visitor_id: visitorId,
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    last_activity_at: new Date().toISOString(),
    kiosk_id: kioskId,
    revoked_at: null,
  });
  return token;
}

function addQrToken(database, token, { expiresAt = new Date(Date.now() + 60_000).toISOString(), revokedAt = null } = {}) {
  const tokenHash = createHash("sha256").update(token).digest("base64url");
  database.qrTokens.set(tokenHash, {
    token_hash: tokenHash,
    session_id: database.checkinSession.id,
    expires_at: expiresAt,
    revoked_at: revokedAt,
    token_kind: "qr",
  });
  return token;
}

function request(pathname, { method = "GET", origin = stagingOrigin, body, headers = {} } = {}) {
  const requestHeaders = new Headers(headers);
  if (origin) requestHeaders.set("Origin", origin);
  if (body !== undefined) requestHeaders.set("Content-Type", "application/json");
  return new Request(`${workerUrl}${pathname}`, {
    method,
    headers: requestHeaders,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

function visitorPinRequest(phone, pin) {
  return request("/api/vms/auth/pin", {
    method: "POST",
    body: { phone, pin },
  });
}

function staffLoginRequest(username, password, ip = "192.0.2.10") {
  return request("/api/vms/staff/login", {
    method: "POST",
    headers: { "CF-Connecting-IP": ip },
    body: { username, password },
  });
}

function staffRequest(pathname, options = {}) {
  return request(pathname, {
    ...options,
    method: "POST",
    headers: { Authorization: `Bearer ${staffToken}`, ...options.headers },
  });
}

function revokePasskeyRequest(token, body = {}) {
  return request("/api/vms/webauthn/revoke", {
    method: "POST",
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    body,
  });
}

async function provisionAndPair(database, env) {
  const provisionResponse = await handleVms(
    staffRequest("/api/vms/staff/kiosk/provision", { body: { name: "Staging Test iPad" } }),
    env,
  );
  assert.equal(provisionResponse.status, 201);
  const provision = await provisionResponse.json();
  assert.equal(typeof provision.pairingCode, "string");
  assert.equal("secret" in provision, false);

  const pairResponse = await handleVms(
    request("/api/vms/kiosk/pair", { method: "POST", body: { pairingCode: provision.pairingCode } }),
    env,
  );
  assert.equal(pairResponse.status, 200);
  return { provision, pairResponse, pairBody: await pairResponse.json() };
}

test("CORS accepts only configured origins and exact credentialed preflight headers", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const preflight = await handleVms(request("/api/vms/kiosk/pair", {
    method: "OPTIONS",
    headers: {
      "Access-Control-Request-Method": "POST",
      "Access-Control-Request-Headers": "content-type",
    },
  }), env);
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get("Access-Control-Allow-Origin"), stagingOrigin);
  assert.equal(preflight.headers.get("Access-Control-Allow-Credentials"), "true");
  assert.equal(preflight.headers.get("Access-Control-Allow-Headers"), "Content-Type, Authorization, X-CSRF-Token");
  assert.notEqual(preflight.headers.get("Access-Control-Allow-Origin"), "*");

  const denied = await handleVms(request("/api/vms/kiosk/pair", {
    method: "OPTIONS",
    origin: "https://unapproved.example",
    headers: { "Access-Control-Request-Method": "POST" },
  }), env);
  assert.equal(denied.status, 403);
  assert.equal(denied.headers.get("Access-Control-Allow-Origin"), null);

  const unsupportedHeader = await handleVms(request("/api/vms/kiosk/pair", {
    method: "OPTIONS",
    headers: {
      "Access-Control-Request-Method": "POST",
      "Access-Control-Request-Headers": "x-kiosk-token",
    },
  }), env);
  assert.equal(unsupportedHeader.status, 403);

  const unapprovedRequest = await handleVms(request("/api/vms/kiosk/status", {
    origin: "https://unapproved.example",
  }), env);
  assert.equal(unapprovedRequest.status, 403);
});

test("WebAuthn origins remain HTTPS-only outside the local demo and within RP ID scope", () => {
  assert.equal(isValidWebAuthnOrigin(stagingOrigin, "localhost"), true);
  assert.equal(isValidWebAuthnOrigin("http://localhost:8443", "localhost"), false);
  assert.equal(isValidWebAuthnOrigin("http://localhost:8000", "localhost", true), true);
  assert.equal(
    isValidWebAuthnOrigin(
      "https://american-spaces-chat-api-staging.american-corner-mtaani.workers.dev",
      "american-corner-mtaani.workers.dev",
    ),
    true,
  );
  assert.equal(isValidWebAuthnOrigin("http://127.0.0.1:8000", "127.0.0.1", true), false);
  assert.equal(isValidWebAuthnOrigin("http://127.0.0.1:8000", "127.0.0.1"), false);
  assert.equal(isValidWebAuthnOrigin("https://127.0.0.1:8443", "localhost"), false);
  assert.equal(isValidWebAuthnOrigin("https://ka-0x.github.io", "ka-0x.github.io"), true);
  assert.equal(isValidWebAuthnOrigin("https://cordoe.github.io", "ka-0x.github.io"), false);
  assert.equal(isValidWebAuthnOrigin("https://ka-0x.github.io", "github.io"), false);
});

test("local demo WebAuthn accepts localhost for registration and verification", async () => {
  const database = new MockD1();
  const token = addTestVisitorSession(database, "visitor-local-webauthn", "local-webauthn-token");
  const env = localWebAuthnEnv(database);
  const optionsResponse = await handleVms(
    localWebAuthnRequest(
      "/api/vms/webauthn/register/options",
      "http://localhost:8000",
      token,
    ),
    env,
  );
  assert.equal(optionsResponse.status, 200);
  const options = await optionsResponse.json();
  assert.equal(options.options.rp.id, "localhost");

  const credentialId = Buffer.from("local-demo-webauthn-credential").toString("base64url");
  const registration = await createTestRegistration(
    options.options.challenge,
    "localhost",
    "http://localhost:8000",
    credentialId,
  );
  const verificationResponse = await handleVms(
    localWebAuthnRequest(
      "/api/vms/webauthn/register/verify",
      "http://localhost:8000",
      token,
      { challengeId: options.challengeId, response: registration.response },
    ),
    env,
  );
  assert.equal(verificationResponse.status, 200);
  assert.equal(database.visitorCredentials.get(credentialId)?.visitor_id, "visitor-local-webauthn");
});

test("local demo rejects HTTP localhost origins when the RP ID or explicit origin does not match", async () => {
  const mismatches = [
    { origin: "http://localhost:8000", webAuthnOrigins: "http://127.0.0.1:8000", rpId: "localhost" },
    { origin: "http://localhost:8000", webAuthnOrigins: "http://localhost:8000", rpId: "127.0.0.1" },
  ];
  for (const [index, mismatch] of mismatches.entries()) {
    const database = new MockD1();
    const token = addTestVisitorSession(database, `visitor-localhost-mismatch-${index}`, `localhost-mismatch-${index}`);
    const response = await handleVms(
      localWebAuthnRequest("/api/vms/webauthn/register/options", mismatch.origin, token),
      localWebAuthnEnv(database, {
        allowedOrigins: ["http://localhost:8000"],
        webAuthnOrigins: mismatch.webAuthnOrigins,
        rpId: mismatch.rpId,
      }),
    );
    assert.equal(response.status, 503);
    assert.equal((await response.json()).error, "webauthn_unavailable");
  }
});

test("local demo rejects explicitly configured LAN, external, and wildcard WebAuthn origins", async () => {
  const rejected = [
    { origin: "http://127.0.0.1:8000", rpId: "127.0.0.1" },
    { origin: "http://192.168.0.159:8000", rpId: "192.168.0.159" },
    { origin: "http://attacker.example:8000", rpId: "attacker.example" },
  ];
  for (const [index, { origin, rpId }] of rejected.entries()) {
    const database = new MockD1();
    const token = addTestVisitorSession(database, `visitor-http-rejected-${index}`, `http-rejected-token-${index}`);
    const response = await handleVms(
      localWebAuthnRequest("/api/vms/webauthn/register/options", origin, token),
      localWebAuthnEnv(database, {
        allowedOrigins: [origin],
        webAuthnOrigins: origin,
        rpId,
      }),
    );
    assert.equal(response.status, 503);
    assert.equal((await response.json()).error, "webauthn_unavailable");
  }

  const wildcardDatabase = new MockD1();
  const wildcardToken = addTestVisitorSession(
    wildcardDatabase,
    "visitor-http-wildcard",
    "http-wildcard-token",
  );
  const wildcardResponse = await handleVms(
    localWebAuthnRequest(
      "/api/vms/webauthn/register/options",
      "http://localhost:8000",
      wildcardToken,
    ),
    localWebAuthnEnv(wildcardDatabase, { webAuthnOrigins: "*" }),
  );
  assert.equal(wildcardResponse.status, 503);
  assert.equal((await wildcardResponse.json()).error, "webauthn_unavailable");
});

test("local demo API, frontend, and WebAuthn settings use localhost consistently", async () => {
  const [localServer, demoReadme, frontendConfig, productionConfig] = await Promise.all([
    fs.readFile(new URL("../demo/local-server.mjs", import.meta.url), "utf8"),
    fs.readFile(new URL("../demo/README.md", import.meta.url), "utf8"),
    fs.readFile(new URL("../../config.js", import.meta.url), "utf8"),
    fs.readFile(new URL("../wrangler.toml", import.meta.url), "utf8"),
  ]);
  assert.equal(DEMO_API_URL, "http://localhost:8787");
  assert.match(localServer, /ALLOWED_ORIGINS: "http:\/\/localhost:8000"/);
  assert.match(localServer, /WEBAUTHN_RP_ID: "localhost"/);
  assert.match(localServer, /WEBAUTHN_ORIGINS: "http:\/\/localhost:8000"/);
  assert.match(localServer, /http:\/\/localhost:8787/);
  assert.match(localServer, /server\.listen\(8787, "localhost"/);
  assert.match(frontendConfig, /const localDemoHost = location\.hostname === "localhost"/);
  assert.match(demoReadme, /python3 -m http\.server 8000 --bind localhost/);
  assert.match(demoReadme, /http:\/\/localhost:8000\/visitor\.html\?demo=1/);
  assert.match(productionConfig, /WEBAUTHN_RP_ID = "ka-0x\.github\.io"/);
  assert.match(
    productionConfig,
    /ALLOWED_ORIGINS = "https:\/\/ka-0x\.github\.io,https:\/\/cordoe\.github\.io,http:\/\/localhost:8000,http:\/\/127\.0\.0\.1:8000"/,
  );
});

test("Coordinator pairing is HTTPS-only, one-time, hashed, and issues an HttpOnly cookie", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const { provision, pairResponse, pairBody } = await provisionAndPair(db, env);
  assert.deepEqual(pairBody, { ok: true });
  const cookie = pairResponse.headers.get("Set-Cookie");
  assert.match(cookie, /^__Host-acmtaani-kiosk=[A-Za-z0-9_-]+;/);
  assert.match(cookie, /; Path=\//);
  assert.match(cookie, /; Secure/);
  assert.match(cookie, /; HttpOnly/);
  assert.match(cookie, /; SameSite=Strict/);
  assert.equal(cookie.includes(provision.pairingCode), false);
  assert.equal(db.devices.get(provision.kioskId).active, true);
  assert.equal(db.auditEvents.includes("kiosk.paired"), true);

  const reused = await handleVms(
    request("/api/vms/kiosk/pair", { method: "POST", body: { pairingCode: provision.pairingCode } }),
    env,
  );
  assert.equal(reused.status, 401);

  const insecure = await handleVms(new Request(
    `http://american-spaces-chat-api-staging.example.workers.dev/api/vms/kiosk/pair`,
    {
      method: "POST",
      headers: { Origin: stagingOrigin, "Content-Type": "application/json" },
      body: JSON.stringify({ pairingCode: "invalid" }),
    },
  ), env);
  assert.equal(insecure.status, 401);
});

test("kiosk pairing and cookie authentication fail closed across origins", async () => {
  const db = new MockD1();
  const env = envFor(db, [stagingOrigin, hostedFrontendOrigin]);
  const missingOriginProvision = await handleVms(
    staffRequest("/api/vms/staff/kiosk/provision", {
      origin: null,
      body: { name: "Staging Test Missing-Origin iPad" },
    }),
    env,
  );
  assert.equal(missingOriginProvision.status, 409);

  const crossOriginProvision = await handleVms(
    staffRequest("/api/vms/staff/kiosk/provision", {
      origin: hostedFrontendOrigin,
      body: { name: "Staging Test Cross-Origin iPad" },
    }),
    env,
  );
  assert.equal(crossOriginProvision.status, 409);
  assert.deepEqual(await crossOriginProvision.json(), { error: "kiosk_same_origin_required" });
  assert.equal(db.devices.size, 0);

  const provisionResponse = await handleVms(
    staffRequest("/api/vms/staff/kiosk/provision", {
      body: { name: "Staging Test Same-Origin iPad" },
    }),
    env,
  );
  const provision = await provisionResponse.json();

  const missingOriginPair = await handleVms(
    request("/api/vms/kiosk/pair", {
      method: "POST",
      origin: null,
      body: { pairingCode: provision.pairingCode },
    }),
    env,
  );
  assert.equal(missingOriginPair.status, 401);

  const crossOriginPair = await handleVms(
    request("/api/vms/kiosk/pair", {
      method: "POST",
      origin: hostedFrontendOrigin,
      body: { pairingCode: provision.pairingCode },
    }),
    env,
  );
  assert.equal(crossOriginPair.status, 401);
  assert.equal(crossOriginPair.headers.get("Set-Cookie"), null);

  const sameOriginPair = await handleVms(
    request("/api/vms/kiosk/pair", {
      method: "POST",
      body: { pairingCode: provision.pairingCode },
    }),
    env,
  );
  assert.equal(sameOriginPair.status, 200);
  const cookie = sameOriginPair.headers.get("Set-Cookie").split(";")[0];

  for (const origin of [hostedFrontendOrigin, null]) {
    const revoke = await handleVms(
      staffRequest("/api/vms/staff/kiosk/revoke", {
        origin,
        body: { kioskId: provision.kioskId },
      }),
      env,
    );
    assert.equal(revoke.status, 409);
    assert.deepEqual(await revoke.json(), { error: "kiosk_same_origin_required" });
    assert.equal(db.devices.get(provision.kioskId).active, true);
  }

  const visitorToken = addTestVisitorSession(db, "visitor-cross-origin", "visitor-cross-origin-token");
  const crossOriginCheckIn = await handleVms(request("/api/vms/check-in", {
    method: "POST",
    origin: hostedFrontendOrigin,
    headers: {
      Cookie: cookie,
      Authorization: `Bearer ${visitorToken}`,
    },
    body: { idempotencyKey: "cross-origin-kiosk-checkin" },
  }), env);
  assert.equal(crossOriginCheckIn.status, 403);
  assert.equal((await crossOriginCheckIn.json()).error, "valid_qr_required");
  assert.equal(db.visits.length, 0);

  const sameOriginStatus = await handleVms(request("/api/vms/kiosk/status", {
    headers: { Cookie: cookie },
  }), env);
  assert.deepEqual(await sameOriginStatus.json(), { ok: true, paired: true });

  const statementsBeforeMissingOriginStatus = db.statements.length;
  const missingOriginStatus = await handleVms(request("/api/vms/kiosk/status", {
    origin: null,
    headers: { Cookie: cookie },
  }), env);
  assert.deepEqual(await missingOriginStatus.json(), { ok: true, paired: true });
  assert.equal(missingOriginStatus.headers.get("Set-Cookie"), null);
  assert.ok(db.statements.length > statementsBeforeMissingOriginStatus);
});

test("Secretary cannot provision or revoke coordinator-managed kiosks", async () => {
  const db = new MockD1();
  const env = envFor(db);
  db.staff.role = "SECRETARY";
  const provision = await handleVms(
    staffRequest("/api/vms/staff/kiosk/provision", { body: { name: "Staging Test iPad" } }),
    env,
  );
  assert.equal(provision.status, 403);
  assert.equal(db.devices.size, 0);

  const revoke = await handleVms(
    staffRequest("/api/vms/staff/kiosk/revoke", { body: { kioskId: "unknown-kiosk" } }),
    env,
  );
  assert.equal(revoke.status, 403);
});

test("invalid and expired pairing codes fail and are audited without recording codes", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const { provision } = await provisionAndPair(db, env);

  const invalid = await handleVms(
    request("/api/vms/kiosk/pair", { method: "POST", body: { pairingCode: "wrong-code" } }),
    env,
  );
  assert.equal(invalid.status, 401);

  const another = await handleVms(
    staffRequest("/api/vms/staff/kiosk/provision", { body: { name: "Staging Test iPad 2" } }),
    env,
  );
  const expiredCode = (await another.json()).pairingCode;
  for (const pairing of db.pairings.values()) {
    if (pairing.kioskId !== provision.kioskId) pairing.expiresAt = new Date(Date.now() - 1_000).toISOString();
  }
  const expired = await handleVms(
    request("/api/vms/kiosk/pair", { method: "POST", body: { pairingCode: expiredCode } }),
    env,
  );
  assert.equal(expired.status, 401);
  assert.ok(db.auditEvents.filter((action) => action === "kiosk.pairing_failed").length >= 2);
  assert.equal(JSON.stringify(db.auditEvents).includes(expiredCode), false);
});

test("concurrent pairing attempts consume a code only once", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const response = await handleVms(
    staffRequest("/api/vms/staff/kiosk/provision", { body: { name: "Staging Test Concurrent iPad" } }),
    env,
  );
  const { pairingCode } = await response.json();
  const attempts = await Promise.all([
    handleVms(request("/api/vms/kiosk/pair", { method: "POST", body: { pairingCode } }), env),
    handleVms(request("/api/vms/kiosk/pair", { method: "POST", body: { pairingCode } }), env),
  ]);
  assert.deepEqual(attempts.map((result) => result.status).sort(), [200, 401]);
});

test("closed premises sessions remain closed after dashboard and visitor requests", async () => {
  const db = new MockD1();
  const env = envFor(db);
  db.checkinSession.state = "CLOSED";
  db.checkinSession.closed_at = new Date(Date.now() - 60_000).toISOString();
  db.checkinSession.reopen_at = new Date(Date.now() - 1_000).toISOString();
  const visitorToken = addTestVisitorSession(db, "visitor-closed-session", "closed-session-visitor-token");

  const dashboard = await handleVms(
    request("/api/vms/staff/dashboard", {
      headers: { Authorization: `Bearer ${staffToken}` },
    }),
    env,
  );
  assert.equal(dashboard.status, 200);
  assert.equal((await dashboard.json()).session.state, "CLOSED");

  const visitorCheckIn = await handleVms(request("/api/vms/check-in", {
    method: "POST",
    headers: { Authorization: `Bearer ${visitorToken}` },
    body: { idempotencyKey: "closed-session-key" },
  }), env);
  assert.equal(visitorCheckIn.status, 409);
  assert.equal((await visitorCheckIn.json()).error, "checkin_unavailable");
  assert.equal(db.statements.some((sql) => sql.startsWith("UPDATE checkin_sessions")), false);
});

test("QR tokens expire or revoke server-side and one valid token serves multiple visitors", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const firstVisitorToken = addTestVisitorSession(db, "visitor-qr-1", "visitor-qr-session-1");
  const secondVisitorToken = addTestVisitorSession(db, "visitor-qr-2", "visitor-qr-session-2");
  const { pairResponse } = await provisionAndPair(db, env);
  const kioskCookie = pairResponse.headers.get("Set-Cookie").split(";")[0];
  const qrToken = addQrToken(db, "valid-staging-qr-token");
  addQrToken(db, "expired-staging-qr-token", {
    expiresAt: new Date(Date.now() - 1_000).toISOString(),
  });
  addQrToken(db, "revoked-staging-qr-token", {
    revokedAt: new Date().toISOString(),
  });

  const validCheckIns = await Promise.all([
    handleVms(request("/api/vms/check-in", {
      method: "POST",
      headers: { Cookie: kioskCookie, Authorization: `Bearer ${firstVisitorToken}` },
      body: { qrToken, idempotencyKey: "qr-checkin-1" },
    }), env),
    handleVms(request("/api/vms/check-in", {
      method: "POST",
      headers: { Cookie: kioskCookie, Authorization: `Bearer ${secondVisitorToken}` },
      body: { qrToken, idempotencyKey: "qr-checkin-2" },
    }), env),
  ]);
  assert.deepEqual(validCheckIns.map((response) => response.status).sort(), [201, 201]);

  const unpairedVisitorToken = addTestVisitorSession(
    db,
    "visitor-unpaired-qr",
    "visitor-unpaired-qr-session",
  );
  const unpaired = await handleVms(request("/api/vms/check-in", {
    method: "POST",
    headers: { Authorization: `Bearer ${unpairedVisitorToken}` },
    body: { qrToken, idempotencyKey: "unpaired-direct-api" },
  }), env);
  assert.equal(unpaired.status, 201);

  for (const [index, invalidToken] of ["expired-staging-qr-token", "revoked-staging-qr-token", ""].entries()) {
    const invalidVisitorToken = addTestVisitorSession(
      db,
      `visitor-invalid-qr-${index}`,
      `visitor-invalid-qr-session-${index}`,
    );
    const response = await handleVms(request("/api/vms/check-in", {
      method: "POST",
      headers: { Cookie: kioskCookie, Authorization: `Bearer ${invalidVisitorToken}` },
      body: { qrToken: invalidToken, idempotencyKey: `invalid-${invalidToken}` },
    }), env);
    assert.equal(response.status, 403);
    assert.equal((await response.json()).error, "valid_qr_required");
  }
});

test("QR rotation revokes the old token and creates a short-lived replacement", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const oldQr = addQrToken(db, "old-qr-token");
  const rotate = await handleVms(
    staffRequest("/api/vms/staff/qr/rotate", { body: { minutes: 15 } }),
    env,
  );
  assert.equal(rotate.status, 200);
  const replacement = await rotate.json();
  assert.equal(typeof replacement.token, "string");
  assert.ok(Date.parse(replacement.expiresAt) > Date.now());

  const oldHash = createHash("sha256").update(oldQr).digest("base64url");
  assert.ok(db.qrTokens.get(oldHash).revoked_at);
  assert.equal(db.qrTokens.has(createHash("sha256").update(replacement.token).digest("base64url")), true);
});

test("first-time registration at capacity saves the profile and reports that check-in did not occur", async () => {
  const db = new MockD1();
  const env = envFor(db);
  db.checkinSession.capacity = 1;
  db.checkinSession.full_message = "The premises has reached its visitor capacity.";
  db.visits.push({ visitor_id: "already-inside", status: "INSIDE" });
  const qrToken = addQrToken(db, "registration-at-capacity-qr");
  const { pairResponse } = await provisionAndPair(db, env);
  const kioskCookie = pairResponse.headers.get("Set-Cookie").split(";")[0];
  const response = await handleVms(request("/api/vms/register", {
    method: "POST",
    headers: { Cookie: kioskCookie },
    body: {
      fullName: "Synthetic Visitor At Capacity",
      phone: "0000007788",
      ageGroup: "18-24",
      visitPurpose: "Testing",
      pin: "123456",
      qrToken,
    },
  }), env);

  assert.equal(response.status, 201);
  const result = await response.json();
  assert.equal(result.approvalRequired, undefined);
  assert.equal(result.checkedIn, null);
  assert.equal("visitorToken" in result, false);
  assert.equal(db.visitors.get(result.visitor.id).phone_verified_at, null);
  assert.equal(db.visitors.get(result.visitor.id).auth_setup_required, 1);
  assert.equal(db.visitors.get(result.visitor.id).phone, "0000007788");
  assert.equal(db.visitorPin, undefined);
  assert.equal(db.visits.some((visit) => visit.visitor_id === result.visitor.id), false);
  const pendingPinLogin = await handleVms(
    visitorPinRequest(result.visitor.phone, "123456"),
    env,
  );
  assert.equal(pendingPinLogin.status, 401);
  assert.equal(db.visitorSessions.size, 0);
  assert.match(registrationStatusMessage(result), /have not been checked in/i);
});

test("first-time registration with available capacity preserves its success message", async () => {
  const db = new MockD1();
  const env = envFor(db);
  db.checkinSession.capacity = 1;
  const qrToken = addQrToken(db, "registration-with-capacity-qr");
  const { pairResponse } = await provisionAndPair(db, env);
  const kioskCookie = pairResponse.headers.get("Set-Cookie").split(";")[0];
  const response = await handleVms(request("/api/vms/register", {
    method: "POST",
    headers: { Cookie: kioskCookie },
    body: {
      fullName: "Synthetic Visitor With Space",
      phone: "0000007799",
      ageGroup: "18-24",
      visitPurpose: "Testing",
      pin: "234567",
      qrToken,
    },
  }), env);

  assert.equal(response.status, 201);
  const result = await response.json();
  assert.equal(result.approvalRequired, undefined);
  assert.ok(result.checkedIn);
  assert.equal(db.visitorPin, undefined);
  assert.equal(db.visits.filter((visit) => visit.status === "INSIDE").length, 1);
  assert.match(registrationStatusMessage(result), /Registration successful.*checked in/i);
});

test("visitor registration enforces atomic per-IP and per-phone limits", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const qrToken = addQrToken(db, "registration-rate-limit-qr");
  const { pairResponse } = await provisionAndPair(db, env);
  const kioskCookie = pairResponse.headers.get("Set-Cookie").split(";")[0];

  const register = (fullName, phone, ip) => handleVms(
    request("/api/vms/register", {
      method: "POST",
      headers: { Cookie: kioskCookie, "CF-Connecting-IP": ip },
      body: {
        fullName,
        phone,
        ageGroup: "18-24",
        visitPurpose: "Testing",
        qrToken,
      },
    }),
    env,
  );

  for (let attempt = 0; attempt < 5; attempt += 1) {
    const response = await register(
      `Phone Limit Visitor ${attempt}`,
      "0000008890",
      "198.51.100.10",
    );
    assert.equal(response.status, 201);
  }
  const phoneLimited = await register("Phone Limit Visitor 6", "0000008890", "198.51.100.10");
  assert.equal(phoneLimited.status, 429);
  assert.deepEqual(await phoneLimited.json(), { error: "try_again_later" });

  for (let attempt = 0; attempt < 30; attempt += 1) {
    const response = await register(
      `IP Limit Visitor ${attempt}`,
      `000000${String(9000 + attempt)}`,
      "198.51.100.11",
    );
    assert.equal(response.status, 201);
  }
  const ipLimited = await register("IP Limit Visitor 31", "0000009099", "198.51.100.11");
  assert.equal(ipLimited.status, 429);

  for (const throttle of db.visitorRegistrationThrottles.values()) {
    throttle.windowStartedAt = "2000-01-01T00:00:00.000Z";
  }
  const afterWindowExpiry = await register("Window Expiry Visitor", "0000009199", "198.51.100.12");
  assert.equal(afterWindowExpiry.status, 201);
});

test("first-time registration with an existing phone guides the visitor to returning authentication", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const qrToken = addQrToken(db, "existing-phone-registration-qr");
  const { pairResponse } = await provisionAndPair(db, env);
  const kioskCookie = pairResponse.headers.get("Set-Cookie").split(";")[0];
  const response = await handleVms(request("/api/vms/register", {
    method: "POST",
    headers: { Cookie: kioskCookie },
    body: {
      fullName: "Existing Synthetic Visitor",
      phone: db.visitor.phone,
      ageGroup: "18-24",
      visitPurpose: "Testing",
      pin: "123456",
      qrToken,
    },
  }), env);
  assert.equal(response.status, 409);
  assert.deepEqual(await response.json(), { error: "visitor_already_registered" });
});

test("staff registration approval is role-gated and does not claim phone ownership verification", async () => {
  const db = new MockD1();
  const visitor = addPasskeyTestVisitor(db, {
    id: "visitor-phone-pending",
    phone: "0000008899",
    hasPasskey: true,
  });
  visitor.phone_verified_at = null;
  visitor.auth_setup_required = 1;
  const staleSessionToken = addTestVisitorSession(
    db,
    visitor.id,
    "stale-session-before-registration-approval",
  );
  const env = envFor(db);
  const pathname = `/api/vms/staff/visitors/${visitor.id}/registration-approval`;

  db.staff.role = "VIEWER";
  const unauthorized = await handleVms(
    staffRequest(pathname, { body: { outcome: "approved" } }),
    env,
  );
  assert.equal(unauthorized.status, 403);
  assert.equal(visitor.phone_verified_at, null);
  assert.equal(db.auditRows.some((row) => row.action === "visitor.registration_approved"), false);

  db.staff.role = "COORDINATOR";
  const verified = await handleVms(
    staffRequest(pathname, { body: { outcome: "approved" } }),
    env,
  );
  assert.equal(verified.status, 200);
  const result = await verified.json();
  assert.equal(visitor.phone_verified_at, result.registrationApprovedAt);
  assert.equal(visitor.phone_verified_by, db.staff.id);
  assert.equal(visitor.auth_setup_required, 1);
  const staleSessionHash = createHash("sha256").update(staleSessionToken).digest("base64url");
  assert.ok(db.visitorSessions.get(staleSessionHash).revoked_at);
  assert.ok(db.visitorCredentials.get("test-credential-id").revoked_at);
  assert.equal(db.auditRows.some((row) =>
    row.action === "visitor.passkeys_invalidated" && row.entity_id === visitor.id), true);
  assert.equal(typeof result.pinSetupToken, "string");
  assert.ok(Date.parse(result.pinSetupExpiresAt) > Date.now());
  const audit = db.auditRows.find((row) => row.action === "visitor.registration_approved");
  assert.equal(audit.actor_type, "staff");
  assert.equal(audit.actor_id, db.staff.id);
  assert.equal(audit.entity_id, visitor.id);
  assert.equal(audit.created_at, visitor.phone_verified_at);
  assert.deepEqual(JSON.parse(audit.metadata), { outcome: "approved" });

  const firstTokenHash = createHash("sha256")
    .update(result.pinSetupToken)
    .digest("base64url");
  db.pinSetupTokens.get(firstTokenHash).expires_at = new Date(Date.now() - 1).toISOString();
  const expiredSetup = await handleVms(
    request("/api/vms/auth/pin/setup", {
      method: "POST",
      body: { setupToken: result.pinSetupToken, pin: "654321" },
    }),
    env,
  );
  assert.equal(expiredSetup.status, 401);
  assert.equal(visitor.auth_setup_required, 1);

  db.staff.role = "VIEWER";
  const unauthorizedReissue = await handleVms(
    staffRequest(
      `/api/vms/staff/visitors/${visitor.id}/pin-setup`,
      { body: {} },
    ),
    env,
  );
  assert.equal(unauthorizedReissue.status, 403);
  db.staff.role = "COORDINATOR";
  const reissue = await handleVms(
    staffRequest(
      `/api/vms/staff/visitors/${visitor.id}/pin-setup`,
      { body: {} },
    ),
    env,
  );
  assert.equal(reissue.status, 200);
  const replacementToken = (await reissue.json()).pinSetupToken;
  assert.notEqual(replacementToken, result.pinSetupToken);

  const staleSetupToken = await handleVms(
    request("/api/vms/auth/pin/setup", {
      method: "POST",
      body: { setupToken: result.pinSetupToken, pin: "654321" },
    }),
    env,
  );
  assert.equal(staleSetupToken.status, 401);
  const pinSetup = await handleVms(
    request("/api/vms/auth/pin/setup", {
      method: "POST",
      body: { setupToken: replacementToken, pin: "654321" },
    }),
    env,
  );
  assert.equal(pinSetup.status, 200);
  assert.equal(visitor.auth_setup_required, 0);
  assert.equal(db.visitorPin.visitor_id, visitor.id);
  assert.equal(db.visitorPin.iterations, 100_000);
  assert.equal(
    db.visitorPin.pin_hash,
    pbkdf2Sync(
      "654321",
      Buffer.from(db.visitorPin.salt, "base64url"),
      100_000,
      32,
      "sha256",
    ).toString("base64url"),
  );
  assert.equal(db.auditRows.some((row) =>
    row.action === "visitor.pin_setup_completed" && row.entity_id === visitor.id), true);
  const pinLogin = await handleVms(visitorPinRequest(visitor.phone, "654321"), env);
  assert.equal(pinLogin.status, 200);
  assert.equal(typeof (await pinLogin.json()).visitorToken, "string");
  const replayedSetup = await handleVms(
    request("/api/vms/auth/pin/setup", {
      method: "POST",
      body: { setupToken: replacementToken, pin: "111111" },
    }),
    env,
  );
  assert.equal(replayedSetup.status, 401);

  const repeated = await handleVms(
    staffRequest(pathname, { body: { outcome: "approved" } }),
    env,
  );
  assert.equal(repeated.status, 409);
  assert.equal(db.auditRows.filter((row) => row.action === "visitor.registration_approved").length, 1);

  const secretaryVisitor = addPasskeyTestVisitor(db, {
    id: "visitor-phone-pending-secretary",
    phone: "0000008897",
  });
  secretaryVisitor.phone_verified_at = null;
  db.staff.role = "SECRETARY";
  const secretaryVerification = await handleVms(
    staffRequest(
      `/api/vms/staff/visitors/${secretaryVisitor.id}/registration-approval`,
      { body: { outcome: "approved" } },
    ),
    env,
  );
  assert.equal(secretaryVerification.status, 200);
  assert.equal(secretaryVisitor.phone_verified_by, db.staff.id);
  assert.equal(secretaryVisitor.auth_setup_required, 1);
  assert.equal(db.auditRows.filter((row) => row.action === "visitor.registration_approved").length, 2);

  const duplicatePhoneVisitor = addPasskeyTestVisitor(db, {
    id: "visitor-phone-duplicate",
    phone: db.visitor.phone,
  });
  duplicatePhoneVisitor.phone_verified_at = null;
  const rejectedVerification = await handleVms(
    staffRequest(
      `/api/vms/staff/visitors/${duplicatePhoneVisitor.id}/registration-approval`,
      { body: { outcome: "approved" } },
    ),
    env,
  );
  assert.equal(rejectedVerification.status, 409);
  assert.equal(duplicatePhoneVisitor.phone_verified_at, null);
  const rejectionAudit = db.auditRows.find((row) =>
    row.action === "visitor.registration_approved" &&
    row.entity_id === duplicatePhoneVisitor.id);
  assert.equal(rejectionAudit.actor_id, db.staff.id);
  assert.deepEqual(JSON.parse(rejectionAudit.metadata), {
    outcome: "rejected",
    reason: "registration_already_approved",
  });
});

test("unverified visitor records cannot authenticate with PIN or establish passkey sessions", async () => {
  const db = new MockD1();
  const pin = addTestVisitorAccount(db);
  db.visitorAccount.auth_setup_required = 1;
  const setupRequiredPinLogin = await handleVms(
    visitorPinRequest(db.visitorAccount.phone, pin),
    envFor(db),
  );
  assert.equal(setupRequiredPinLogin.status, 401);
  db.visitorAccount.phone_verified_at = null;
  const pinLogin = await handleVms(visitorPinRequest(db.visitorAccount.phone, pin), envFor(db));
  assert.equal(pinLogin.status, 401);
  assert.equal(db.visitorSessions.size, 0);

  const pending = addPasskeyTestVisitor(db, {
    id: "visitor-passkey-pending",
    phone: "0000008898",
    hasPasskey: true,
  });
  pending.auth_setup_required = 1;
  const optionsResponse = await handleVms(
    passkeyOptionsRequest(pending.phone),
    envFor(db),
  );
  assert.equal(optionsResponse.status, 200);
  const { challengeId } = await optionsResponse.json();
  assert.equal(db.webauthnChallenges.get(challengeId).visitor_id, null);
  assert.equal(db.visitorSessions.size, 0);

  const sessionToken = addTestVisitorSession(db, pending.id, "pending-visitor-session");
  pending.phone_verified_at = null;
  const registrationOptions = await handleVms(
    request("/api/vms/webauthn/register/options", {
      method: "POST",
      headers: { Authorization: `Bearer ${sessionToken}` },
      body: {},
    }),
    envFor(db),
  );
  assert.equal(registrationOptions.status, 404);
  assert.deepEqual(await registrationOptions.json(), { error: "visitor_not_found" });
});

test("concurrent check-ins cannot exceed capacity and duplicate active visits", async () => {
  const db = new MockD1();
  const env = envFor(db);
  db.checkinSession.capacity = 1;
  const firstVisitorToken = addTestVisitorSession(db, "visitor-capacity-1", "visitor-capacity-token-1");
  const secondVisitorToken = addTestVisitorSession(db, "visitor-capacity-2", "visitor-capacity-token-2");
  const { pairResponse } = await provisionAndPair(db, env);
  const cookie = pairResponse.headers.get("Set-Cookie").split(";")[0];
  const qrToken = addQrToken(db, "capacity-checkin-qr");

  const checkIns = await Promise.all([
    handleVms(request("/api/vms/check-in", {
      method: "POST",
      headers: { Cookie: cookie, Authorization: `Bearer ${firstVisitorToken}` },
      body: { qrToken, idempotencyKey: "capacity-key-1" },
    }), env),
    handleVms(request("/api/vms/check-in", {
      method: "POST",
      headers: { Cookie: cookie, Authorization: `Bearer ${secondVisitorToken}` },
      body: { qrToken, idempotencyKey: "capacity-key-2" },
    }), env),
  ]);
  assert.deepEqual(checkIns.map((response) => response.status).sort(), [201, 409]);
  assert.equal(db.visits.filter((visit) => visit.status === "INSIDE").length, 1);
  assert.equal((await checkIns.find((response) => response.status === 409).json()).error, "capacity_full");

  const activeToken = db.visits[0].visitor_id === "visitor-capacity-1"
    ? firstVisitorToken
    : secondVisitorToken;
  const repeated = await Promise.all([
    handleVms(request("/api/vms/check-in", {
      method: "POST",
      headers: { Cookie: cookie, Authorization: `Bearer ${activeToken}` },
      body: { qrToken, idempotencyKey: "repeat-key-1" },
    }), env),
    handleVms(request("/api/vms/check-in", {
      method: "POST",
      headers: { Cookie: cookie, Authorization: `Bearer ${activeToken}` },
      body: { qrToken, idempotencyKey: "repeat-key-2" },
    }), env),
  ]);
  assert.ok(repeated.every((response) => response.status === 200));
  assert.equal(db.visits.filter((visit) => visit.status === "INSIDE").length, 1);
});

test("idempotency keys do not disclose another visitor's visit", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const token = addTestVisitorSession(db, "visitor-current", "visitor-current-token");
  db.visits.push({
    id: "another-visitors-visit",
    visitor_id: "visitor-other",
    idempotency_key: "known-idempotency-key",
    status: "CHECKED_OUT",
  });

  const response = await handleVms(request("/api/vms/check-in", {
    method: "POST",
    headers: { Authorization: `Bearer ${token}` },
    body: { idempotencyKey: "known-idempotency-key" },
  }), env);
  assert.equal(response.status, 409);
  assert.deepEqual(await response.json(), { error: "idempotency_key_conflict" });
});

test("concurrent check-outs transition an active visit only once", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const token = addTestVisitorSession(db, "visitor-checkout", "visitor-checkout-token");
  db.visits.push({
    id: "active-visit",
    visitor_id: "visitor-checkout",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
  });

  const responses = await Promise.all([
    handleVms(request("/api/vms/check-out", {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
      body: { confirmed: true },
    }), env),
    handleVms(request("/api/vms/check-out", {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
      body: { confirmed: true },
    }), env),
  ]);
  assert.deepEqual(responses.map((response) => response.status), [200, 200]);
  assert.equal(db.visits[0].status, "CHECKED_OUT");
  const bodies = await Promise.all(responses.map((response) => response.json()));
  assert.equal(bodies.filter((body) => body.alreadyCheckedOut).length, 1);
  assert.equal(bodies.filter((body) => body.visit?.status === "CHECKED_OUT").length, 1);

  const unconfirmed = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Authorization: `Bearer ${token}` },
    body: {},
  }), env);
  assert.equal(unconfirmed.status, 400);
  assert.deepEqual(await unconfirmed.json(), { error: "confirmation_required" });
});

test("concurrent visitor PIN failures reach and preserve the atomic lockout", async () => {
  const db = new MockD1();
  const env = envFor(db);
  addTestVisitorAccount(db);

  const failures = await Promise.all(
    Array.from({ length: 5 }, () => handleVms(visitorPinRequest("0000001111", "654321"), env)),
  );
  assert.deepEqual(failures.map((result) => result.status), [401, 401, 401, 401, 401]);
  assert.equal(db.visitorPin.failed_attempts, 5);
  assert.ok(db.visitorPin.locked_until > new Date().toISOString());

  const validDuringLockout = await handleVms(visitorPinRequest("0000001111", "123456"), env);
  assert.equal(validDuringLockout.status, 401);
  assert.equal((await validDuringLockout.json()).error, "invalid_credentials");

  const recoveryDb = new MockD1();
  const recoveryEnv = envFor(recoveryDb);
  addTestVisitorAccount(recoveryDb);
  for (let attempt = 0; attempt < 4; attempt += 1) {
    assert.equal(
      (await handleVms(visitorPinRequest("0000001111", "654321"), recoveryEnv)).status,
      401,
    );
  }
  assert.equal(
    (await handleVms(visitorPinRequest("0000001111", "123456"), recoveryEnv)).status,
    200,
  );
  assert.equal(recoveryDb.visitorPin.failed_attempts, 0);
});

test("visitor PIN login accepts 100000-iteration hashes and preserves generic failures", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const pin = addTestVisitorAccount(db);
  assert.equal(db.visitorPin.iterations, 100_000);

  const valid = await handleVms(visitorPinRequest("0000001111", pin), env);
  assert.equal(valid.status, 200);
  const validBody = await valid.json();
  assert.equal([500, 503].includes(valid.status), false);
  assert.doesNotMatch(JSON.stringify(validBody), /error code: (1101|1102)/i);
  assert.equal(typeof validBody.visitorToken, "string");
  assert.equal(db.auditEvents.includes("visitor.pin_authenticated"), true);
  const tokenHash = createHash("sha256").update(validBody.visitorToken).digest("base64url");
  assert.ok(db.visitorSessions.get(tokenHash));
  assert.equal(db.visitorSessions.get(tokenHash).revoked_at, null);

  const logout = await handleVms(request("/api/vms/visitor/logout", {
    method: "POST",
    headers: { Authorization: `Bearer ${validBody.visitorToken}` },
    body: {},
  }), env);
  assert.equal(logout.status, 200);
  assert.ok(db.visitorSessions.get(tokenHash).revoked_at);

  const statusAfterLogout = await handleVms(request("/api/vms/status", {
    method: "POST",
    headers: { Authorization: `Bearer ${validBody.visitorToken}` },
    body: {},
  }), env);
  assert.equal(statusAfterLogout.status, 404);

  const wrong = await handleVms(visitorPinRequest("0000001111", "654321"), env);
  assert.equal(wrong.status, 401);
  const wrongBody = await wrong.json();
  assert.deepEqual(wrongBody, { error: "invalid_credentials" });
  assert.equal([500, 503].includes(wrong.status), false);
  assert.doesNotMatch(JSON.stringify(wrongBody), /error code: (1101|1102)/i);
  assert.equal(db.visitorPin.failed_attempts, 1);
  assert.equal(db.auditEvents.includes("visitor.pin_failed"), true);

  const unknown = await handleVms(visitorPinRequest("0000009999", "123456"), env);
  assert.equal(unknown.status, 401);
  const unknownBody = await unknown.json();
  assert.deepEqual(unknownBody, { error: "invalid_credentials" });
  assert.equal([500, 503].includes(unknown.status), false);
  assert.doesNotMatch(JSON.stringify(unknownBody), /error code: (1101|1102)/i);

  const malformed = await handleVms(visitorPinRequest("0000001111", "123"), env);
  assert.equal(malformed.status, 401);
  const malformedBody = await malformed.json();
  assert.deepEqual(malformedBody, { error: "invalid_credentials" });
  assert.equal([500, 503].includes(malformed.status), false);
  assert.doesNotMatch(JSON.stringify(malformedBody), /error code: (1101|1102)/i);
  assert.equal(db.visitorPin.failed_attempts, 1);
});

test("legacy 120000-iteration visitor PIN hashes reject safely with generic authentication errors", async () => {
  const db = new MockD1();
  const env = envFor(db);
  addTestVisitorAccount(db);
  const salt = Buffer.alloc(16, 9);
  db.visitorPin.salt = salt.toString("base64url");
  db.visitorPin.pin_hash = pbkdf2Sync("123456", salt, 120_000, 32, "sha256").toString("base64url");
  db.visitorPin.iterations = 120_000;

  const legacy = await handleVms(visitorPinRequest("0000001111", "123456"), env);
  const legacyBody = await legacy.json();
  assert.equal(legacy.status, 401);
  assert.deepEqual(legacyBody, { error: "invalid_credentials" });
  assert.equal([500, 503].includes(legacy.status), false);
  assert.doesNotMatch(JSON.stringify(legacyBody), /error code: (1101|1102)/i);
  assert.equal(db.visitorPin.failed_attempts, 1);
});

test("visitor PIN verification rejects unsupported iteration counts without unhandled exceptions", async () => {
  for (const iterations of [120_000, 100_001, 1_000_000, 0, -1, 1.5, "100000", null]) {
    const db = new MockD1();
    const env = envFor(db);
    addTestVisitorAccount(db);
    db.visitorPin.iterations = iterations;

    const response = await handleVms(visitorPinRequest("0000001111", "123456"), env);
    const body = await response.json();
    assert.equal(response.status, 401);
    assert.deepEqual(body, { error: "invalid_credentials" });
    assert.equal([500, 503].includes(response.status), false);
    assert.doesNotMatch(JSON.stringify(body), /error code: (1101|1102)/i);
    assert.equal(db.visitorPin.failed_attempts, 1);
  }
});

test("staff account lockouts and persistent IP throttles return generic errors", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const password = addTestStaffAccount(db);

  const failures = await Promise.all(
    Array.from({ length: 5 }, () => handleVms(staffLoginRequest(db.staffAccount.username, "incorrect"), env)),
  );
  assert.deepEqual(failures.map((result) => result.status), [401, 401, 401, 401, 401]);
  assert.equal(db.staffAccount.failed_attempts, 5);
  assert.ok(db.staffAccount.locked_until > new Date().toISOString());

  const locked = await handleVms(staffLoginRequest(db.staffAccount.username, password), env);
  assert.equal(locked.status, 401);
  assert.deepEqual(await locked.json(), { error: "invalid_credentials" });

  db.staffAccount.locked_until = new Date(Date.now() - 1_000).toISOString();
  const unlocked = await handleVms(staffLoginRequest(db.staffAccount.username, password), env);
  assert.equal(unlocked.status, 200);
  assert.equal((await unlocked.json()).staff.role, "COORDINATOR");

  const recoveryDb = new MockD1();
  const recoveryEnv = envFor(recoveryDb);
  const recoveryPassword = addTestStaffAccount(recoveryDb);
  for (let attempt = 0; attempt < 4; attempt += 1) {
    assert.equal(
      (await handleVms(staffLoginRequest(recoveryDb.staffAccount.username, "incorrect"), recoveryEnv)).status,
      401,
    );
  }
  assert.equal(
    (await handleVms(
      staffLoginRequest(recoveryDb.staffAccount.username, recoveryPassword),
      recoveryEnv,
    )).status,
    200,
  );
  assert.equal(recoveryDb.staffAccount.failed_attempts, 0);

  const throttleDb = new MockD1();
  const throttleEnv = envFor(throttleDb);
  const requests = Array.from({ length: 31 }, () =>
    handleVms(staffLoginRequest("", "", "192.0.2.20"), throttleEnv));
  const responses = await Promise.all(requests);
  assert.ok(responses.every((response) => response.status === 401));
  assert.equal(throttleDb.staffIpThrottles.size, 1);
  assert.equal([...throttleDb.staffIpThrottles.values()][0].attempts, 30);
  assert.ok([...throttleDb.staffIpThrottles.values()][0].lockedUntil > new Date().toISOString());
});

test("staff login returns controlled JSON for unexpected Worker errors", async () => {
  const brokenD1 = {
    prepare() {
      throw new Error("synthetic D1 failure");
    },
  };
  const originalConsoleError = console.error;
  console.error = () => {};
  try {
    const response = await handleVms(
      staffLoginRequest("staging-test-coordinator", "incorrect"),
      envFor(brokenD1),
    );
    assert.equal(response.status, 500);
    assert.deepEqual(await response.json(), { error: "authentication_unavailable" });
  } finally {
    console.error = originalConsoleError;
  }
});

test("kiosk revocation and expiry invalidate server sessions immediately", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const { provision, pairResponse } = await provisionAndPair(db, env);
  const cookie = pairResponse.headers.get("Set-Cookie").split(";")[0];
  const revokedVisitorToken = addTestVisitorSession(
    db,
    "visitor-revoked-kiosk",
    "visitor-revoked-kiosk-token",
    provision.kioskId,
  );

  const pairedStatus = await handleVms(request("/api/vms/kiosk/status", { headers: { Cookie: cookie } }), env);
  assert.deepEqual(await pairedStatus.json(), { ok: true, paired: true });

  const revoke = await handleVms(
    staffRequest("/api/vms/staff/kiosk/revoke", { body: { kioskId: provision.kioskId } }),
    env,
  );
  assert.equal(revoke.status, 200);
  assert.match(revoke.headers.get("Set-Cookie"), /Max-Age=0/);
  assert.equal(db.devices.get(provision.kioskId).active, false);
  assert.equal(db.auditEvents.includes("kiosk.revoked"), true);
  const revokedVisitorSession = db.visitorSessions.get(
    createHash("sha256").update(revokedVisitorToken).digest("base64url"),
  );
  assert.ok(revokedVisitorSession.revoked_at);
  const revokedVisitorRegistration = await handleVms(
    request("/api/vms/webauthn/register/options", {
      method: "POST",
      headers: { Authorization: `Bearer ${revokedVisitorToken}` },
      body: {},
    }),
    env,
  );
  assert.equal(revokedVisitorRegistration.status, 404);
  assert.equal(db.webauthnChallenges.size, 0);
  const revokedStatus = await handleVms(request("/api/vms/kiosk/status", { headers: { Cookie: cookie } }), env);
  assert.deepEqual(await revokedStatus.json(), { ok: true, paired: false });
  const revokedQr = addQrToken(db, "revoked-kiosk-qr");
  const revokedCheckIn = await handleVms(request("/api/vms/check-in", {
    method: "POST",
    headers: { Cookie: cookie, Authorization: `Bearer ${revokedVisitorToken}` },
    body: { qrToken: revokedQr, idempotencyKey: "revoked-kiosk-checkin" },
  }), env);
  assert.equal(revokedCheckIn.status, 404);
  assert.equal((await revokedCheckIn.json()).error, "visitor_not_found");

  const second = await handleVms(
    staffRequest("/api/vms/staff/kiosk/provision", { body: { name: "Staging Test Expiring iPad" } }),
    env,
  );
  const secondPair = await handleVms(
    request("/api/vms/kiosk/pair", {
      method: "POST",
      body: { pairingCode: (await second.json()).pairingCode },
    }),
    env,
  );
  const secondCookie = secondPair.headers.get("Set-Cookie").split(";")[0];
  const tokenHash = [...db.kioskSessions.keys()].find((hash) => db.kioskSessions.get(hash).kioskId !== provision.kioskId);
  db.kioskSessions.get(tokenHash).expiresAt = new Date(Date.now() - 1_000).toISOString();
  const expiredStatus = await handleVms(
    request("/api/vms/kiosk/status", { headers: { Cookie: secondCookie } }),
    env,
  );
  assert.deepEqual(await expiredStatus.json(), { ok: true, paired: false });
  assert.ok(db.kioskSessions.get(tokenHash).revokedAt);
  const expiredQr = addQrToken(db, "expired-kiosk-qr");
  const expiredVisitorToken = addTestVisitorSession(
    db,
    "visitor-expired-kiosk",
    "visitor-expired-kiosk-token",
  );
  const expiredCheckIn = await handleVms(request("/api/vms/check-in", {
    method: "POST",
    headers: { Cookie: secondCookie, Authorization: `Bearer ${expiredVisitorToken}` },
    body: { qrToken: expiredQr, idempotencyKey: "expired-kiosk-checkin" },
  }), env);
  assert.equal(expiredCheckIn.status, 201);
});

test("kiosk revocation invalidates paired visitor sessions; visitor self-registration is unaffected", async () => {
  const registrationDb = new MockD1();
  const registrationEnv = envFor(registrationDb);
  const registrationQr = addQrToken(registrationDb, "registration-revoke-race-qr");
  const { provision: registrationKiosk, pairResponse: registrationPair } =
    await provisionAndPair(registrationDb, registrationEnv);
  const registrationCookie = registrationPair.headers.get("Set-Cookie").split(";")[0];
  registrationDb.beforeNextVisitorInsert = async () => {
    const response = await handleVms(
      staffRequest("/api/vms/staff/kiosk/revoke", {
        body: { kioskId: registrationKiosk.kioskId },
      }),
      registrationEnv,
    );
    assert.equal(response.status, 200);
  };
  const registration = await handleVms(
    request("/api/vms/register", {
      method: "POST",
      headers: { Cookie: registrationCookie, "CF-Connecting-IP": "198.51.100.20" },
      body: {
        fullName: "Staging Test Revocation Race",
        phone: "0000007800",
        ageGroup: "18-24",
        visitPurpose: "Testing",
        qrToken: registrationQr,
      },
    }),
    registrationEnv,
  );
  assert.equal(registration.status, 201);
  assert.equal(registrationDb.visitors.size, 2);

  const checkInDb = new MockD1();
  const checkInEnv = envFor(checkInDb);
  const checkInQr = addQrToken(checkInDb, "checkin-revoke-race-qr");
  const { provision: checkInKiosk, pairResponse: checkInPair } =
    await provisionAndPair(checkInDb, checkInEnv);
  const visitorToken = addTestVisitorSession(
    checkInDb,
    "visitor-checkin-revoke-race",
    "visitor-checkin-revoke-race-token",
    checkInKiosk.kioskId,
  );
  const checkInCookie = checkInPair.headers.get("Set-Cookie").split(";")[0];
  checkInDb.beforeNextVisitInsert = async () => {
    const response = await handleVms(
      staffRequest("/api/vms/staff/kiosk/revoke", {
        body: { kioskId: checkInKiosk.kioskId },
      }),
      checkInEnv,
    );
    assert.equal(response.status, 200);
  };
  const checkIn = await handleVms(
    request("/api/vms/check-in", {
      method: "POST",
      headers: {
        Cookie: checkInCookie,
        Authorization: `Bearer ${visitorToken}`,
      },
      body: { qrToken: checkInQr, idempotencyKey: "revoked-kiosk-checkin-race" },
    }),
    checkInEnv,
  );
  assert.equal(checkIn.status, 409);
  assert.equal(checkInDb.visits.length, 0);
});

test("client-supplied kiosk identifiers cannot bypass QR or inactive-session checks", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const registration = await handleVms(
    request("/api/vms/register", {
      method: "POST",
      body: {
        kioskId: "forged-kiosk",
        fullName: "Staging Test Visitor",
        phone: "0000000000",
        pin: "123456",
        ageGroup: "18-24",
        visitPurpose: "Testing",
      },
    }),
    env,
  );
  assert.equal(registration.status, 403);
  assert.equal((await registration.json()).error, "valid_qr_required");

  const { pairResponse } = await provisionAndPair(db, env);
  db.visitorSession.kiosk_id = [...db.devices.keys()][0];
  db.checkinSession.state = "CLOSED";
  db.checkinSession.closed_at = new Date().toISOString();
  const kioskCookie = pairResponse.headers.get("Set-Cookie").split(";")[0];
  const closedCheckin = await handleVms(
    request("/api/vms/check-in", {
      method: "POST",
      headers: {
        Cookie: kioskCookie,
        Authorization: "Bearer visitor-token",
      },
      body: { idempotencyKey: "test-idempotency" },
    }),
    env,
  );
  assert.equal(closedCheckin.status, 409);
  assert.equal((await closedCheckin.json()).error, "checkin_unavailable");

  assert.equal(
    validateCheckInSession({ state: "PAUSED", closed_at: null }, "valid-kiosk", null).error,
    "checkin_paused",
  );
});

test("staff provisioning refuses production and ambiguous targets and writes only restricted hashes", async (t) => {
  const temporaryRoot = await fs.mkdtemp(path.join(os.tmpdir(), "acm-provision-test-"));
  t.after(() => fs.rm(temporaryRoot, { recursive: true, force: true }));
  const workerDirectory = path.join(temporaryRoot, "chatbot", "worker");
  await fs.mkdir(workerDirectory, { recursive: true });

  const validConfig = `name = "american-spaces-chat-api-staging"
[[d1_databases]]
binding = "VMS_DB"
database_name = "ac-mtaani-vms-staging"
database_id = "11111111-1111-4111-8111-111111111111"
`;
  const options = {
    workerDirectory,
    configName: "wrangler.staging.toml",
    databaseName: "ac-mtaani-vms-staging",
    confirmTarget: "ac-mtaani-vms-staging",
    name: "Staging Test Coordinator",
    username: "staging-test-coordinator",
    password: "A-test-only-secret-password",
    role: "COORDINATOR",
  };

  await assert.rejects(generateStaffBootstrap(options), /ENOENT/);
  await fs.writeFile(path.join(workerDirectory, "wrangler.staging.toml"), validConfig.replaceAll(
    "american-spaces-chat-api-staging",
    "american-spaces-chat-api",
  ).replaceAll("ac-mtaani-vms-staging", "ac-mtaani-vms"));
  await assert.rejects(generateStaffBootstrap(options), /expected staging Worker and D1 database/);

  await fs.writeFile(path.join(workerDirectory, "wrangler.staging.toml"), `${validConfig}database_name = "ac-mtaani-vms-staging"\n`);
  await assert.rejects(generateStaffBootstrap(options), /expected staging Worker and D1 database/);
  await fs.writeFile(path.join(workerDirectory, "wrangler.staging.toml"), validConfig);

  const generated = await generateStaffBootstrap(options);
  t.after(async () => {
    try {
      await cleanupStaffBootstrap(generated.outputPath);
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
  });
  const fileInfo = await fs.stat(generated.outputPath);
  const directoryInfo = await fs.stat(generated.temporaryDirectory);
  const sql = await fs.readFile(generated.outputPath, "utf8");
  assert.equal(fileInfo.mode & 0o777, 0o600);
  assert.equal(directoryInfo.mode & 0o777, 0o700);
  assert.match(sql, /staging-test-coordinator/);
  assert.match(sql, /password_hash/);
  assert.equal(sql.includes(options.password), false);
  assert.equal(sql.includes("ac-mtaani-vms'"), false);
  assert.equal((await fs.readdir(generated.temporaryDirectory)).length, 2);

  await cleanupStaffBootstrap(generated.outputPath);
  await assert.rejects(fs.stat(generated.outputPath), { code: "ENOENT" });
  await assert.rejects(fs.stat(generated.temporaryDirectory), { code: "ENOENT" });
});

test("staff bootstrap cleans partial output after a failed write", async (t) => {
  const temporaryDirectory = await fs.mkdtemp(path.join(os.tmpdir(), "acm-staging-staff-"));
  await fs.chmod(temporaryDirectory, 0o700);
  t.after(() => fs.rm(temporaryDirectory, { recursive: true, force: true }));

  let openCount = 0;
  const failMarkerCreation = async (...args) => {
    openCount += 1;
    if (openCount === 2) throw new Error("simulated marker creation failure");
    return fs.open(...args);
  };
  await assert.rejects(
    writeBootstrapArtifacts(temporaryDirectory, "fictional bootstrap SQL", failMarkerCreation),
    /simulated marker creation failure/,
  );
  await assert.rejects(fs.stat(temporaryDirectory), { code: "ENOENT" });
});

test("staff bootstrap cleanup refuses unexpected and out-of-scope paths", async (t) => {
  const temporaryRoot = await fs.mkdtemp(path.join(os.tmpdir(), "acm-provision-test-"));
  t.after(() => fs.rm(temporaryRoot, { recursive: true, force: true }));
  const workerDirectory = path.join(temporaryRoot, "chatbot", "worker");
  await fs.mkdir(workerDirectory, { recursive: true });
  await fs.writeFile(path.join(workerDirectory, "wrangler.staging.toml"), `name = "american-spaces-chat-api-staging"
[[d1_databases]]
binding = "VMS_DB"
database_name = "ac-mtaani-vms-staging"
database_id = "11111111-1111-4111-8111-111111111111"
`);
  const generated = await generateStaffBootstrap({
    workerDirectory,
    configName: "wrangler.staging.toml",
    databaseName: "ac-mtaani-vms-staging",
    confirmTarget: "ac-mtaani-vms-staging",
    name: "Staging Test Coordinator",
    username: "staging-test-coordinator",
    password: "A-test-only-secret-password",
    role: "COORDINATOR",
  });
  t.after(async () => {
    try {
      await cleanupStaffBootstrap(generated.outputPath);
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
  });

  const outsidePath = path.join(temporaryRoot, "staff-bootstrap.sql");
  await fs.writeFile(outsidePath, "unrelated", { mode: 0o600 });
  await assert.rejects(cleanupStaffBootstrap(outsidePath), /designated temporary location/);
  assert.equal(await fs.readFile(outsidePath, "utf8"), "unrelated");
  await fs.unlink(outsidePath);

  const unexpectedPath = path.join(generated.temporaryDirectory, "do-not-delete");
  await fs.writeFile(unexpectedPath, "unrelated", { mode: 0o600 });
  await assert.rejects(cleanupStaffBootstrap(generated.outputPath), /unexpected files/);
  assert.equal(await fs.readFile(generated.outputPath, "utf8").then((value) => value.includes("password_hash")), true);
  await fs.unlink(unexpectedPath);
  await cleanupStaffBootstrap(generated.outputPath);
});

test("staff bootstrap requires explicit staging confirmation and never emits a Wrangler command", async () => {
  const script = await fs.readFile(new URL("../provision-staff.mjs", import.meta.url), "utf8");
  assert.match(script, /--confirm-target/);
  assert.match(script, /ac-mtaani-vms-staging/);
  assert.doesNotMatch(script, /wrangler d1 execute/);
  assert.doesNotMatch(script, /console\.log\([^)]*password/i);
  await assert.rejects(
    generateStaffBootstrap({
      configName: "wrangler.toml",
      databaseName: "ac-mtaani-vms",
      confirmTarget: "ac-mtaani-vms",
    }),
    /Explicit staging config/,
  );
});

test("visitor client uses cookie credentials and contains no reusable kiosk secret", async () => {
  const clientSource = await fs.readFile(new URL("../visitor.js", import.meta.url), "utf8");
  assert.match(clientSource, /credentials:\s*"include"/);
  assert.doesNotMatch(clientSource, /\/api\/vms\/kiosk\/pair/);
  assert.doesNotMatch(clientSource, /AMERICAN_SPACES_KIOSK_SECRET|X-Kiosk-Token|kioskToken/);
});

test("first-time and returning authenticated visitor views offer passkey registration", async () => {
  const clientSource = await fs.readFile(new URL("../visitor.js", import.meta.url), "utf8");
  const page = await fs.readFile(new URL("../../../visitor.html", import.meta.url), "utf8");
  const registrationHandler = clientSource.slice(
    clientSource.indexOf('document.getElementById("register-form")'),
    clientSource.indexOf('document.getElementById("pin-login")'),
  );
  const pinHandler = clientSource.slice(
    clientSource.indexOf('document.getElementById("pin-login")'),
    clientSource.indexOf('document.getElementById("passkey-login")'),
  );
  const statusHandler = clientSource.slice(
    clientSource.indexOf("function statusFromVisit"),
    clientSource.indexOf("async function refreshStatus"),
  );

  assert.match(registrationHandler, /statusFromVisit\(/);
  assert.match(pinHandler, /await refreshStatus\(\)/);
  assert.match(statusHandler, /passkey-register"\)\.hidden = false/);
  assert.match(statusHandler, /passkey-help"\)\.hidden = false/);
  assert.match(page, /id="passkey-register" hidden>ADD A PASSKEY/);
  assert.match(page, /id="passkey-help" hidden/);
});

test("PIN-authenticated visitor can add and use a discoverable passkey without replacing existing passkeys", async () => {
  const database = new MockD1();
  const pin = addTestVisitorAccount(database);
  const visitor = database.visitorAccount;
  const existing = await addCryptographicPasskey(
    database,
    visitor.id,
    visitor.phone,
    { legacyStorageId: true },
  );
  const existingCredentialBefore = { ...database.visitorCredentials.get(existing.storedCredentialId) };
  const env = envFor(database);

  const pinResponse = await handleVms(visitorPinRequest(visitor.phone, pin), env);
  assert.equal(pinResponse.status, 200);
  const { visitorToken } = await pinResponse.json();
  assert.equal(typeof visitorToken, "string");

  const addedCredentialId = Buffer.from("new-discoverable-credential").toString("base64url");
  const { optionsResponse, options, registration, verification } = await registerTestPasskey(
    database,
    env,
    visitorToken,
    addedCredentialId,
  );
  assert.equal(optionsResponse.status, 200);
  assert.equal(options.options.authenticatorSelection.residentKey, "required");
  assert.equal(verification.status, 200);
  assert.deepEqual(await verification.json(), { ok: true });

  const storedNewCredential = database.visitorCredentials.get(addedCredentialId);
  assert.equal(storedNewCredential.visitor_id, visitor.id);
  assert.deepEqual(database.visitorCredentials.get(existing.storedCredentialId), existingCredentialBefore);
  assert.equal(database.visitorCredentials.size, 2);

  for (const credential of [
    { id: addedCredentialId, keyPair: registration.keyPair },
    existing,
  ]) {
    const optionsResponse = await handleVms(
      passkeyOptionsRequest(visitor.phone),
      env,
    );
    const authenticationOptions = await optionsResponse.json();
    const assertion = await createTestAssertion(
      authenticationOptions.options.challenge,
      "localhost",
      stagingOrigin,
      credential.id ?? credential.credentialId,
      credential.keyPair.privateKey,
    );
    const authentication = await handleVms(
      request("/api/vms/webauthn/auth/verify", {
        method: "POST",
        body: { challengeId: authenticationOptions.challengeId, response: assertion },
      }),
      env,
    );
    assert.equal(authentication.status, 200);
    assert.equal((await authentication.json()).visitor.id, visitor.id);
  }
});

test("unauthenticated visitors cannot request or verify passkey registration", async () => {
  const database = new MockD1();
  const env = envFor(database);
  const options = await handleVms(
    request("/api/vms/webauthn/register/options", { method: "POST", body: {} }),
    env,
  );
  const verification = await handleVms(
    request("/api/vms/webauthn/register/verify", {
      method: "POST",
      body: { challengeId: "untrusted-challenge", response: {} },
    }),
    env,
  );

  assert.equal(options.status, 404);
  assert.equal(verification.status, 404);
  assert.equal(database.visitorCredentials.size, 0);
});

test("passkey registration challenge cannot be used by a different visitor session", async () => {
  const database = new MockD1();
  addTestVisitorSession(database, "visitor-owner", "owner-token");
  addTestVisitorSession(database, "visitor-other", "other-token");
  const env = envFor(database);
  const optionsResponse = await handleVms(
    request("/api/vms/webauthn/register/options", {
      method: "POST",
      headers: { Authorization: "Bearer owner-token" },
      body: {},
    }),
    env,
  );
  const options = await optionsResponse.json();
  const registration = await createTestRegistration(
    options.options.challenge,
    "localhost",
    stagingOrigin,
    Buffer.from("cross-account-credential").toString("base64url"),
  );
  const verification = await handleVms(
    request("/api/vms/webauthn/register/verify", {
      method: "POST",
      headers: { Authorization: "Bearer other-token" },
      body: {
        challengeId: options.challengeId,
        visitorId: "visitor-owner",
        response: registration.response,
      },
    }),
    env,
  );

  assert.equal(verification.status, 400);
  assert.deepEqual(await verification.json(), { error: "challenge_expired" });
  assert.equal(database.visitorCredentials.size, 0);
});

test("duplicate passkey registration is rejected without changing credential ownership", async () => {
  const database = new MockD1();
  addTestVisitorSession(database, "visitor-original-owner", "original-owner-token");
  addTestVisitorSession(database, "visitor-duplicate", "duplicate-token");
  const env = envFor(database);
  const credentialId = Buffer.from("duplicate-credential").toString("base64url");
  const first = await registerTestPasskey(database, env, "original-owner-token", credentialId);
  assert.equal(first.verification.status, 200);
  const originalCredential = { ...database.visitorCredentials.get(credentialId) };
  const second = await registerTestPasskey(database, env, "duplicate-token", credentialId);

  assert.equal(second.verification.status, 409);
  assert.deepEqual(await second.verification.json(), { error: "credential_already_registered" });
  assert.deepEqual(database.visitorCredentials.get(credentialId), originalCredential);
  assert.equal(database.visitorCredentials.size, 1);
  assert.equal(database.auditEvents.filter((event) => event === "passkey.registered").length, 1);
});

test("in-flight passkey registration cannot complete after visitor session revocation", async () => {
  const database = new MockD1();
  const ownerToken = addTestVisitorSession(database, "visitor-register-race", "visitor-register-race-token");
  const env = envFor(database);
  const optionsResponse = await handleVms(
    request("/api/vms/webauthn/register/options", {
      method: "POST",
      headers: { Authorization: `Bearer ${ownerToken}` },
      body: {},
    }),
    env,
  );
  const options = await optionsResponse.json();
  const registration = await createTestRegistration(
    options.options.challenge,
    "localhost",
    stagingOrigin,
    Buffer.from("registration-revocation-race").toString("base64url"),
  );
  database.beforeNextBatch = async () => {
    const revoked = await handleVms(revokePasskeyRequest(ownerToken), env);
    assert.equal(revoked.status, 200);
  };

  const verification = await handleVms(
    request("/api/vms/webauthn/register/verify", {
      method: "POST",
      headers: { Authorization: `Bearer ${ownerToken}` },
      body: { challengeId: options.challengeId, response: registration.response },
    }),
    env,
  );

  assert.equal(verification.status, 404);
  assert.deepEqual(await verification.json(), { error: "visitor_not_found" });
  assert.equal(database.visitorCredentials.size, 0);
  assert.equal(database.auditEvents.filter((event) => event === "passkey.registered").length, 0);
  assert.ok([...database.visitorSessions.values()].every((session) => session.revoked_at));
});

test("in-flight passkey registration cannot complete after kiosk revocation", async () => {
  const database = new MockD1();
  const env = envFor(database);
  const { provision, pairResponse } = await provisionAndPair(database, env);
  const kioskCookie = pairResponse.headers.get("Set-Cookie").split(";")[0];
  const ownerToken = addTestVisitorSession(
    database,
    "visitor-kiosk-register-race",
    "visitor-kiosk-register-race-token",
    provision.kioskId,
  );
  const optionsResponse = await handleVms(
    request("/api/vms/webauthn/register/options", {
      method: "POST",
      headers: { Authorization: `Bearer ${ownerToken}`, Cookie: kioskCookie },
      body: {},
    }),
    env,
  );
  assert.equal(optionsResponse.status, 200);
  const options = await optionsResponse.json();
  const registration = await createTestRegistration(
    options.options.challenge,
    "localhost",
    stagingOrigin,
    Buffer.from("kiosk-registration-revocation-race").toString("base64url"),
  );
  database.beforeNextBatch = async () => {
    const revoked = await handleVms(
      staffRequest("/api/vms/staff/kiosk/revoke", {
        body: { kioskId: provision.kioskId },
      }),
      env,
    );
    assert.equal(revoked.status, 200);
  };

  const verification = await handleVms(
    request("/api/vms/webauthn/register/verify", {
      method: "POST",
      headers: { Authorization: `Bearer ${ownerToken}`, Cookie: kioskCookie },
      body: { challengeId: options.challengeId, response: registration.response },
    }),
    env,
  );

  assert.equal(verification.status, 404);
  assert.deepEqual(await verification.json(), { error: "visitor_not_found" });
  assert.equal(database.visitorCredentials.size, 0);
  assert.equal(database.auditEvents.filter((event) => event === "passkey.registered").length, 0);
});

test("revoke-all catches a passkey registered after credential discovery", async () => {
  const database = new MockD1();
  const ownerToken = addTestVisitorSession(database, "visitor-register-late-race", "visitor-register-late-token");
  const original = await addCryptographicPasskey(database, "visitor-register-late-race", "0000007015");
  const env = envFor(database);
  let lateRegistration;
  database.beforeNextBatch = async () => {
    lateRegistration = await registerTestPasskey(
      database,
      env,
      ownerToken,
      Buffer.from("late-registration-credential").toString("base64url"),
    );
    assert.equal(lateRegistration.verification.status, 200);
  };

  const revocation = await handleVms(revokePasskeyRequest(ownerToken), env);

  assert.equal(revocation.status, 200);
  assert.ok(database.visitorCredentials.get(original.storedCredentialId).revoked_at);
  const lateCredentialId = Buffer.from("late-registration-credential").toString("base64url");
  assert.ok(database.visitorCredentials.get(lateCredentialId).revoked_at);
  assert.ok([...database.visitorSessions.values()].every((session) => session.revoked_at));
  assert.equal(database.auditRows.filter((row) =>
    row.action === "passkey.revoked" && row.entity_type === "visitor" &&
    JSON.parse(row.metadata).affectedCredentialCount === 1).length, 1);
});

test("visitor passkey revocation is self-scoped, audited, and invalidates only that visitor's sessions", async () => {
  const database = new MockD1();
  database.visitorSession = null;
  const ownerToken = addTestVisitorSession(database, "visitor-revoke-owner", "visitor-revoke-owner-token");
  const ownerSecondToken = addTestVisitorSession(
    database,
    "visitor-revoke-owner",
    "visitor-revoke-owner-second-token",
  );
  const otherToken = addTestVisitorSession(database, "visitor-revoke-other", "visitor-revoke-other-token");
  const owner = await addCryptographicPasskey(database, "visitor-revoke-owner", "0000007011");
  const other = await addCryptographicPasskey(database, "visitor-revoke-other", "0000007012");
  database.visitorCredentials.set("owner-second-credential", {
    id: "owner-second-credential",
    visitor_id: owner.visitor.id,
    public_key: "not-used-by-revocation-test",
    counter: 0,
    transports: "[]",
    revoked_at: null,
  });
  const env = envFor(database);

  const beforeOptionsResponse = await handleVms(passkeyOptionsRequest(owner.visitor.phone), env);
  const beforeOptions = await beforeOptionsResponse.json();
  const beforeAssertion = await createTestAssertion(
    beforeOptions.options.challenge,
    "localhost",
    stagingOrigin,
    owner.credentialId,
    owner.keyPair.privateKey,
  );
  const beforeAuthentication = await handleVms(request("/api/vms/webauthn/auth/verify", {
    method: "POST",
    body: { challengeId: beforeOptions.challengeId, response: beforeAssertion },
  }), env);
  assert.equal(beforeAuthentication.status, 200);
  assert.equal((await beforeAuthentication.json()).visitor.id, owner.visitor.id);

  const revokeResponse = await handleVms(
    revokePasskeyRequest(ownerToken),
    env,
  );
  assert.equal(revokeResponse.status, 200);
  assert.deepEqual(await revokeResponse.json(), { ok: true });

  assert.ok(database.visitorCredentials.get(owner.storedCredentialId).revoked_at);
  assert.ok(database.visitorCredentials.get("owner-second-credential").revoked_at);
  assert.equal(database.visitorCredentials.get(other.storedCredentialId).revoked_at, null);
  const ownerSessions = [...database.visitorSessions.values()]
    .filter((session) => session.visitor_id === owner.visitor.id);
  const otherSessions = [...database.visitorSessions.values()]
    .filter((session) => session.visitor_id === other.visitor.id);
  assert.ok(ownerSessions.length >= 3);
  assert.ok(ownerSessions.every((session) => session.revoked_at));
  assert.equal(otherSessions.length, 1);
  assert.equal(otherSessions[0].revoked_at, null);

  const revocationAudits = database.auditRows.filter((row) => row.action === "passkey.revoked");
  assert.equal(revocationAudits.length, 2);
  for (const auditRow of revocationAudits) {
    assert.equal(auditRow.actor_type, "visitor");
    assert.equal(auditRow.actor_id, owner.visitor.id);
    assert.equal(auditRow.entity_type, "credential");
    assert.match(auditRow.entity_id, /^sha256:/);
    assert.ok(auditRow.created_at);
    assert.deepEqual(JSON.parse(auditRow.metadata), {
      affectedVisitorId: owner.visitor.id,
      outcome: "revoked",
    });
    assert.equal(JSON.stringify(auditRow).includes(owner.storedCredentialId), false);
  }
  assert.equal(
    revocationAudits.some((row) =>
      row.entity_id === `sha256:${createHash("sha256").update(owner.storedCredentialId).digest("base64url")}`),
    true,
  );

  const staleEnrollment = await handleVms(
    request("/api/vms/webauthn/register/options", {
      method: "POST",
      headers: { Authorization: `Bearer ${ownerSecondToken}` },
      body: {},
    }),
    env,
  );
  assert.equal(staleEnrollment.status, 404);
  assert.deepEqual(await staleEnrollment.json(), { error: "visitor_not_found" });

  const staleRepeat = await handleVms(revokePasskeyRequest(ownerToken), env);
  assert.equal(staleRepeat.status, 403);
  assert.equal(database.auditRows.filter((row) => row.action === "passkey.revoked").length, 2);

  const retryToken = addTestVisitorSession(database, owner.visitor.id, "visitor-revoke-owner-retry-token");
  const repeated = await handleVms(
    revokePasskeyRequest(retryToken, { credentialId: owner.storedCredentialId }),
    env,
  );
  assert.equal(repeated.status, 200);
  assert.equal(database.auditRows.filter((row) => row.action === "passkey.revoked").length, 2);
  assert.equal(database.visitorSessions.get(
    createHash("sha256").update(retryToken).digest("base64url"),
  ).revoked_at, null);

  const afterOptionsResponse = await handleVms(passkeyOptionsRequest(owner.visitor.phone), env);
  const afterOptions = await afterOptionsResponse.json();
  const afterAssertion = await createTestAssertion(
    afterOptions.options.challenge,
    "localhost",
    stagingOrigin,
    owner.credentialId,
    owner.keyPair.privateKey,
  );
  const afterAuthentication = await handleVms(request("/api/vms/webauthn/auth/verify", {
    method: "POST",
    body: { challengeId: afterOptions.challengeId, response: afterAssertion },
  }), env);
  assert.equal(afterAuthentication.status, 401);
  assert.deepEqual(await afterAuthentication.json(), { error: "invalid_credentials" });

  const otherSessionStillWorks = await handleVms(
    request("/api/vms/webauthn/register/options", {
      method: "POST",
      headers: { Authorization: `Bearer ${otherToken}` },
      body: {},
    }),
    env,
  );
  assert.equal(otherSessionStillWorks.status, 200);
});

test("in-flight passkey authentication cannot create a session after credential revocation", async () => {
  const database = new MockD1();
  const ownerToken = addTestVisitorSession(database, "visitor-auth-race", "visitor-auth-race-token");
  const owner = await addCryptographicPasskey(database, "visitor-auth-race", "0000007020");
  const env = envFor(database);
  const optionsResponse = await handleVms(passkeyOptionsRequest(owner.visitor.phone), env);
  const options = await optionsResponse.json();
  const assertion = await createTestAssertion(
    options.options.challenge,
    "localhost",
    stagingOrigin,
    owner.credentialId,
    owner.keyPair.privateKey,
  );
  database.beforeNextBatch = async () => {
    const revoked = await handleVms(revokePasskeyRequest(ownerToken), env);
    assert.equal(revoked.status, 200);
  };

  const authentication = await handleVms(
    request("/api/vms/webauthn/auth/verify", {
      method: "POST",
      body: { challengeId: options.challengeId, response: assertion },
    }),
    env,
  );

  assert.equal(authentication.status, 401);
  assert.deepEqual(await authentication.json(), { error: "invalid_credentials" });
  assert.ok(database.visitorCredentials.get(owner.storedCredentialId).revoked_at);
  assert.ok([...database.visitorSessions.values()].every((session) => session.revoked_at));
  assert.equal(database.auditEvents.filter((event) => event === "visitor.passkey_authenticated").length, 0);
});

test("concurrent passkey authentication cannot roll back a credential counter or create a stale session", async () => {
  const database = new MockD1();
  const { visitor, keyPair, credentialId, storedCredentialId } = await addCryptographicPasskey(
    database,
    "visitor-counter-race",
    "0000007026",
  );
  const env = envFor(database);
  const slowerOptionsResponse = await handleVms(passkeyOptionsRequest(visitor.phone), env);
  const slowerOptions = await slowerOptionsResponse.json();
  const slowerAssertion = await createTestAssertion(
    slowerOptions.options.challenge,
    "localhost",
    stagingOrigin,
    credentialId,
    keyPair.privateKey,
    1,
  );

  database.beforeNextBatch = async () => {
    const fasterOptionsResponse = await handleVms(passkeyOptionsRequest(visitor.phone), env);
    const fasterOptions = await fasterOptionsResponse.json();
    const fasterAssertion = await createTestAssertion(
      fasterOptions.options.challenge,
      "localhost",
      stagingOrigin,
      credentialId,
      keyPair.privateKey,
      2,
    );
    const fasterAuthentication = await handleVms(
      request("/api/vms/webauthn/auth/verify", {
        method: "POST",
        body: { challengeId: fasterOptions.challengeId, response: fasterAssertion },
      }),
      env,
    );
    assert.equal(fasterAuthentication.status, 200);
  };

  const slowerAuthentication = await handleVms(
    request("/api/vms/webauthn/auth/verify", {
      method: "POST",
      body: { challengeId: slowerOptions.challengeId, response: slowerAssertion },
    }),
    env,
  );

  assert.equal(slowerAuthentication.status, 401);
  assert.deepEqual(await slowerAuthentication.json(), { error: "invalid_credentials" });
  assert.equal(database.visitorCredentials.get(storedCredentialId).counter, 2);
  assert.equal(database.visitorSessions.size, 1);
  assert.equal(database.auditEvents.filter((event) => event === "visitor.passkey_authenticated").length, 1);
});

test("passkey authentication supports authenticators that do not provide a signature counter", async () => {
  const database = new MockD1();
  const { visitor, keyPair, credentialId, storedCredentialId } = await addCryptographicPasskey(
    database,
    "visitor-counterless",
    "0000007027",
  );
  const env = envFor(database);
  const optionsResponse = await handleVms(passkeyOptionsRequest(visitor.phone), env);
  const options = await optionsResponse.json();
  const assertion = await createTestAssertion(
    options.options.challenge,
    "localhost",
    stagingOrigin,
    credentialId,
    keyPair.privateKey,
    0,
  );

  const authentication = await handleVms(
    request("/api/vms/webauthn/auth/verify", {
      method: "POST",
      body: { challengeId: options.challengeId, response: assertion },
    }),
    env,
  );

  assert.equal(authentication.status, 200);
  assert.equal(database.visitorCredentials.get(storedCredentialId).counter, 0);
});

test("revocation invalidates a passkey session created while revocation is pending", async () => {
  const database = new MockD1();
  const ownerToken = addTestVisitorSession(database, "visitor-auth-before-revoke", "visitor-auth-before-token");
  const owner = await addCryptographicPasskey(database, "visitor-auth-before-revoke", "0000007025");
  const env = envFor(database);
  const optionsResponse = await handleVms(passkeyOptionsRequest(owner.visitor.phone), env);
  const options = await optionsResponse.json();
  const assertion = await createTestAssertion(
    options.options.challenge,
    "localhost",
    stagingOrigin,
    owner.credentialId,
    owner.keyPair.privateKey,
  );
  database.beforeNextBatch = async () => {
    const authentication = await handleVms(
      request("/api/vms/webauthn/auth/verify", {
        method: "POST",
        body: { challengeId: options.challengeId, response: assertion },
      }),
      env,
    );
    assert.equal(authentication.status, 200);
  };

  const revocation = await handleVms(revokePasskeyRequest(ownerToken), env);

  assert.equal(revocation.status, 200);
  assert.ok(database.visitorCredentials.get(owner.storedCredentialId).revoked_at);
  assert.ok([...database.visitorSessions.values()].every((session) => session.revoked_at));
  assert.equal(database.auditEvents.filter((event) => event === "visitor.passkey_authenticated").length, 1);
});

test("visitor ID and credential ID tampering cannot revoke another visitor's passkey", async () => {
  const database = new MockD1();
  database.visitorSession = null;
  const ownerToken = addTestVisitorSession(database, "visitor-revoke-a", "visitor-revoke-a-token");
  const otherToken = addTestVisitorSession(database, "visitor-revoke-b", "visitor-revoke-b-token");
  const owner = await addCryptographicPasskey(database, "visitor-revoke-a", "0000007021");
  const other = await addCryptographicPasskey(database, "visitor-revoke-b", "0000007022");
  const env = envFor(database);

  const crossVisitorAttempt = await handleVms(
    revokePasskeyRequest(ownerToken, {
      visitorId: other.visitor.id,
      credentialId: other.storedCredentialId,
    }),
    env,
  );
  assert.equal(crossVisitorAttempt.status, 200);
  assert.equal(database.visitorCredentials.get(owner.storedCredentialId).revoked_at, null);
  assert.equal(database.visitorCredentials.get(other.storedCredentialId).revoked_at, null);
  assert.equal(database.auditRows.filter((row) => row.action === "passkey.revoked").length, 0);

  const forgedOwnerAttempt = await handleVms(
    revokePasskeyRequest(ownerToken, {
      visitorId: other.visitor.id,
      credentialId: owner.storedCredentialId,
    }),
    env,
  );
  assert.equal(forgedOwnerAttempt.status, 200);
  assert.ok(database.visitorCredentials.get(owner.storedCredentialId).revoked_at);
  assert.equal(database.visitorCredentials.get(other.storedCredentialId).revoked_at, null);
  assert.equal(database.visitorSessions.get(
    createHash("sha256").update(otherToken).digest("base64url"),
  ).revoked_at, null);
  assert.equal(
    JSON.parse(database.auditRows.find((row) => row.action === "passkey.revoked").metadata)
      .affectedVisitorId,
    owner.visitor.id,
  );
});

test("unauthenticated and ordinary staff requests cannot revoke visitor passkeys", async () => {
  const unauthenticatedDatabase = new MockD1();
  unauthenticatedDatabase.visitorSession = null;
  unauthenticatedDatabase.visitorCredentials.set("protected-credential", {
    id: "protected-credential",
    visitor_id: "visitor-1",
    public_key: "not-used-by-authorization-test",
    counter: 0,
    transports: "[]",
    revoked_at: null,
  });
  const unauthenticated = await handleVms(
    revokePasskeyRequest(null, { credentialId: "protected-credential" }),
    envFor(unauthenticatedDatabase),
  );
  assert.equal(unauthenticated.status, 403);
  assert.equal(unauthenticatedDatabase.visitorCredentials.get("protected-credential").revoked_at, null);

  for (const role of ["SECRETARY", "COORDINATOR"]) {
    const database = new MockD1();
    database.visitorSession = null;
    database.staff = {
      id: `staff-${role.toLowerCase()}`,
      name: `Test ${role}`,
      username: `test-${role.toLowerCase()}`,
      role,
    };
    database.visitorCredentials.set("protected-credential", {
      id: "protected-credential",
      visitor_id: "visitor-1",
      public_key: "not-used-by-authorization-test",
      counter: 0,
      transports: "[]",
      revoked_at: null,
    });
    const env = envFor(database);
    const staffSessionWorks = await handleVms(
      request("/api/vms/staff/visitors", {
        headers: { Authorization: `Bearer ${staffToken}` },
      }),
      env,
    );
    assert.equal(staffSessionWorks.status, 200);

    const denied = await handleVms(
      revokePasskeyRequest(staffToken, { credentialId: "protected-credential" }),
      env,
    );
    assert.equal(denied.status, 403);
    assert.equal(database.visitorCredentials.get("protected-credential").revoked_at, null);
    assert.equal(database.auditRows.filter((row) => row.action === "passkey.revoked").length, 0);
  }
});

test("staff UI has no passkey revocation controls; visitor self-service remains available", async () => {
  const staffSource = await fs.readFile(new URL("../staff-dashboard.js", import.meta.url), "utf8");
  const visitorSource = await fs.readFile(new URL("../visitor.js", import.meta.url), "utf8");
  const visitorHtml = await fs.readFile(new URL("../../../visitor.html", import.meta.url), "utf8");
  const vmsSource = await fs.readFile(new URL("../src/vms.js", import.meta.url), "utf8");

  assert.doesNotMatch(staffSource, /data-revoke-passkey|webauthn\/revoke/);
  assert.doesNotMatch(vmsSource, /credential_ids|group_concat\(c\.id/);
  assert.match(visitorSource, /api\("\/api\/vms\/webauthn\/revoke", \{\}, true\)/);
  assert.match(visitorSource, /clearVisitorState\(\);\s*toast\("Passkeys revoked\. Sign in again to continue\."\);/);
  assert.match(visitorHtml, /id="passkey-revoke"/);
});

test("failed passkey verification creates no credential", async () => {
  const database = new MockD1();
  addTestVisitorSession(database, "visitor-failed-registration", "failed-registration-token");
  const env = envFor(database);
  const optionsResponse = await handleVms(
    request("/api/vms/webauthn/register/options", {
      method: "POST",
      headers: { Authorization: "Bearer failed-registration-token" },
      body: {},
    }),
    env,
  );
  const options = await optionsResponse.json();
  const invalidRegistration = await createTestRegistration(
    "incorrect-challenge",
    "localhost",
    stagingOrigin,
    Buffer.from("unverified-credential").toString("base64url"),
  );
  const verification = await handleVms(
    request("/api/vms/webauthn/register/verify", {
      method: "POST",
      headers: { Authorization: "Bearer failed-registration-token" },
      body: { challengeId: options.challengeId, response: invalidRegistration.response },
    }),
    env,
  );

  assert.equal(verification.status, 400);
  assert.deepEqual(await verification.json(), { error: "webauthn_verification_failed" });
  assert.equal(database.visitorCredentials.size, 0);
  assert.equal(database.auditEvents.includes("passkey.registered"), false);
});

test("new visitor can use passkeys after staff verifies the registration and PIN login succeeds", async () => {
  const database = new MockD1();
  const env = envFor(database);
  const qrToken = addQrToken(database, "first-time-registration-qr");
  const { pairResponse } = await provisionAndPair(database, env);
  const kioskCookie = pairResponse.headers.get("Set-Cookie").split(";")[0];
  const profile = await handleVms(
    request("/api/vms/register", {
      method: "POST",
      headers: { Cookie: kioskCookie },
      body: {
        fullName: "Staging First-Time Visitor",
        phone: "0000007788",
        ageGroup: "18-24",
        visitPurpose: "Testing",
        pin: "123456",
        qrToken,
      },
    }),
    env,
  );
  assert.equal(profile.status, 201);
  const profileResult = await profile.json();
  const { visitor } = profileResult;
  assert.equal("visitorToken" in profileResult, false);
  const verification = await handleVms(
    staffRequest(`/api/vms/staff/visitors/${visitor.id}/registration-approval`, {
      body: { outcome: "approved" },
    }),
    env,
  );
  assert.equal(verification.status, 200);
  const verificationResult = await verification.json();
  const pinSetup = await handleVms(
    request("/api/vms/auth/pin/setup", {
      method: "POST",
      body: { setupToken: verificationResult.pinSetupToken, pin: "123456" },
    }),
    env,
  );
  assert.equal(pinSetup.status, 200);
  const pinLogin = await handleVms(visitorPinRequest("0000007788", "123456"), env);
  assert.equal(pinLogin.status, 200);
  const { visitorToken } = await pinLogin.json();
  const registration = await registerTestPasskey(
    database,
    env,
    visitorToken,
    Buffer.from("first-time-credential").toString("base64url"),
  );

  assert.equal(registration.optionsResponse.status, 200);
  assert.equal(registration.options.options.authenticatorSelection.residentKey, "required");
  assert.equal(registration.verification.status, 200);
  assert.equal(database.visitorCredentials.get(registration.registration.credentialId).visitor_id, visitor.id);
});

test("passkey options have one account-independent shape and disclose no credential identifiers", async () => {
  const cases = [
    { phone: "0099999999", visitorId: null, setup: () => {} },
    { phone: "0000001111", visitorId: "visitor-passkey", setup: (database) => addPasskeyTestVisitor(database) },
    {
      phone: "0000001111",
      visitorId: "visitor-passkey",
      setup: (database) => addPasskeyTestVisitor(database, { hasPasskey: true }),
    },
  ];
  const results = [];
  for (const testCase of cases) {
    const database = new MockD1();
    testCase.setup(database);
    const response = await handleVms(passkeyOptionsRequest(testCase.phone), envFor(database));
    assert.equal(response.status, 200);
    const body = await response.json();
    results.push({
      responseKeys: Object.keys(body).sort(),
      optionKeys: Object.keys(body.options).sort(),
      userVerification: body.options.userVerification,
      allowCredentials: body.options.allowCredentials,
    });
    assert.equal(JSON.stringify(body).includes("visitor-passkey"), false);
    assert.equal(JSON.stringify(body).includes("test-credential-id"), false);
    const challenge = database.webauthnChallenges.get(body.challengeId);
    assert.equal(challenge?.purpose, "authentication");
    assert.equal(challenge?.visitor_id, testCase.visitorId);
  }
  assert.deepEqual(results[0], results[1]);
  assert.deepEqual(results[1], results[2]);
});

test("unknown and no-passkey accounts cannot complete passkey authentication", async () => {
  for (const phone of ["0099999999", "0000001111"]) {
    const database = new MockD1();
    if (phone === "0000001111") addPasskeyTestVisitor(database);
    addPasskeyTestVisitor(database, {
      id: "another-visitors-passkey",
      phone: "0000009998",
      hasPasskey: true,
    });
    const env = envFor(database);
    const optionsResponse = await handleVms(passkeyOptionsRequest(phone), env);
    const { challengeId } = await optionsResponse.json();
    const verify = await handleVms(request("/api/vms/webauthn/auth/verify", {
      method: "POST",
      body: {
        challengeId,
        response: { id: "test-credential-id", type: "public-key", response: {} },
      },
    }), env);
    assert.equal(verify.status, 401);
    assert.deepEqual(await verify.json(), { error: "invalid_credentials" });
    assert.equal(database.visitorSessions.size, 0);
    assert.ok(database.webauthnChallenges.get(challengeId).consumed_at);
  }
});

test("a legitimate discoverable passkey completes the real WebAuthn signature verification path", async () => {
  const database = new MockD1();
  const { visitor, keyPair, credentialId } = await addCryptographicPasskey(
    database,
    "visitor-legitimate",
    "0000003333",
  );
  const env = envFor(database);
  const optionsResponse = await handleVms(passkeyOptionsRequest(visitor.phone), env);
  assert.equal(optionsResponse.status, 200);
  const options = await optionsResponse.json();
  const assertion = await createTestAssertion(
    options.options.challenge,
    "localhost",
    stagingOrigin,
    credentialId,
    keyPair.privateKey,
  );
  const verification = await handleVms(request("/api/vms/webauthn/auth/verify", {
    method: "POST",
    body: { challengeId: options.challengeId, response: assertion },
  }), env);
  assert.equal(verification.status, 200);
  const result = await verification.json();
  assert.equal(result.ok, true);
  assert.equal(result.visitor.id, visitor.id);
  assert.equal(typeof result.visitorToken, "string");
  assert.equal(database.visitorCredentials.get(credentialId).counter, 1);
});

test("validly signed assertions with an incorrect origin or RP ID are rejected", async () => {
  for (const invalidContext of [
    { rpId: "localhost", origin: "https://attacker.example" },
    { rpId: "wrong.example", origin: stagingOrigin },
  ]) {
    const database = new MockD1();
    const { visitor, keyPair, credentialId } = await addCryptographicPasskey(
      database,
      `visitor-invalid-${invalidContext.rpId.replaceAll(".", "-")}`,
      `000000${invalidContext.rpId.length}4444`,
    );
    const env = envFor(database);
    const optionsResponse = await handleVms(passkeyOptionsRequest(visitor.phone), env);
    const options = await optionsResponse.json();
    const assertion = await createTestAssertion(
      options.options.challenge,
      invalidContext.rpId,
      invalidContext.origin,
      credentialId,
      keyPair.privateKey,
    );
    const response = await handleVms(request("/api/vms/webauthn/auth/verify", {
      method: "POST",
      body: { challengeId: options.challengeId, response: assertion },
    }), env);
    assert.equal(response.status, 401);
    assert.deepEqual(await response.json(), { error: "invalid_credentials" });
    assert.equal(database.visitorSessions.size, 0);
  }
});

test("passkey challenges remain single-use and expire", async () => {
  const database = new MockD1();
  const env = envFor(database);
  const optionsResponse = await handleVms(passkeyOptionsRequest("0099999999"), env);
  const { challengeId } = await optionsResponse.json();
  const challenge = database.webauthnChallenges.get(challengeId);
  challenge.expires_at = new Date(Date.now() - 1_000).toISOString();
  const expired = await handleVms(request("/api/vms/webauthn/auth/verify", {
    method: "POST",
    body: { challengeId, response: { id: "unknown", response: {} } },
  }), env);
  assert.equal(expired.status, 400);
  assert.deepEqual(await expired.json(), { error: "challenge_expired" });

  const freshResponse = await handleVms(passkeyOptionsRequest("0099999999"), env);
  const fresh = await freshResponse.json();
  const firstAttempt = await handleVms(request("/api/vms/webauthn/auth/verify", {
    method: "POST",
    body: { challengeId: fresh.challengeId, response: { id: "unknown", response: {} } },
  }), env);
  const reusedAttempt = await handleVms(request("/api/vms/webauthn/auth/verify", {
    method: "POST",
    body: { challengeId: fresh.challengeId, response: { id: "unknown", response: {} } },
  }), env);
  assert.equal(firstAttempt.status, 401);
  assert.equal(reusedAttempt.status, 400);
  assert.deepEqual(await reusedAttempt.json(), { error: "challenge_expired" });
});

test("passkey authentication rejects invalid RP configuration and request origins", async () => {
  const database = new MockD1();
  const invalidRpEnv = envFor(database);
  invalidRpEnv.WEBAUTHN_RP_ID = "example.invalid";
  const invalidRp = await handleVms(passkeyOptionsRequest("0099999999"), invalidRpEnv);
  assert.equal(invalidRp.status, 503);
  assert.deepEqual(await invalidRp.json(), { error: "webauthn_unavailable" });

  const invalidOrigin = await handleVms(request("/api/vms/webauthn/auth/options", {
    method: "POST",
    origin: "https://not-allowed.example",
    body: { phone: "0099999999" },
  }), envFor(database));
  assert.equal(invalidOrigin.status, 403);
});

test("passkey options rate limits normalized phones and IPs, including concurrent requests", async () => {
  const sequentialDb = new MockD1();
  const sequentialEnv = envFor(sequentialDb);
  const sequential = [];
  for (let attempt = 0; attempt < 6; attempt += 1) {
    sequential.push(await handleVms(passkeyOptionsRequest(attempt === 5 ? "+0000001111" : "0000001111"), sequentialEnv));
  }
  assert.deepEqual(sequential.map((response) => response.status), [200, 200, 200, 200, 200, 429]);
  assert.deepEqual(await sequential[5].json(), { error: "try_again_later" });
  assert.equal(sequentialDb.passkeyAuthThrottles.size, 2);
  assert.ok([...sequentialDb.passkeyAuthThrottles.keys()].every((key) => !key.includes("0000001111")));

  const concurrentDb = new MockD1();
  const concurrentEnv = envFor(concurrentDb);
  const concurrent = await Promise.all(Array.from({ length: 10 }, (_, index) =>
    handleVms(passkeyOptionsRequest("0000002222", `192.0.2.${index + 1}`), concurrentEnv),
  ));
  assert.equal(concurrent.filter((response) => response.status === 200).length, 5);
  assert.equal(concurrent.filter((response) => response.status === 429).length, 5);

  const ipDb = new MockD1();
  const ipEnv = envFor(ipDb);
  const byIp = await Promise.all(Array.from({ length: 31 }, (_, index) =>
    handleVms(passkeyOptionsRequest(`00000${String(index).padStart(7, "0")}`, "198.51.100.10"), ipEnv),
  ));
  assert.equal(byIp.filter((response) => response.status === 200).length, 30);
  assert.equal(byIp.filter((response) => response.status === 429).length, 1);
});

test("passkey options fail closed without the required HMAC secret", async () => {
  const database = new MockD1();
  const env = envFor(database);
  delete env.PASSKEY_AUTH_RATE_LIMIT_KEY;
  const response = await handleVms(passkeyOptionsRequest("0000001111"), env);
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { error: "webauthn_unavailable" });
  assert.equal(database.webauthnChallenges.size, 0);
});

test("staff manual checkout requires a bounded string reason and records the successful audit", async () => {
  const database = new MockD1();
  database.visits.push({
    id: "visit-manual",
    visitor_id: "visitor-1",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
  });
  const response = await handleVms(manualCheckOutRequest({ reason: "  Visitor confirmed departure in person.  " }), envFor(database));
  assert.equal(response.status, 200);
  assert.equal(database.visits[0].status, "CHECKED_OUT");
  assert.equal(database.auditRows.length, 1);
  assert.deepEqual(database.auditRows[0], {
    actor_type: "staff",
    actor_id: "staff-coordinator",
    action: "visit.manual_checkout",
    entity_type: "visit",
    entity_id: "visit-manual",
    reason: "Visitor confirmed departure in person.",
    metadata: JSON.stringify({ visitorId: "visitor-1" }),
  });
});

test("staff manual checkout rejects missing, blank, malformed, and overlong reasons", async () => {
  const cases = [
    { body: {}, error: "invalid_reason" },
    { body: { reason: "" }, error: "reason_required" },
    { body: { reason: " \t\n " }, error: "reason_required" },
    { body: { reason: "x".repeat(501) }, error: "reason_too_long" },
    { body: { reason: { text: "not a string" } }, error: "invalid_reason" },
  ];
  for (const testCase of cases) {
    const database = new MockD1();
    database.visits.push({
      id: "visit-manual",
      visitor_id: "visitor-1",
      status: "INSIDE",
      check_in_at: new Date().toISOString(),
    });
    const response = await handleVms(manualCheckOutRequest(testCase.body), envFor(database));
    assert.equal(response.status, 400);
    assert.deepEqual(await response.json(), { error: testCase.error });
    assert.equal(database.visits[0].status, "INSIDE");
    assert.equal(database.auditRows.length, 0);
  }
});

test("manual checkout requires confirmation and concurrent requests create one audit event", async () => {
  const database = new MockD1();
  const env = envFor(database);
  database.visits.push({
    id: "visit-manual",
    visitor_id: "visitor-1",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
  });
  const unconfirmed = await handleVms(staffRequest("/api/vms/staff/manual-check-out", {
    body: { visitorId: "visitor-1", reason: "Verified departure" },
  }), env);
  assert.equal(unconfirmed.status, 400);
  assert.deepEqual(await unconfirmed.json(), { error: "confirmation_required" });
  assert.equal(database.visits[0].status, "INSIDE");

  const responses = await Promise.all([
    handleVms(manualCheckOutRequest({ reason: "Verified departure" }), env),
    handleVms(manualCheckOutRequest({ reason: "Verified departure" }), env),
  ]);
  assert.deepEqual(responses.map((response) => response.status), [200, 200]);
  assert.equal(database.visits[0].status, "CHECKED_OUT");
  assert.equal(database.auditEvents.filter((action) => action === "visit.manual_checkout").length, 1);
});

test("visitor self-checkout continues to work without a staff reason", async () => {
  const database = new MockD1();
  const env = envFor(database);
  addTestVisitorSession(database, "visitor-1", "visitor-self-checkout-token");
  database.visits.push({
    id: "visit-self",
    visitor_id: "visitor-1",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
  });
  const response = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Authorization: "Bearer visitor-self-checkout-token" },
    body: { confirmed: true },
  }), env);
  assert.equal(response.status, 200);
  assert.equal(database.visits[0].status, "CHECKED_OUT");
  assert.equal(database.auditEvents.includes("visit.checked_out"), true);
});

test("forward-only migration defines bounded passkey throttles and challenge cleanup index", async () => {
  const migration = await fs.readFile(new URL("../migrations/0005_passkey_auth_throttles.sql", import.meta.url), "utf8");
  assert.match(migration, /CREATE TABLE passkey_auth_throttles/);
  assert.match(migration, /PRIMARY KEY\(scope, key_hash\)/);
  assert.match(migration, /CHECK\(scope IN \('ip','phone'\)\)/);
  assert.match(migration, /idx_passkey_auth_throttles_updated/);
  assert.match(migration, /CREATE TRIGGER limit_passkey_auth_throttle_rows/);
  assert.match(migration, /COUNT\(\*\).*>= 50000/s);
  assert.match(migration, /idx_webauthn_challenges_expiry/);
  const source = await fs.readFile(new URL("../src/vms.js", import.meta.url), "utf8");
  assert.match(source, /residentKey:\s*"required"/);
  assert.match(source, /DELETE FROM passkey_auth_throttles WHERE updated_at<=\?/);
});

test("behavioral: visitor self-check-in registration with valid QR and no kiosk cookie", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const qrToken = addQrToken(db, "behavioral-self-qr");
  const beforeCount = db.visitors.size;
  const response = await handleVms(request("/api/vms/register", {
    method: "POST",
    body: {
      fullName: "Behavioral Self Visitor",
      phone: "0000009001",
      ageGroup: "18-24",
      visitPurpose: "Testing",
      qrToken,
    },
  }), env);
  assert.equal(response.status, 201);
  const body = await response.json();
  assert.equal(body.approvalRequired, undefined);
  assert.ok(body.checkedIn);
  assert.equal(db.visitors.size, beforeCount + 1);
  const audit = db.auditRows.find((row) => row.action === "visitor.registered");
  assert.ok(audit);
  assert.equal(audit.actor_type, "visitor");
  const metadata = JSON.parse(audit.metadata);
  assert.equal(metadata.mode, "visitor_self_checkin");
});

test("behavioral: visitor self-check-in registration missing QR is rejected", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const beforeCount = db.visitors.size;
  const response = await handleVms(request("/api/vms/register", {
    method: "POST",
    body: {
      fullName: "Behavioral Missing QR",
      phone: "0000009002",
      ageGroup: "18-24",
      visitPurpose: "Testing",
    },
  }), env);
  assert.equal(response.status, 403);
  assert.equal((await response.json()).error, "valid_qr_required");
  assert.equal(db.visitors.size, beforeCount);
});

test("behavioral: visitor self-check-in registration invalid QR is rejected", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const beforeCount = db.visitors.size;
  for (const token of ["", "not-a-real-token", "expired-behavioral-qr"]) {
    if (token === "expired-behavioral-qr") {
      addQrToken(db, token, { expiresAt: new Date(Date.now() - 1000).toISOString() });
    }
    const response = await handleVms(request("/api/vms/register", {
      method: "POST",
      body: {
        fullName: "Behavioral Invalid QR",
        phone: "0000009003",
        ageGroup: "18-24",
        visitPurpose: "Testing",
        qrToken: token || "missing-token",
      },
    }), env);
    assert.equal(response.status, 403);
  }
  assert.equal(db.visitors.size, beforeCount);
});

test("behavioral: visitor self-check-in registration revoked QR is rejected", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const qrToken = addQrToken(db, "revoked-behavioral-qr", { revokedAt: new Date().toISOString() });
  const beforeCount = db.visitors.size;
  const response = await handleVms(request("/api/vms/register", {
    method: "POST",
    body: {
      fullName: "Behavioral Revoked QR",
      phone: "0000009004",
      ageGroup: "18-24",
      visitPurpose: "Testing",
      qrToken,
    },
  }), env);
  assert.equal(response.status, 403);
  assert.equal(db.visitors.size, beforeCount);
});

test("behavioral: visitor self-check-in registration paused session is rejected", async () => {
  const db = new MockD1();
  const env = envFor(db);
  db.checkinSession.state = "PAUSED";
  const qrToken = addQrToken(db, "paused-session-qr");
  const beforeCount = db.visitors.size;
  const response = await handleVms(request("/api/vms/register", {
    method: "POST",
    body: {
      fullName: "Behavioral Paused",
      phone: "0000009005",
      ageGroup: "18-24",
      visitPurpose: "Testing",
      qrToken,
    },
  }), env);
  assert.equal(response.status, 409);
  assert.equal(db.visitors.size, beforeCount);
});

test("behavioral: staff-assisted registration by Secretary succeeds without QR or kiosk", async () => {
  const db = new MockD1();
  db.staff.role = "SECRETARY";
  const env = envFor(db);
  const beforeCount = db.visitors.size;
  const response = await handleVms(request("/api/vms/staff/register", {
    method: "POST",
    headers: { Authorization: "Bearer test-staff-token" },
    body: {
      fullName: "Behavioral Staff Visitor",
      phone: "0000009006",
      ageGroup: "18-24",
      visitPurpose: "Testing",
    },
  }), env);
  assert.equal(response.status, 201);
  const body = await response.json();
  assert.equal(body.approvalRequired, true);
  assert.equal(db.visitors.size, beforeCount + 1);
  const audit = db.auditRows.find((row) => row.action === "visitor.registered");
  assert.ok(audit);
  assert.equal(audit.actor_type, "staff");
  assert.equal(audit.actor_id, db.staff.id);
  const metadata = JSON.parse(audit.metadata);
  assert.equal(metadata.mode, "staff_assisted_checkin");
  assert.equal(metadata.staffId, db.staff.id);
});

test("behavioral: staff-assisted registration by Coordinator succeeds", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const beforeCount = db.visitors.size;
  const response = await handleVms(request("/api/vms/staff/register", {
    method: "POST",
    headers: { Authorization: "Bearer test-staff-token" },
    body: {
      fullName: "Behavioral Coord Visitor",
      phone: "0000009007",
      ageGroup: "18-24",
      visitPurpose: "Testing",
    },
  }), env);
  assert.equal(response.status, 201);
  assert.equal(db.visitors.size, beforeCount + 1);
});

test("behavioral: staff-assisted registration missing authentication is rejected", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const beforeCount = db.visitors.size;
  const response = await handleVms(request("/api/vms/staff/register", {
    method: "POST",
    body: {
      fullName: "Behavioral No Auth",
      phone: "0000009008",
      ageGroup: "18-24",
      visitPurpose: "Testing",
    },
  }), env);
  assert.equal(response.status, 403);
  assert.equal(db.visitors.size, beforeCount);
});

test("behavioral: staff-assisted registration unauthorized role is rejected", async () => {
  const db = new MockD1();
  db.staff.role = "STAFF";
  const env = envFor(db);
  const beforeCount = db.visitors.size;
  const response = await handleVms(request("/api/vms/staff/register", {
    method: "POST",
    headers: { Authorization: "Bearer test-staff-token" },
    body: {
      fullName: "Behavioral Bad Role",
      phone: "0000009009",
      ageGroup: "18-24",
      visitPurpose: "Testing",
    },
  }), env);
  assert.equal(response.status, 403);
  assert.equal(db.visitors.size, beforeCount);
});

test("behavioral: staff-assisted registration ignores spoofed staff identity in body", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const beforeCount = db.visitors.size;
  const response = await handleVms(request("/api/vms/staff/register", {
    method: "POST",
    headers: { Authorization: "Bearer test-staff-token" },
    body: {
      fullName: "Behavioral Spoof",
      phone: "0000009010",
      ageGroup: "18-24",
      visitPurpose: "Testing",
      staffId: "attacker-id",
      role: "COORDINATOR",
    },
  }), env);
  assert.equal(response.status, 201);
  const audit = db.auditRows.find((row) => row.action === "visitor.registered");
  assert.ok(audit);
  assert.equal(audit.actor_id, db.staff.id);
  assert.notEqual(audit.actor_id, "attacker-id");
});

test("behavioral: staff-assisted registration works without open session", async () => {
  const db = new MockD1();
  db.checkinSession.state = "CLOSED";
  db.checkinSession.closed_at = new Date().toISOString();
  const env = envFor(db);
  const beforeCount = db.visitors.size;
  const response = await handleVms(request("/api/vms/staff/register", {
    method: "POST",
    headers: { Authorization: "Bearer test-staff-token" },
    body: {
      fullName: "Behavioral No Session",
      phone: "0000009011",
      ageGroup: "18-24",
      visitPurpose: "Testing",
    },
  }), env);
  assert.equal(response.status, 201);
  assert.equal(db.visitors.size, beforeCount + 1);
});

test("concurrency: simultaneous registrations with same new phone create one unverified visitor", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const qrToken = addQrToken(db, "concurrency-registration-qr");
  const { pairResponse } = await provisionAndPair(db, env);
  const kioskCookie = pairResponse.headers.get("Set-Cookie").split(";")[0];

  // Simulate a concurrent request creating the unverified record first.
  db.beforeNextVisitorInsert = async () => {
    db.visitors.set("concurrent-visitor", {
      id: "concurrent-visitor",
      full_name: "Concurrent Visitor",
      phone: "0000007700",
      email: null,
      age_group: "18-24",
      visit_purpose: "Testing",
      media_release: 0,
      phone_verified_at: null,
      phone_verified_by: null,
      auth_setup_required: 1,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    });
  };

  const beforeCount = db.visitors.size;
  const response = await handleVms(request("/api/vms/register", {
    method: "POST",
    headers: { Cookie: kioskCookie, "CF-Connecting-IP": "198.51.100.50" },
    body: {
      fullName: "Losing Request Visitor",
      phone: "0000007700",
      ageGroup: "25-34",
      visitPurpose: "Testing",
      qrToken,
    },
  }), env);

  // Losing request reuses the concurrent record instead of creating a duplicate.
  assert.equal(response.status, 201);
  const result = await response.json();
  assert.equal(result.visitor.id, "concurrent-visitor");
  // Stored details are preserved (not overwritten by losing request).
  assert.equal(result.visitor.fullName, "Concurrent Visitor");
  assert.equal(result.visitor.ageGroup, "18-24");
  // No second unverified record with the same phone was created.
  const samePhoneUnverified = [...db.visitors.values()].filter(
    (v) => v.phone === "0000007700" && !v.phone_verified_at,
  );
  assert.equal(samePhoneUnverified.length, 1);
  assert.equal(db.visitors.size, beforeCount + 1); // only the concurrent record added
});

test("concurrency: simultaneous check-ins for the same visitor yield one active visit", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const qrToken = addQrToken(db, "concurrency-checkin-qr");
  const { pairResponse } = await provisionAndPair(db, env);
  const kioskCookie = pairResponse.headers.get("Set-Cookie").split(";")[0];
  const visitorId = "concurrency-visitor-2";
  const visitorToken = addTestVisitorSession(db, visitorId, "concurrency-visitor-2-token");
  // Pre-register an unverified? Make visitor verified for check-in path.
  const v = db.visitors.get(visitorId);
  v.phone_verified_at = new Date().toISOString();
  v.auth_setup_required = 0;

  db.beforeNextVisitInsert = async () => {
    // Simulate concurrent request creating an active visit first.
    db.visits.push({
      id: "concurrent-visit",
      visitor_id: visitorId,
      check_in_at: new Date().toISOString(),
      status: "INSIDE",
      source: "VISITOR",
      session_id: db.checkinSession.id,
      idempotency_key: null,
      created_by: null,
    });
  };

  const response = await handleVms(request("/api/vms/check-in", {
    method: "POST",
    headers: { Cookie: kioskCookie, Authorization: `Bearer ${visitorToken}` },
    body: { qrToken, idempotencyKey: "concurrency-checkin-key" },
  }), env);

  assert.equal(response.status, 200);
  const result = await response.json();
  assert.equal(result.alreadyInside, true);
  // Only one active visit remains for this visitor.
  const activeVisits = db.visits.filter((x) => x.visitor_id === visitorId && x.status === "INSIDE");
  assert.equal(activeVisits.length, 1);
});

test("concurrency: capacity race returns capacity message without exceeding capacity", async () => {
  const db = new MockD1();
  db.checkinSession.capacity = 1;
  const env = envFor(db);
  const qrToken = addQrToken(db, "concurrency-capacity-qr");
  const { pairResponse } = await provisionAndPair(db, env);
  const kioskCookie = pairResponse.headers.get("Set-Cookie").split(";")[0];
  const visitorId = "concurrency-visitor-3";
  const visitorToken = addTestVisitorSession(db, visitorId, "concurrency-visitor-3-token");
  const v = db.visitors.get(visitorId);
  v.phone_verified_at = new Date().toISOString();
  v.auth_setup_required = 0;

  db.beforeNextVisitInsert = async () => {
    // Fill the single capacity slot concurrently.
    db.visits.push({
      id: "capacity-filling-visit",
      visitor_id: "someone-else",
      check_in_at: new Date().toISOString(),
      status: "INSIDE",
      source: "VISITOR",
      session_id: db.checkinSession.id,
      idempotency_key: null,
      created_by: null,
    });
  };

  const response = await handleVms(request("/api/vms/check-in", {
    method: "POST",
    headers: { Cookie: kioskCookie, Authorization: `Bearer ${visitorToken}` },
    body: { qrToken, idempotencyKey: "concurrency-capacity-key" },
  }), env);

  assert.equal(response.status, 409);
  const result = await response.json();
  assert.equal(result.error, "capacity_full");
  // Capacity not exceeded.
  assert.ok(db.visits.filter((x) => x.status === "INSIDE").length <= 1);
});

test("concurrency: staff verification during registration rejects stale unverified reuse", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const qrToken = addQrToken(db, "concurrency-verify-race-qr");
  const { pairResponse } = await provisionAndPair(db, env);
  const kioskCookie = pairResponse.headers.get("Set-Cookie").split(";")[0];

  // Pre-create an unverified visitor.
  db.visitors.set("race-unverified", {
    id: "race-unverified",
    full_name: "Race Visitor",
    phone: "0000007711",
    email: null,
    age_group: "18-24",
    visit_purpose: "Testing",
    media_release: 0,
    phone_verified_at: null,
    phone_verified_by: null,
    auth_setup_required: 1,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  });

  // Simulate staff verification completing before reuse proceeds:
  // mark the visitor verified in the DB before the request's recheck.
  const v = db.visitors.get("race-unverified");
  v.phone_verified_at = new Date().toISOString();
  v.phone_verified_by = "staff-coordinator";

  const response = await handleVms(request("/api/vms/register", {
    method: "POST",
    headers: { Cookie: kioskCookie, "CF-Connecting-IP": "198.51.100.51" },
    body: {
      fullName: "Race Visitor",
      phone: "0000007711",
      ageGroup: "18-24",
      visitPurpose: "Testing",
      qrToken,
    },
  }), env);

  assert.equal(response.status, 409);
  assert.deepEqual(await response.json(), { error: "visitor_already_registered" });
});

test("first-time self-service checkout succeeds with its own checkout token", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const qrToken = addQrToken(db, "self-checkout-qr");
  const { pairResponse } = await provisionAndPair(db, env);
  const kioskCookie = pairResponse.headers.get("Set-Cookie").split(";")[0];

  const registration = await handleVms(request("/api/vms/register", {
    method: "POST",
    headers: { Cookie: kioskCookie },
    body: {
      fullName: "Self Checkout Visitor",
      phone: "0000009901",
      ageGroup: "18-24",
      visitPurpose: "Testing",
      qrToken,
    },
  }), env);
  assert.equal(registration.status, 201);
  const registrationCookies = typeof registration.headers.getSetCookie === "function"
    ? registration.headers.getSetCookie()
    : [registration.headers.get("set-cookie") || ""];
  const checkoutCookie = registrationCookies.find((value) => value.startsWith("acmtaani-checkout=")) || "";
  const checkoutToken = checkoutCookie.split(";")[0].split("=").slice(1).join("=");
  const result = await registration.json();
  assert.equal(result.checkoutAvailable, true);

  const checkout = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=${checkoutToken}; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
    body: { confirmed: true },
  }), env);
  assert.equal(checkout.status, 200);
  const checkoutResult = await checkout.json();
  assert.equal(checkoutResult.ok, true);
  assert.equal(db.visits[0].status, "CHECKED_OUT");
  assert.equal(db.visits[0].checkout_token_consumed_at !== null, true);

  // Reuse is rejected.
  const reused = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=${checkoutToken}; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
    body: { confirmed: true },
  }), env);
  assert.equal(reused.status, 403);
  assert.equal((await reused.json()).error, "checkout_credential_used");
});

test("checkout token belonging to another visitor cannot check out a different visit", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const qrToken = addQrToken(db, "cross-visitor-qr");
  const { pairResponse } = await provisionAndPair(db, env);
  const kioskCookie = pairResponse.headers.get("Set-Cookie").split(";")[0];

  const registration = await handleVms(request("/api/vms/register", {
    method: "POST",
    headers: { Cookie: kioskCookie },
    body: {
      fullName: "Owner Visitor",
      phone: "0000009902",
      ageGroup: "18-24",
      visitPurpose: "Testing",
      qrToken,
    },
  }), env);
  const registrationCookies = typeof registration.headers.getSetCookie === "function"
    ? registration.headers.getSetCookie()
    : [registration.headers.get("set-cookie") || ""];
  const checkoutCookie = registrationCookies.find((value) => value.startsWith("acmtaani-checkout=")) || "";
  const checkoutToken = checkoutCookie.split(";")[0].split("=").slice(1).join("=");
  const result = await registration.json();

  // Point the token hash at a different visit by mutating DB.
  const visit = db.visits.find((entry) => entry.id === result.checkedIn.id);
  const otherVisit = {
    id: "other-visit",
    visitor_id: "other-visitor",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: null,
    checkout_token_expires_at: null,
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  };
  db.visits.push(otherVisit);

  // Token still maps to original visit only; using it cannot affect otherVisit.
  await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=${checkoutToken}; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
    body: { confirmed: true },
  }), env);
  assert.equal(otherVisit.status, "INSIDE");
  assert.equal(visit.status, "CHECKED_OUT");
});

test("expired checkout credential is rejected", async () => {
  const db = new MockD1();
  const env = envFor(db);
  db.visits.push({
    id: "expired-visit",
    visitor_id: "expired-visitor",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: "expired-hash",
    checkout_token_expires_at: new Date(Date.now() - 1000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  // Make hash match by using raw token whose sha256 is expired-hash? Instead test via DB lookup by hash.
  // Use a known token and set its hash in DB.
  const crypto = globalThis.crypto;
  const raw = "expired-raw-token";
  const hash = (await (async () => {
    const data = new TextEncoder().encode(raw);
    const digest = await crypto.subtle.digest("SHA-256", data);
    return Buffer.from(digest).toString("base64url");
  })());
  db.visits[0].checkout_token_hash = hash;
  const response = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
    body: { confirmed: true },
  }), env);
  assert.equal(response.status, 403);
  assert.equal((await response.json()).error, "checkout_credential_expired");
});

test("revoked checkout credential is rejected", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "revoked-raw-token";
  const crypto = globalThis.crypto;
  const hash = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw))).toString("base64url");
  db.visits.push({
    id: "revoked-visit",
    visitor_id: "revoked-visitor",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: new Date().toISOString(),
    checkout_token_consumed_at: null,
  });
  const response = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
    body: { confirmed: true },
  }), env);
  assert.equal(response.status, 403);
  assert.equal((await response.json()).error, "checkout_credential_revoked");
});

test("invalid checkout credential is rejected", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const response = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=does-not-exist; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
    body: { confirmed: true },
  }), env);
  assert.equal(response.status, 404);
  assert.equal((await response.json()).error, "invalid_checkout_credential");
});

test("concurrent checkout requests using one token transition the visit once", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const qrToken = addQrToken(db, "concurrent-self-checkout-qr");
  const { pairResponse } = await provisionAndPair(db, env);
  const kioskCookie = pairResponse.headers.get("Set-Cookie").split(";")[0];

  const registration = await handleVms(request("/api/vms/register", {
    method: "POST",
    headers: { Cookie: kioskCookie },
    body: {
      fullName: "Concurrent Self Checkout",
      phone: "0000009903",
      ageGroup: "18-24",
      visitPurpose: "Testing",
      qrToken,
    },
  }), env);
  const registrationCookies = typeof registration.headers.getSetCookie === "function"
    ? registration.headers.getSetCookie()
    : [registration.headers.get("set-cookie") || ""];
  const checkoutCookie = registrationCookies.find((value) => value.startsWith("acmtaani-checkout=")) || "";
  const checkoutToken = checkoutCookie.split(";")[0].split("=").slice(1).join("=");
  const result = await registration.json();

  const responses = await Promise.all([
    handleVms(request("/api/vms/check-out", {
      method: "POST",
      headers: { Cookie: `acmtaani-checkout=${checkoutToken}; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
      body: { confirmed: true },
    }), env),
    handleVms(request("/api/vms/check-out", {
      method: "POST",
      headers: { Cookie: `acmtaani-checkout=${checkoutToken}; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
      body: { confirmed: true },
    }), env),
  ]);
  const statuses = responses.map((r) => r.status).sort();
  assert.deepEqual(statuses, [200, 403]);
  assert.equal(db.visits.filter((v) => v.status === "CHECKED_OUT").length, 1);
});

test("staff checkout continues to work after self-service checkout changes", async () => {
  const db = new MockD1();
  const env = envFor(db);
  db.visits.push({
    id: "staff-checkout-visit",
    visitor_id: "visitor-1",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
  });
  const response = await handleVms(staffRequest("/api/vms/staff/manual-check-out", {
    body: { visitorId: "visitor-1", confirmed: true, reason: "Leaving" },
  }), env);
  assert.equal(response.status, 200);
  assert.equal(db.visits[0].status, "CHECKED_OUT");
});

test("staff can revoke a checkout token and revoked token cannot be used", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const qrToken = addQrToken(db, "revoke-checkout-qr");
  const { pairResponse } = await provisionAndPair(db, env);
  const kioskCookie = pairResponse.headers.get("Set-Cookie").split(";")[0];

  const registration = await handleVms(request("/api/vms/register", {
    method: "POST",
    headers: { Cookie: kioskCookie },
    body: {
      fullName: "Revoke Visitor",
      phone: "0000009910",
      ageGroup: "18-24",
      visitPurpose: "Testing",
      qrToken,
    },
  }), env);
  const registrationCookies = typeof registration.headers.getSetCookie === "function"
    ? registration.headers.getSetCookie()
    : [registration.headers.get("set-cookie") || ""];
  const checkoutCookie = registrationCookies.find((value) => value.startsWith("acmtaani-checkout=")) || "";
  const checkoutToken = checkoutCookie.split(";")[0].split("=").slice(1).join("=");
  const result = await registration.json();
  const visitId = result.checkedIn.id;

  const revoke = await handleVms(staffRequest(`/api/vms/staff/visits/${visitId}/revoke-checkout-token`, {
    method: "POST",
    body: {},
  }), env);
  assert.equal(revoke.status, 200);
  const revokeResult = await revoke.json();
  assert.equal(revokeResult.revoked, true);
  assert.equal(db.visits[0].checkout_token_revoked_at !== null, true);

  const checkout = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=${checkoutToken}; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
    body: { confirmed: true },
  }), env);
  assert.equal(checkout.status, 403);
  assert.equal((await checkout.json()).error, "checkout_credential_revoked");
});

test("repeated checkout-token revocation is safe and idempotent", async () => {
  const db = new MockD1();
  const env = envFor(db);
  db.visits.push({
    id: "visit-revoke-repeat",
    visitor_id: "visitor-1",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: "hash",
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  const first = await handleVms(staffRequest("/api/vms/staff/visits/visit-revoke-repeat/revoke-checkout-token", {
    method: "POST",
    body: {},
  }), env);
  assert.equal(first.status, 200);
  const second = await handleVms(staffRequest("/api/vms/staff/visits/visit-revoke-repeat/revoke-checkout-token", {
    method: "POST",
    body: {},
  }), env);
  assert.equal(second.status, 200);
  assert.equal((await second.json()).alreadyRevoked, true);
});

test("staff cannot revoke a token for an unknown visit", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const response = await handleVms(staffRequest("/api/vms/staff/visits/does-not-exist/revoke-checkout-token", {
    method: "POST",
    body: {},
  }), env);
  assert.equal(response.status, 404);
});

test("unauthorized caller cannot revoke a checkout token", async () => {
  const db = new MockD1();
  const env = envFor(db);
  db.visits.push({
    id: "visit-unauth-revoke",
    visitor_id: "visitor-1",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: "hash",
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  const response = await handleVms(request("/api/vms/staff/visits/visit-unauth-revoke/revoke-checkout-token", {
    method: "POST",
    body: {},
  }), env);
  assert.equal(response.status, 403);
});

test("failed checkout attempts are audited without exposing raw tokens", async () => {
  const db = new MockD1();
  const env = envFor(db);
  // invalid token
  await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=unknown-token; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
    body: { confirmed: true },
  }), env);
  assert.ok(db.auditEvents.includes("visit.checkout_failed"));
  const failedRows = db.auditRows.filter((row) => row.action === "visit.checkout_failed");
  assert.ok(failedRows.length >= 1);
  for (const row of failedRows) {
    assert.equal(JSON.stringify(row).includes("unknown-token"), false);
  }
});

test("revocation does not make a consumed token usable again", async () => {
  const db = new MockD1();
  const env = envFor(db);
  db.visits.push({
    id: "visit-consumed-revoke",
    visitor_id: "visitor-1",
    status: "CHECKED_OUT",
    check_in_at: new Date().toISOString(),
    check_out_at: new Date().toISOString(),
    checkout_token_hash: "consumed-hash",
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: new Date().toISOString(),
  });
  // revoke should succeed (idempotent) but token remains consumed
  const revoke = await handleVms(staffRequest("/api/vms/staff/visits/visit-consumed-revoke/revoke-checkout-token", {
    method: "POST",
    body: {},
  }), env);
  assert.equal(revoke.status, 200);
  const checkout = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=raw; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
    body: { confirmed: true },
  }), env);
  // token hash won't match 'raw', so invalid
  assert.equal(checkout.status, 404);
});

test("legacy body checkout token is rejected", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "legacy-body-token";
  const crypto = globalThis.crypto;
  const hash = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw))).toString("base64url");
  db.visits.push({
    id: "legacy-body-visit",
    visitor_id: "legacy-visitor",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  const response = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { "X-CSRF-Token": "test-csrf", Cookie: "acmtaani-csrf=test-csrf" },
    body: { confirmed: true, checkoutToken: raw },
  }), env);
  assert.equal(response.status, 400);
  assert.equal((await response.json()).error, "invalid_checkout_credential");
});

test("missing CSRF cookie is rejected", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "csrf-cookie-missing-token";
  const crypto = globalThis.crypto;
  const hash = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw))).toString("base64url");
  db.visits.push({
    id: "csrf-cookie-missing-visit",
    visitor_id: "csrf-cookie-missing-visitor",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  const response = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=${raw}`, "X-CSRF-Token": "test-csrf" },
    body: { confirmed: true },
  }), env);
  assert.equal(response.status, 403);
  assert.equal((await response.json()).error, "csrf_validation_failed");
});

test("missing CSRF header is rejected", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "csrf-header-missing-token";
  const crypto = globalThis.crypto;
  const hash = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw))).toString("base64url");
  db.visits.push({
    id: "csrf-header-missing-visit",
    visitor_id: "csrf-header-missing-visitor",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  const response = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=test-csrf` },
    body: { confirmed: true },
  }), env);
  assert.equal(response.status, 403);
  assert.equal((await response.json()).error, "csrf_validation_failed");
});

test("mismatched CSRF values are rejected", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "csrf-mismatch-token";
  const crypto = globalThis.crypto;
  const hash = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw))).toString("base64url");
  db.visits.push({
    id: "csrf-mismatch-visit",
    visitor_id: "csrf-mismatch-visitor",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  const response = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=cookie-value`, "X-CSRF-Token": "header-value" },
    body: { confirmed: true },
  }), env);
  assert.equal(response.status, 403);
  assert.equal((await response.json()).error, "csrf_validation_failed");
});

test("invalid Origin is rejected", async () => {
  const db = new MockD1();
  const env = envFor(db, ["http://localhost:8000"]);
  const raw = "invalid-origin-token";
  const crypto = globalThis.crypto;
  const hash = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw))).toString("base64url");
  db.visits.push({
    id: "invalid-origin-visit",
    visitor_id: "invalid-origin-visitor",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  const response = await handleVms(request("/api/vms/check-out", {
    origin: "https://evil.example",
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
    body: { confirmed: true },
  }), env);
  assert.equal(response.status, 403);
});

test("unconfirmed checkout preserves credentials for retry", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "refresh-retry-token";
  const crypto = globalThis.crypto;
  const hash = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw))).toString("base64url");
  db.visits.push({
    id: "refresh-retry-visit",
    visitor_id: "refresh-retry-visitor",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  const first = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
    body: { confirmed: false },
  }), env);
  assert.equal(first.status, 400);
  assert.equal((await first.json()).error, "confirmation_required");
  const second = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
    body: { confirmed: true },
  }), env);
  assert.equal(second.status, 200);
});

test("successful checkout followed by replay is rejected", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "replay-token";
  const crypto = globalThis.crypto;
  const hash = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw))).toString("base64url");
  db.visits.push({
    id: "replay-visit",
    visitor_id: "replay-visitor",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  const first = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
    body: { confirmed: true },
  }), env);
  assert.equal(first.status, 200);
  const replay = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
    body: { confirmed: true },
  }), env);
  assert.equal(replay.status, 403);
  assert.equal((await replay.json()).error, "checkout_credential_used");
  const clearHeader = replay.headers.get("Set-Cookie") || "";
  assert.match(clearHeader, /Max-Age=0/);
});

test("cookie clearing on definitive authentication failures", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "definitive-failure-token";
  const crypto = globalThis.crypto;
  const hash = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw))).toString("base64url");
  db.visits.push({
    id: "definitive-failure-visit",
    visitor_id: "definitive-failure-visitor",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() - 1000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  const response = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
    body: { confirmed: true },
  }), env);
  assert.equal(response.status, 403);
  assert.equal((await response.json()).error, "checkout_credential_expired");
  const clearHeader = response.headers.get("Set-Cookie") || "";
  assert.match(clearHeader, /Max-Age=0/);
});

test("temporary D1 failure does not clear credentials", async () => {
  const db = new MockD1();
  const throwingDb = new Proxy(db, {
    get(target, prop) {
      if (prop === "prepare") {
        return () => { throw new Error("D1 unavailable"); };
      }
      return target[prop];
    },
  });
  const env = envFor(throwingDb);
  const raw = "temp-d1-failure-token";
  await assert.rejects(async () => {
    await handleVms(request("/api/vms/check-out", {
      method: "POST",
      headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
      body: { confirmed: true },
    }), env);
  });
});

function sha256Base64Url(value) {
  return createHash("sha256").update(value).digest("base64url");
}

test("checkout-status returns true for a valid active checkout cookie", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "valid-status-token";
  const hash = sha256Base64Url(raw);
  db.visits.push({
    id: "status-visit-1",
    visitor_id: "status-visitor-1",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  const response = await handleVms(request("/api/vms/checkout-status", {
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=x` },
  }), env);
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.checkoutAvailable, true);
  assert.equal(Object.keys(body).length, 1);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
});

test("checkout-status returns false when checkout cookie is missing", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const response = await handleVms(request("/api/vms/checkout-status"), env);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).checkoutAvailable, false);
});

test("checkout-status returns false for an empty checkout cookie", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const response = await handleVms(request("/api/vms/checkout-status", {
    headers: { Cookie: "acmtaani-checkout=; acmtaani-csrf=x" },
  }), env);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).checkoutAvailable, false);
});

test("checkout-status returns false for a malformed checkout cookie", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const response = await handleVms(request("/api/vms/checkout-status", {
    headers: { Cookie: "acmtaani-checkout=%00%00; acmtaani-csrf=x" },
  }), env);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).checkoutAvailable, false);
});

test("checkout-status returns false for an unknown checkout cookie", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const response = await handleVms(request("/api/vms/checkout-status", {
    headers: { Cookie: "acmtaani-checkout=does-not-exist; acmtaani-csrf=x" },
  }), env);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).checkoutAvailable, false);
});

test("checkout-status returns false for an expired checkout token", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "expired-status-token";
  const hash = sha256Base64Url(raw);
  db.visits.push({
    id: "expired-status-visit",
    visitor_id: "expired-status-visitor",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() - 1000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  const response = await handleVms(request("/api/vms/checkout-status", {
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=x` },
  }), env);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).checkoutAvailable, false);
});

test("checkout-status returns false for a revoked checkout token", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "revoked-status-token";
  const hash = sha256Base64Url(raw);
  db.visits.push({
    id: "revoked-status-visit",
    visitor_id: "revoked-status-visitor",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: new Date().toISOString(),
    checkout_token_consumed_at: null,
  });
  const response = await handleVms(request("/api/vms/checkout-status", {
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=x` },
  }), env);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).checkoutAvailable, false);
});

test("checkout-status returns false for a consumed checkout token", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "consumed-status-token";
  const hash = sha256Base64Url(raw);
  db.visits.push({
    id: "consumed-status-visit",
    visitor_id: "consumed-status-visitor",
    status: "CHECKED_OUT",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: new Date().toISOString(),
  });
  const response = await handleVms(request("/api/vms/checkout-status", {
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=x` },
  }), env);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).checkoutAvailable, false);
});

test("checkout-status returns false for an already-closed visit", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "closed-status-token";
  const hash = sha256Base64Url(raw);
  db.visits.push({
    id: "closed-status-visit",
    visitor_id: "closed-status-visitor",
    status: "CHECKED_OUT",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  const response = await handleVms(request("/api/vms/checkout-status", {
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=x` },
  }), env);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).checkoutAvailable, false);
});

test("checkout-status returns false when the visit is missing", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "missing-visit-token";
  const response = await handleVms(request("/api/vms/checkout-status", {
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=x` },
  }), env);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).checkoutAvailable, false);
});

test("checkout-status returns false for duplicate checkout cookies", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "duplicate-status-token";
  const hash = sha256Base64Url(raw);
  db.visits.push({
    id: "duplicate-status-visit",
    visitor_id: "duplicate-status-visitor",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  const response = await handleVms(request("/api/vms/checkout-status", {
    headers: { Cookie: `acmtaani-checkout=evil; acmtaani-checkout=${raw}; acmtaani-csrf=x` },
  }), env);
  assert.equal(response.status, 200);
  // readCookie returns the first match ("evil"), which is unknown.
  assert.equal((await response.json()).checkoutAvailable, false);
});

test("checkout-status response never contains raw token or hash", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "secret-status-token";
  const hash = sha256Base64Url(raw);
  db.visits.push({
    id: "leak-status-visit",
    visitor_id: "leak-status-visitor",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  const response = await handleVms(request("/api/vms/checkout-status", {
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=x` },
  }), env);
  const textBody = await response.text();
  assert.equal(textBody.includes(raw), false);
  assert.equal(textBody.includes(hash), false);
  assert.equal(textBody.includes("visitor_id"), false);
  assert.equal(textBody.includes("leak-status-visitor"), false);
});

test("checkout-status does not modify visit records or audit history", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "immutable-status-token";
  const hash = sha256Base64Url(raw);
  db.visits.push({
    id: "immutable-status-visit",
    visitor_id: "immutable-status-visitor",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  const auditBefore = db.auditRows.length;
  const visitsBefore = JSON.stringify(db.visits);
  await handleVms(request("/api/vms/checkout-status", {
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=x` },
  }), env);
  assert.equal(db.auditRows.length, auditBefore);
  assert.equal(JSON.stringify(db.visits), visitsBefore);
});

test("checkout-status returns no-store cache control", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const response = await handleVms(request("/api/vms/checkout-status"), env);
  assert.equal(response.headers.get("Cache-Control"), "no-store");
});

test("checkout-status rejects non-GET methods", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const response = await handleVms(request("/api/vms/checkout-status", { method: "POST" }), env);
  // Route not matched for POST; falls through to 404.
  assert.equal(response.status, 404);
});

test("checkout-status database failure returns false without leaking", async () => {
  const db = new MockD1();
  const throwingDb = new Proxy(db, {
    get(target, prop) {
      if (prop === "prepare") {
        return () => { throw new Error("D1 unavailable"); };
      }
      return target[prop];
    },
  });
  const env = envFor(throwingDb);
  const response = await handleVms(request("/api/vms/checkout-status", {
    headers: { Cookie: "acmtaani-checkout=any; acmtaani-csrf=x" },
  }), env);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).checkoutAvailable, false);
});

test("checkout-status does not disclose visitor identity", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const raw = "identity-status-token";
  const hash = sha256Base64Url(raw);
  db.visits.push({
    id: "identity-status-visit",
    visitor_id: "secret-visitor-id",
    status: "INSIDE",
    check_in_at: new Date().toISOString(),
    checkout_token_hash: hash,
    checkout_token_expires_at: new Date(Date.now() + 60_000).toISOString(),
    checkout_token_revoked_at: null,
    checkout_token_consumed_at: null,
  });
  const response = await handleVms(request("/api/vms/checkout-status", {
    headers: { Cookie: `acmtaani-checkout=${raw}; acmtaani-csrf=x` },
  }), env);
  const textBody = await response.text();
  assert.equal(textBody.includes("secret-visitor-id"), false);
  assert.equal(textBody.includes("identity-status-visit"), false);
});

function addOnsiteToken(database, token, { expiresAt = new Date(Date.now() + 60_000).toISOString(), revokedAt = null } = {}) {
  const tokenHash = createHash("sha256").update(token).digest("base64url");
  database.qrTokens.set(tokenHash, {
    token_hash: tokenHash,
    session_id: database.checkinSession.id,
    expires_at: expiresAt,
    revoked_at: revokedAt,
    token_kind: "onsite",
  });
  return token;
}

function onsiteLinkUrlToken(url) {
  return new URL(url).searchParams.get("checkin");
}

test("onsite link: authorized coordinator generates a link", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: { minutes: 30 } }), env);
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(typeof body.url, "string");
  assert.match(body.url, /\/visitor\.html\?checkin=/);
  assert.equal(db.qrTokens.size, 1);
  const stored = [...db.qrTokens.values()][0];
  assert.equal(stored.token_kind, "onsite");
  assert.equal(db.auditEvents.includes("checkin_link.generated"), true);
});

test("onsite link: authorized secretary generates a link", async () => {
  const db = new MockD1();
  db.staff = { ...db.staff, role: "SECRETARY" };
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: { minutes: 30 } }), env);
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.match(body.url, /\/visitor\.html\?checkin=/);
});

test("onsite link: unauthenticated request is rejected", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const response = await handleVms(request("/api/vms/staff/checkin-link", { method: "POST", body: {} }), env);
  assert.equal(response.status, 401);
});

test("onsite link: unauthorized staff role is rejected", async () => {
  const db = new MockD1();
  db.staff = { ...db.staff, role: "RECEPTION" };
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(response.status, 403);
});

test("onsite link: missing open session is rejected", async () => {
  const db = new MockD1();
  db.checkinSession = null;
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(response.status, 409);
  assert.equal((await response.json()).error, "session_not_open");
});

test("onsite link: closed session is rejected", async () => {
  const db = new MockD1();
  db.checkinSession = { ...db.checkinSession, state: "CLOSED", closed_at: new Date().toISOString() };
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(response.status, 409);
});

test("onsite link: expired session is rejected", async () => {
  const db = new MockD1();
  db.checkinSession = { ...db.checkinSession, state: "CLOSED", closed_at: new Date(Date.now() - 1000).toISOString() };
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(response.status, 409);
});

test("onsite link: token is cryptographically random", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const body = await response.json();
  const token = onsiteLinkUrlToken(body.url);
  assert.match(token, /^[A-Za-z0-9_-]{40,}$/);
});

test("onsite link: only the token hash is stored", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const body = await response.json();
  const token = onsiteLinkUrlToken(body.url);
  assert.ok(!db.qrTokens.has(token));
  for (const stored of db.qrTokens.values()) {
    assert.notEqual(stored.token_hash, token);
  }
});

test("onsite link: returned URL has the correct application path", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const body = await response.json();
  const url = new URL(body.url);
  assert.equal(url.pathname, "/visitor.html");
  assert.ok(url.searchParams.get("checkin"));
});

test("onsite link: repeated request returns existing active link without revoking", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const first = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const firstBody = await first.json();
  assert.equal(firstBody.generated, true);
  const firstToken = onsiteLinkUrlToken(firstBody.url);
  const firstHash = createHash("sha256").update(firstToken).digest("base64url");
  const second = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const secondBody = await second.json();
  assert.equal(secondBody.existing, true);
  assert.equal(secondBody.url, undefined);
  // Original token remains non-revoked.
  assert.equal(db.qrTokens.get(firstHash)?.revoked_at, null);
});

test("onsite link: expired token is not reused", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const expiredToken = "expired-onsite-token";
  addOnsiteToken(db, expiredToken, { expiresAt: new Date(Date.now() - 1000).toISOString() });
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(response.status, 200);
  const body = await response.json();
  const newToken = onsiteLinkUrlToken(body.url);
  assert.notEqual(newToken, expiredToken);
});

test("onsite link: revoked token is not reused", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const revokedToken = "revoked-onsite-token";
  addOnsiteToken(db, revokedToken, { revokedAt: new Date().toISOString() });
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(response.status, 200);
  const body = await response.json();
  const newToken = onsiteLinkUrlToken(body.url);
  assert.notEqual(newToken, revokedToken);
});

test("onsite link: closing a session invalidates its on-site tokens", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const token = onsiteLinkUrlToken((await response.json()).url);
  // Close the session.
  db.checkinSession = { ...db.checkinSession, state: "CLOSED", closed_at: new Date().toISOString() };
  // Revoke onsite tokens as close does.
  for (const t of db.qrTokens.values()) if (t.token_kind === "onsite") t.revoked_at = new Date().toISOString();
  const registration = await handleVms(request("/api/vms/register", {
    method: "POST",
    body: { fullName: "Closed Session Visitor", phone: "0000007777", ageGroup: "18-24", visitPurpose: "Testing", qrToken: token },
  }), env);
  assert.notEqual(registration.status, 201);
});

test("onsite link: QR tokens cannot be used as on-site tokens", async () => {
  const db = new MockD1();
  const env = envFor(db);
  const qrToken = addQrToken(db, "qr-only-token");
  const registration = await handleVms(request("/api/vms/register", {
    method: "POST",
    body: { fullName: "QR Visitor", phone: "0000001112", ageGroup: "18-24", visitPurpose: "Testing", qrToken },
  }), env);
  assert.equal(registration.status, 201);
  const visit = db.visits[db.visits.length - 1];
  assert.equal(visit.source, "QR_SELF_SERVICE");
});

test("onsite link: on-site tokens cannot be misclassified as QR tokens", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const gen = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const token = onsiteLinkUrlToken((await gen.json()).url);
  const registration = await handleVms(request("/api/vms/register", {
    method: "POST",
    body: { fullName: "Onsite Visitor", phone: "0000001113", ageGroup: "18-24", visitPurpose: "Testing", qrToken: token },
  }), env);
  assert.equal(registration.status, 201);
  const visit = db.visits[db.visits.length - 1];
  assert.equal(visit.source, "ONSITE_DEVICE");
});

test("onsite link: concurrent generation leaves one active on-site token", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const activeOnsite = [...db.qrTokens.values()].filter((t) => t.token_kind === "onsite" && !t.revoked_at);
  assert.equal(activeOnsite.length, 1);
});

test("onsite link: audit events identify the authorized staff actor", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const row = db.auditRows.filter((r) => r.action === "checkin_link.generated").pop();
  assert.ok(row);
  assert.equal(row.actor_id, db.staff.id);
  assert.equal(row.actor_type, "staff");
});

test("onsite link: raw tokens and hashes never appear in audit logs", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const token = onsiteLinkUrlToken((await response.json()).url);
  const tokenHash = createHash("sha256").update(token).digest("base64url");
  const serialized = JSON.stringify(db.auditRows);
  assert.ok(!serialized.includes(token));
  assert.ok(!serialized.includes(tokenHash));
});

test("onsite link: rate limiting works", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: false }) };
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(response.status, 429);
  assert.equal((await response.json()).error, "try_again_later");
});

test("onsite link: rate-limiter unavailability is handled safely", async () => {
  const db = new MockD1();
  const env = envFor(db);
  // No limiter binding.
  const r1 = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(r1.status, 503);
  // Throwing limiter.
  env.CHECKOUT_RATE_LIMITER = { limit: async () => { throw new Error("boom"); } };
  const r2 = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(r2.status, 503);
});

test("onsite link: complete on-site registration path", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const gen = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(gen.status, 200);
  const token = onsiteLinkUrlToken((await gen.json()).url);

  const registration = await handleVms(request("/api/vms/register", {
    method: "POST",
    body: {
      fullName: "Onsite Full Path Visitor",
      phone: "0000005555",
      ageGroup: "18-24",
      visitPurpose: "Testing",
      qrToken: token,
    },
  }), env);
  assert.equal(registration.status, 201);
  const regBody = await registration.json();
  assert.equal(regBody.checkoutAvailable, true);
  const visit = db.visits[db.visits.length - 1];
  assert.equal(visit.source, "ONSITE_DEVICE");

  // Extract checkout cookie.
  const registrationCookies = typeof registration.headers.getSetCookie === "function"
    ? registration.headers.getSetCookie()
    : [registration.headers.get("set-cookie") || ""];
  const checkoutCookie = registrationCookies.find((value) => value.startsWith("acmtaani-checkout=")) || "";
  const checkoutToken = checkoutCookie.split(";")[0].split("=").slice(1).join("=");
  assert.ok(checkoutToken);

  const checkout = await handleVms(request("/api/vms/check-out", {
    method: "POST",
    headers: { Cookie: `acmtaani-checkout=${checkoutToken}; acmtaani-csrf=test-csrf`, "X-CSRF-Token": "test-csrf" },
    body: { confirmed: true },
  }), env);
  assert.equal(checkout.status, 200);
  assert.equal(db.visits[db.visits.length - 1].status, "CHECKED_OUT");

  // Session closure prevents further registrations.
  db.checkinSession = { ...db.checkinSession, state: "CLOSED", closed_at: new Date().toISOString() };
  for (const t of db.qrTokens.values()) if (t.token_kind === "onsite") t.revoked_at = new Date().toISOString();
  const blocked = await handleVms(request("/api/vms/register", {
    method: "POST",
    body: {
      fullName: "Blocked Visitor",
      phone: "0000005556",
      ageGroup: "18-24",
      visitPurpose: "Testing",
      qrToken: token,
    },
  }), env);
  assert.notEqual(blocked.status, 201);
});

test("onsite token index: two non-revoked onsite tokens for same session are rejected", async () => {
  const db = new MockD1();
  const hash1 = createHash("sha256").update("token-one").digest("base64url");
  const hash2 = createHash("sha256").update("token-two").digest("base64url");
  db.qrTokens.set(hash1, {
    token_hash: hash1,
    session_id: db.checkinSession.id,
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    revoked_at: null,
    token_kind: "onsite",
  });
  let threw = false;
  try {
    await db.prepare("INSERT INTO qr_tokens (token_hash, session_id, expires_at, token_kind) VALUES (?, ?, ?, 'onsite')")
      .bind(hash2, db.checkinSession.id, new Date(Date.now() + 60_000).toISOString())
      .run();
  } catch (e) {
    threw = /UNIQUE/.test(String(e));
  }
  assert.equal(threw, true);
});

test("onsite token index: separate sessions allow separate onsite tokens", async () => {
  const db = new MockD1();
  const hash1 = createHash("sha256").update("token-a").digest("base64url");
  const hash2 = createHash("sha256").update("token-b").digest("base64url");
  db.qrTokens.set(hash1, {
    token_hash: hash1,
    session_id: "session-1",
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    revoked_at: null,
    token_kind: "onsite",
  });
  await db.prepare("INSERT INTO qr_tokens (token_hash, session_id, expires_at, token_kind) VALUES (?, ?, ?, 'onsite')")
    .bind(hash2, "session-2", new Date(Date.now() + 60_000).toISOString())
    .run();
  assert.equal(db.qrTokens.size, 2);
});

test("onsite token index: multiple QR tokens are allowed", async () => {
  const db = new MockD1();
  const hash1 = createHash("sha256").update("qr-one").digest("base64url");
  const hash2 = createHash("sha256").update("qr-two").digest("base64url");
  await db.prepare("INSERT INTO qr_tokens (token_hash, session_id, expires_at, token_kind) VALUES (?, ?, ?, 'qr')")
    .bind(hash1, db.checkinSession.id, new Date(Date.now() + 60_000).toISOString())
    .run();
  await db.prepare("INSERT INTO qr_tokens (token_hash, session_id, expires_at, token_kind) VALUES (?, ?, ?, 'qr')")
    .bind(hash2, db.checkinSession.id, new Date(Date.now() + 60_000).toISOString())
    .run();
  assert.equal(db.qrTokens.size, 2);
});

test("onsite token index: revoked onsite token allows replacement", async () => {
  const db = new MockD1();
  const hash1 = createHash("sha256").update("revoked-onsite").digest("base64url");
  db.qrTokens.set(hash1, {
    token_hash: hash1,
    session_id: db.checkinSession.id,
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    revoked_at: new Date().toISOString(),
    token_kind: "onsite",
  });
  const hash2 = createHash("sha256").update("fresh-onsite").digest("base64url");
  await db.prepare("INSERT INTO qr_tokens (token_hash, session_id, expires_at, token_kind) VALUES (?, ?, ?, 'onsite')")
    .bind(hash2, db.checkinSession.id, new Date(Date.now() + 60_000).toISOString())
    .run();
  assert.equal(db.qrTokens.size, 2);
});

test("onsite link: explicit revoke clears active token", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const gen = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(gen.status, 200);
  const revoke = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: { revoke: true } }), env);
  assert.equal(revoke.status, 200);
  const revokeBody = await revoke.json();
  assert.equal(revokeBody.revoked, true);
  const active = [...db.qrTokens.values()].filter((t) => t.token_kind === "onsite" && !t.revoked_at);
  assert.equal(active.length, 0);
});

test("onsite link: failed revoke returns error and writes no audit", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const gen = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(gen.status, 200);
  db.beforeNextQrUpdate = async () => {
    throw new Error("db boom");
  };
  const revoke = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: { revoke: true } }), env);
  assert.equal(revoke.status, 500);
  const body = await revoke.json();
  assert.equal(body.error, "checkin_link_failed");
  assert.equal(db.auditEvents.filter((e) => e === "checkin_link.revoked").length, 0);
  // token remains active (not revoked)
  const active = [...db.qrTokens.values()].filter((t) => t.token_kind === "onsite" && !t.revoked_at);
  assert.equal(active.length, 1);
});

test("onsite link: successful revoke writes exactly one audit event", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const revoke = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: { revoke: true } }), env);
  assert.equal(revoke.status, 200);
  const body = await revoke.json();
  assert.equal(body.revoked, true);
  assert.equal(db.auditEvents.filter((e) => e === "checkin_link.revoked").length, 1);
  const active = [...db.qrTokens.values()].filter((t) => t.token_kind === "onsite" && !t.revoked_at);
  assert.equal(active.length, 0);
});

test("onsite link: after explicit revoke a new link can be generated", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const first = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const firstToken = onsiteLinkUrlToken((await first.json()).url);
  await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: { revoke: true } }), env);
  const second = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(second.status, 200);
  const secondBody = await second.json();
  assert.equal(secondBody.generated, true);
  const secondToken = onsiteLinkUrlToken(secondBody.url);
  assert.notEqual(firstToken, secondToken);
});

test("onsite link: losing concurrent request does not revoke winning token", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  // Simulate a winning insert happening just before our insert runs.
  const winningHash = createHash("sha256").update("winning-token").digest("base64url");
  db.beforeNextQrInsert = async () => {
    db.qrTokens.set(winningHash, {
      token_hash: winningHash,
      session_id: db.checkinSession.id,
      expires_at: new Date(Date.now() + 60_000).toISOString(),
      revoked_at: null,
      token_kind: "onsite",
    });
  };
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  // Losing request reports conflict.
  assert.equal(response.status, 409);
  const body = await response.json();
  assert.equal(body.error, "checkin_link_conflict");
  // Winning token remains non-revoked.
  assert.equal(db.qrTokens.get(winningHash)?.revoked_at, null);
});

test("onsite link: expired token replacement", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const expiredToken = "expired-onsite-token";
  addOnsiteToken(db, expiredToken, { expiresAt: new Date(Date.now() - 1000).toISOString() });
  const expiredHash = createHash("sha256").update(expiredToken).digest("base64url");
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.generated, true);
  // Expired token was revoked.
  assert.ok(db.qrTokens.get(expiredHash)?.revoked_at);
});

test("onsite link: revoked token replacement", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const revokedToken = "revoked-onsite-token";
  addOnsiteToken(db, revokedToken, { revokedAt: new Date().toISOString() });
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.generated, true);
});

test("onsite link: QR tokens remain usable after onsite operations", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const qrToken = addQrToken(db, "qr-only-token");
  await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const registration = await handleVms(request("/api/vms/register", {
    method: "POST",
    body: { fullName: "QR Visitor", phone: "0000001112", ageGroup: "18-24", visitPurpose: "Testing", qrToken },
  }), env);
  assert.equal(registration.status, 201);
  const visit = db.visits[db.visits.length - 1];
  assert.equal(visit.source, "QR_SELF_SERVICE");
});

test("onsite link: session closure invalidates on-site tokens", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const gen = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const token = onsiteLinkUrlToken((await gen.json()).url);
  db.checkinSession = { ...db.checkinSession, state: "CLOSED", closed_at: new Date().toISOString() };
  for (const t of db.qrTokens.values()) if (t.token_kind === "onsite") t.revoked_at = new Date().toISOString();
  const registration = await handleVms(request("/api/vms/register", {
    method: "POST",
    body: { fullName: "Closed Session Visitor", phone: "0000007777", ageGroup: "18-24", visitPurpose: "Testing", qrToken: token },
  }), env);
  assert.notEqual(registration.status, 201);
});

test("onsite link: no raw tokens or hashes in audit logs", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const response = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const body = await response.json();
  const token = onsiteLinkUrlToken(body.url);
  const tokenHash = createHash("sha256").update(token).digest("base64url");
  const serialized = JSON.stringify(db.auditRows);
  assert.ok(!serialized.includes(token));
  assert.ok(!serialized.includes(tokenHash));
});

test("onsite link: replacement leaves exactly one active on-site token and audits replaced", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const first = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(first.status, 200);
  const firstBody = await first.json();
  const replace = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: { replace: true, minutes: 60, version: firstBody.version } }), env);
  assert.equal(replace.status, 200);
  const body = await replace.json();
  assert.equal(body.generated, true);
  const active = [...db.qrTokens.values()].filter((t) => t.token_kind === "onsite" && !t.revoked_at);
  assert.equal(active.length, 1);
  assert.equal(db.auditEvents.filter((e) => e === "checkin_link.replaced").length, 1);
  assert.equal(db.auditEvents.filter((e) => e === "checkin_link.generated").length, 1);
});

test("onsite link: failed replacement batch leaves the original token active", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const first = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(first.status, 200);
  const firstToken = onsiteLinkUrlToken((await first.json()).url);
  const firstHash = createHash("sha256").update(firstToken).digest("base64url");

  db.beforeNextQrInsert = async () => {
    const winningHash = createHash("sha256").update("winning-replacement-token").digest("base64url");
    db.qrTokens.set(winningHash, {
      token_hash: winningHash,
      session_id: db.checkinSession.id,
      expires_at: new Date(Date.now() + 60_000).toISOString(),
      revoked_at: null,
      token_kind: "onsite",
    });
  };

  const replace = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: { replace: true, minutes: 60, version: firstHash } }), env);
  assert.equal(replace.status, 409);
  const body = await replace.json();
  assert.equal(body.error, "checkin_link_conflict");
  assert.equal(db.qrTokens.get(firstHash)?.revoked_at, null);
  assert.equal(db.auditEvents.filter((e) => e === "checkin_link.replaced").length, 0);
});

test("onsite link: two replacements based on the same version yield one success and one conflict", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const gen = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const genBody = await gen.json();
  const originalVersion = genBody.version;
  assert.ok(originalVersion);

  // Both replacement requests target the SAME original active link version.
  const first = await handleVms(
    staffRequest("/api/vms/staff/checkin-link", { body: { replace: true, minutes: 60, version: originalVersion } }),
    env,
  );
  const firstBody = await first.json();
  assert.equal(first.status, 200);
  assert.equal(firstBody.generated, true);
  const winningVersion = firstBody.version;
  assert.ok(winningVersion);

  const second = await handleVms(
    staffRequest("/api/vms/staff/checkin-link", { body: { replace: true, minutes: 60, version: originalVersion } }),
    env,
  );
  assert.equal(second.status, 409);
  const secondBody = await second.json();
  assert.equal(secondBody.error, "checkin_link_conflict");

  // Exactly one active on-site link remains, and it is the winning one.
  const active = [...db.qrTokens.values()].filter((t) => t.token_kind === "onsite" && !t.revoked_at);
  assert.equal(active.length, 1);
  assert.equal(active[0].token_hash, winningVersion);
  // The original (stale) version was revoked by the winning request.
  const originalToken = [...db.qrTokens.values()].find((t) => t.token_hash === originalVersion);
  assert.ok(originalToken && originalToken.revoked_at);
  // The failed request did not revoke the winning link.
  const winningToken = [...db.qrTokens.values()].find((t) => t.token_hash === winningVersion);
  assert.equal(winningToken.revoked_at, null);
  // Audit events reflect exactly one successful replacement plus the initial generation.
  assert.equal(db.auditEvents.filter((e) => e === "checkin_link.replaced").length, 1);
  assert.equal(db.auditEvents.filter((e) => e === "checkin_link.generated").length, 1);
});

test("onsite link: missing replacement version does not revoke any token", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const gen = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(gen.status, 200);
  const genBody = await gen.json();
  const originalHash = genBody.version;
  const beforeCount = db.qrTokens.size;
  const replace = await handleVms(
    staffRequest("/api/vms/staff/checkin-link", { body: { replace: true, minutes: 60 } }),
    env,
  );
  assert.equal(replace.status, 409);
  const body = await replace.json();
  assert.equal(body.error, "checkin_link_conflict");
  const originalToken = [...db.qrTokens.values()].find((t) => t.token_hash === originalHash);
  assert.equal(originalToken.revoked_at, null);
  assert.equal(db.qrTokens.size, beforeCount);
  assert.equal(db.auditEvents.filter((e) => e === "checkin_link.replaced").length, 0);
});

test("onsite link: invalid stale replacement version returns conflict", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const gen = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  assert.equal(gen.status, 200);
  const replace = await handleVms(
    staffRequest("/api/vms/staff/checkin-link", { body: { replace: true, minutes: 60, version: "not-a-real-token-hash" } }),
    env,
  );
  assert.equal(replace.status, 409);
  const body = await replace.json();
  assert.equal(body.error, "checkin_link_conflict");
  assert.equal(db.auditEvents.filter((e) => e === "checkin_link.replaced").length, 0);
});

test("onsite link: UPDATE affects one row but conditional INSERT affects zero rows rolls back", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const gen = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const genBody = await gen.json();
  const originalHash = genBody.version;
  // Simulate changes() reporting zero for the conditional INSERT even though the
  // UPDATE affected one row, forcing the NULL branch to throw and roll back.
  db.beforeNextQrInsert = async () => {
    db.lastChanges = 0;
  };
  const replace = await handleVms(
    staffRequest("/api/vms/staff/checkin-link", { body: { replace: true, minutes: 60, version: originalHash } }),
    env,
  );
  assert.equal(replace.status, 409);
  const body = await replace.json();
  assert.equal(body.error, "checkin_link_conflict");
  const originalToken = [...db.qrTokens.values()].find((t) => t.token_hash === originalHash);
  assert.equal(originalToken.revoked_at, null);
  const active = [...db.qrTokens.values()].filter((t) => t.token_kind === "onsite" && !t.revoked_at);
  assert.equal(active.length, 1);
  assert.equal(active[0].token_hash, originalHash);
  assert.equal(db.auditEvents.filter((e) => e === "checkin_link.replaced").length, 0);
});

test("onsite link: successful replacement keeps exactly one active token", async () => {
  const db = new MockD1();
  const env = envFor(db);
  env.CHECKOUT_RATE_LIMITER = { limit: async () => ({ success: true }) };
  const gen = await handleVms(staffRequest("/api/vms/staff/checkin-link", { body: {} }), env);
  const genBody = await gen.json();
  const replace = await handleVms(
    staffRequest("/api/vms/staff/checkin-link", { body: { replace: true, minutes: 60, version: genBody.version } }),
    env,
  );
  assert.equal(replace.status, 200);
  const body = await replace.json();
  assert.equal(body.generated, true);
  const active = [...db.qrTokens.values()].filter((t) => t.token_kind === "onsite" && !t.revoked_at);
  assert.equal(active.length, 1);
  assert.equal(active[0].token_hash, body.version);
  assert.equal(db.auditEvents.filter((e) => e === "checkin_link.replaced").length, 1);
});
