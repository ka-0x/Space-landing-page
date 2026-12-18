import { randomBytes, randomInt } from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import {
  DEMO_API_URL,
  DEMO_DATABASE_APPLICATION_ID,
  DEMO_MARKER,
  DEMO_RESET_CONFIRMATION,
} from "./constants.mjs";
import { DEMO_DATABASE_PATH, DEMO_DIRECTORY } from "./local-demo-runtime.mjs";

const CREDENTIAL_DIRECTORY = path.join(
  os.homedir(),
  ".config",
  "ac-mtaani-vms-demo",
);
const CREDENTIAL_PATH = path.join(CREDENTIAL_DIRECTORY, "credentials.json");
const MIGRATIONS_DIRECTORY = fileURLToPath(new URL("../migrations/", import.meta.url));
const CREDENTIAL_VERSION = 1;
const ROTATION_JOURNAL_VERSION = 1;
const DEMO_VISITOR_IDS = [
  "00000000-0000-4000-8000-000000000101",
  "00000000-0000-4000-8000-000000000102",
  "00000000-0000-4000-8000-000000000103",
  "00000000-0000-4000-8000-000000000104",
];
const DEMO_SECRETARY_USERNAME = "demo-secretary";
const RESET_CONFIRMATION_ARGUMENT = "RESET-ACM-DEMO";

function assertPrivateDirectory(directory, label) {
  const info = fsSync.lstatSync(directory);
  if (
    info.isSymbolicLink() ||
    !info.isDirectory() ||
    (info.mode & 0o777) !== 0o700 ||
    (typeof process.getuid === "function" && info.uid !== process.getuid())
  ) {
    throw new Error(`${label} must be a private directory owned by this user.`);
  }
}

function assertPrivateFile(file, label) {
  const info = fsSync.lstatSync(file);
  if (
    info.isSymbolicLink() ||
    !info.isFile() ||
    info.nlink !== 1 ||
    (info.mode & 0o777) !== 0o600 ||
    (typeof process.getuid === "function" && info.uid !== process.getuid())
  ) {
    throw new Error(`${label} must be a private file owned by this user.`);
  }
}

function removeCreatedDatabaseFile(file, identity) {
  let info;
  try {
    info = fsSync.lstatSync(file);
  } catch (error) {
    if (error.code === "ENOENT") return;
    throw error;
  }
  if (
    !identity ||
    info.isSymbolicLink() ||
    !info.isFile() ||
    info.dev !== identity.dev ||
    info.ino !== identity.ino
  ) {
    throw new Error("Refusing to remove a database file not created by this initialization.");
  }
  fsSync.unlinkSync(file);
}

function combineErrors(previous, next, message) {
  return previous ? new AggregateError([previous, next], message) : next;
}

function validateCredentials(credentials) {
  if (
    credentials.version !== CREDENTIAL_VERSION ||
    credentials.coordinator?.username !== "demo-coordinator" ||
    typeof credentials.coordinator?.password !== "string" ||
    credentials.coordinator.password.length < 32 ||
    !credentials.visitorPins ||
    typeof credentials.visitorPins !== "object" ||
    (credentials.secretary !== undefined &&
      (
        credentials.secretary?.username !== DEMO_SECRETARY_USERNAME ||
        typeof credentials.secretary?.password !== "string" ||
        credentials.secretary.password.length < 32 ||
        (credentials.secretary.pending !== undefined &&
          credentials.secretary.pending !== true)
      ))
  ) {
    throw new Error("The local demo credentials file is invalid.");
  }
  return credentials;
}

function readCredentials(directory = CREDENTIAL_DIRECTORY, credentialPath = CREDENTIAL_PATH) {
  assertPrivateDirectory(directory, "Demo credentials directory");
  assertPrivateFile(credentialPath, "Demo credentials file");
  return validateCredentials(JSON.parse(fsSync.readFileSync(credentialPath, "utf8")));
}

async function syncDirectory(directory) {
  const handle = await fs.open(directory, "r");
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function writeCredentials(
  credentials,
  createOnly = false,
  directory = CREDENTIAL_DIRECTORY,
  credentialPath = CREDENTIAL_PATH,
) {
  await fs.mkdir(directory, { recursive: true, mode: 0o700 });
  assertPrivateDirectory(directory, "Demo credentials directory");
  const temporaryPath = `${credentialPath}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
  const flags = createOnly ? "wx" : "wx";
  const handle = await fs.open(temporaryPath, flags, 0o600);
  try {
    await handle.writeFile(`${JSON.stringify(credentials, null, 2)}\n`, "utf8");
    await handle.sync();
  } finally {
    await handle.close();
  }
  if (createOnly) {
    try {
      await fs.link(temporaryPath, credentialPath);
      await fs.unlink(temporaryPath);
    } catch (error) {
      await fs.unlink(temporaryPath).catch(() => {});
      if (error.code === "EEXIST") return readCredentials(directory, credentialPath);
      throw error;
    }
  } else {
    try {
      assertPrivateFile(credentialPath, "Demo credentials file");
    } catch (error) {
      if (error.code !== "ENOENT") {
        await fs.unlink(temporaryPath).catch(() => {});
        throw error;
      }
    }
    await fs.rename(temporaryPath, credentialPath);
  }
  assertPrivateFile(credentialPath, "Demo credentials file");
  await syncDirectory(directory);
  return credentials;
}

function newCredentials() {
  return {
    version: CREDENTIAL_VERSION,
    coordinator: {
      username: "demo-coordinator",
      password: randomBytes(32).toString("base64url"),
    },
    visitorPins: {},
  };
}

async function ensureCredentials(withVisitorPins = false) {
  let credentials;
  try {
    credentials = readCredentials();
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    await fs.mkdir(CREDENTIAL_DIRECTORY, { recursive: true, mode: 0o700 });
    credentials = await writeCredentials(newCredentials(), true);
  }

  if (withVisitorPins) {
    let updated = false;
    for (const visitorId of DEMO_VISITOR_IDS) {
      if (!/^\d{6}$/.test(credentials.visitorPins[visitorId] || "")) {
        credentials.visitorPins[visitorId] = String(randomInt(100000, 1000000));
        updated = true;
      }
    }
    if (updated) credentials = await writeCredentials(credentials);
  }
  return credentials;
}

class DemoApiError extends Error {
  constructor(route, status, message) {
    super(`${route} failed (${status}): ${message}`);
    this.status = status;
    this.apiCode = message;
  }
}

async function requestApi(route, body = null, token = null) {
  const response = await fetch(`${DEMO_API_URL}${route}`, {
    method: body === null ? "GET" : "POST",
    headers: {
      "Content-Type": "application/json",
      "CF-Connecting-IP": "127.0.0.1",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: body === null ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(5000),
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new DemoApiError(
      route,
      response.status,
      result.message || result.error || "request_failed",
    );
  }
  return result;
}

async function withCoordinator(credentials, operation, api = requestApi) {
  const login = await api("/api/vms/staff/login", credentials.coordinator);
  try {
    return await operation(login.token);
  } finally {
    await api("/api/vms/staff/logout", {}, login.token).catch((error) => {
      console.error("Could not close the local demo Coordinator session:", error.message);
    });
  }
}

function rotationJournalPath(credentialPath) {
  return `${credentialPath}.rotation-pending.json`;
}

function rotationLockPath(credentialPath) {
  return `${credentialPath}.rotation.lock`;
}

async function writePrivateJson(filePath, value, { createOnly = false } = {}) {
  const directory = path.dirname(filePath);
  const temporaryPath = `${filePath}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
  const handle = await fs.open(temporaryPath, "wx", 0o600);
  try {
    await handle.writeFile(`${JSON.stringify(value, null, 2)}\n`, "utf8");
    await handle.sync();
  } finally {
    await handle.close();
  }
  try {
    if (createOnly) {
      await fs.link(temporaryPath, filePath);
      await fs.unlink(temporaryPath);
    } else {
      try {
        assertPrivateFile(filePath, "Demo credential rotation journal");
      } catch (error) {
        if (error.code !== "ENOENT") throw error;
      }
      await fs.rename(temporaryPath, filePath);
    }
    assertPrivateFile(filePath, "Demo credential rotation journal");
    await syncDirectory(directory);
  } catch (error) {
    await fs.unlink(temporaryPath).catch(() => {});
    throw error;
  }
}

async function removePrivateFile(filePath) {
  try {
    assertPrivateFile(filePath, "Demo credential rotation file");
  } catch (error) {
    if (error.code === "ENOENT") return;
    throw error;
  }
  await fs.unlink(filePath);
  await syncDirectory(path.dirname(filePath));
}

async function acquireRotationLock(directory, credentialPath) {
  await fs.mkdir(directory, { recursive: true, mode: 0o700 });
  assertPrivateDirectory(directory, "Demo credentials directory");
  const lockPath = rotationLockPath(credentialPath);
  let handle;
  try {
    handle = await fs.open(lockPath, "wx", 0o600);
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
    assertPrivateFile(lockPath, "Demo credential rotation lock");
    const oldIdentity = fsSync.lstatSync(lockPath);
    let owner;
    try {
      owner = JSON.parse(await fs.readFile(lockPath, "utf8"));
    } catch (readError) {
      throw new Error("A demo credential rotation lock is invalid; refusing to continue.", {
        cause: readError,
      });
    }
    if (!Number.isSafeInteger(owner.pid) || owner.pid < 1) {
      throw new Error("A demo credential rotation lock is invalid; refusing to continue.");
    }
    try {
      process.kill(owner.pid, 0);
      throw new Error("A demo credential rotation is already in progress.");
    } catch (processError) {
      if (processError.code !== "ESRCH") throw processError;
    }
    const currentIdentity = fsSync.lstatSync(lockPath);
    if (
      currentIdentity.dev !== oldIdentity.dev ||
      currentIdentity.ino !== oldIdentity.ino
    ) {
      throw new Error("A demo credential rotation lock changed; refusing to continue.");
    }
    await fs.unlink(lockPath);
    await syncDirectory(directory);
    handle = await fs.open(lockPath, "wx", 0o600);
  }

  const identity = await handle.stat();
  try {
    await handle.writeFile(`${JSON.stringify({ pid: process.pid })}\n`, "utf8");
    await handle.sync();
  } finally {
    await handle.close();
  }
  assertPrivateFile(lockPath, "Demo credential rotation lock");
  await syncDirectory(directory);
  return async () => {
    try {
      const current = fsSync.lstatSync(lockPath);
      if (
        current.isFile() &&
        !current.isSymbolicLink() &&
        current.dev === identity.dev &&
        current.ino === identity.ino
      ) {
        await fs.unlink(lockPath);
        await syncDirectory(directory);
      }
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
  };
}

async function withCredentialLock(directory, credentialPath, api, operation) {
  const releaseLock = await acquireRotationLock(directory, credentialPath);
  try {
    await recoverPendingRotation(directory, credentialPath, api);
    return await operation();
  } finally {
    await releaseLock();
  }
}

function validateRotationJournal(journal) {
  if (
    journal.version !== ROTATION_JOURNAL_VERSION ||
    !["commit", "rollback"].includes(journal.phase)
  ) {
    throw new Error("The pending demo credential rotation journal is invalid.");
  }
  validateCredentials(journal.previous);
  validateCredentials(journal.next);
  for (const credentials of [journal.previous, journal.next]) {
    if (DEMO_VISITOR_IDS.some((id) => !/^\d{6}$/.test(credentials.visitorPins[id] || ""))) {
      throw new Error("The pending demo credential rotation journal is invalid.");
    }
  }
  return journal;
}

function rotationBody(current, next) {
  return {
    currentPassword: current.coordinator.password,
    currentPins: current.visitorPins,
    newPassword: next.coordinator.password,
    newPins: next.visitorPins,
  };
}

async function tryCredentialLogin(credentials, api) {
  try {
    return await api("/api/vms/staff/login", credentials.coordinator);
  } catch (error) {
    if (error.status === 401) return null;
    throw error;
  }
}

async function recoverPendingRotation(directory, credentialPath, api, write = writeCredentials) {
  const journalPath = rotationJournalPath(credentialPath);
  let journal;
  try {
    assertPrivateFile(journalPath, "Demo credential rotation journal");
    journal = validateRotationJournal(JSON.parse(await fs.readFile(journalPath, "utf8")));
  } catch (error) {
    if (error.code === "ENOENT") return;
    throw error;
  }

  const candidates = journal.phase === "rollback"
    ? [journal.next, journal.previous]
    : [journal.previous, journal.next];
  let active;
  let activeCredentials;
  for (const credentials of candidates) {
    const login = await tryCredentialLogin(credentials, api);
    if (login) {
      active = login;
      activeCredentials = credentials;
      break;
    }
  }
  if (!active) {
    throw new Error(
      "A credential rotation is pending but neither credential set could authenticate; " +
      "the journal was preserved.",
    );
  }

  try {
    if (journal.phase === "rollback" && activeCredentials === journal.next) {
      await api(
        "/api/vms/demo/rotate-credentials",
        rotationBody(journal.next, journal.previous),
        active.token,
      );
      activeCredentials = journal.previous;
    }
    await write(activeCredentials, false, directory, credentialPath);
    await removePrivateFile(journalPath);
    return activeCredentials === journal.next ? "next" : "previous";
  } finally {
    await api("/api/vms/staff/logout", {}, active.token).catch(() => {});
  }
}

export async function rotateCredentials({
  credentialDirectory = CREDENTIAL_DIRECTORY,
  credentialPath = CREDENTIAL_PATH,
  api = requestApi,
  write = writeCredentials,
} = {}) {
  return withCredentialLock(credentialDirectory, credentialPath, api, async () => {
    await recoverPendingRotation(credentialDirectory, credentialPath, api, write);
    const previous = readCredentials(credentialDirectory, credentialPath);
    if (DEMO_VISITOR_IDS.some((id) => !/^\d{6}$/.test(previous.visitorPins[id] || ""))) {
      throw new Error("Seed the synthetic visitors before rotating their PINs.");
    }
    const next = newCredentials();
    while (next.coordinator.password === previous.coordinator.password) {
      next.coordinator.password = randomBytes(32).toString("base64url");
    }
    for (const visitorId of DEMO_VISITOR_IDS) {
      do {
        next.visitorPins[visitorId] = String(randomInt(100000, 1000000));
      } while (next.visitorPins[visitorId] === previous.visitorPins[visitorId]);
    }
    if (previous.secretary) next.secretary = { ...previous.secretary };
    const journalPath = rotationJournalPath(credentialPath);
    const journal = {
      version: ROTATION_JOURNAL_VERSION,
      phase: "commit",
      previous,
      next,
    };
    await writePrivateJson(journalPath, journal, { createOnly: true });

    let login;
    let rotationRequested = false;
    try {
      login = await api("/api/vms/staff/login", previous.coordinator);
      rotationRequested = true;
      await api(
        "/api/vms/demo/rotate-credentials",
        rotationBody(previous, next),
        login.token,
      );
      try {
        await write(next, false, credentialDirectory, credentialPath);
      } catch (writeError) {
        journal.phase = "rollback";
        await writePrivateJson(journalPath, journal);
        await api(
          "/api/vms/demo/rotate-credentials",
          rotationBody(next, previous),
          login.token,
        );
        await write(previous, false, credentialDirectory, credentialPath);
        await removePrivateFile(journalPath);
        throw writeError;
      }
      await removePrivateFile(journalPath);
      console.log("Demo Coordinator password and synthetic visitor PINs rotated.");
    } catch (error) {
      if (!rotationRequested) {
        await removePrivateFile(journalPath);
      } else {
        try {
          const recovered = await recoverPendingRotation(
            credentialDirectory,
            credentialPath,
            api,
            write,
          );
          if (recovered === "next") {
            console.log(
              "Credential rotation completed during recovery; " +
              "run `node demo/demo-control.mjs credentials` to display the new values.",
            );
            return;
          }
        } catch (recoveryError) {
          throw new AggregateError(
            [error, recoveryError],
            "Credential rotation could not be completed or reconciled; the private journal was preserved.",
          );
        }
      }
      throw error;
    } finally {
      if (login?.token) {
        await api("/api/vms/staff/logout", {}, login.token).catch(() => {});
      }
    }
  });
}

export async function initializeDatabase(
  databasePath = DEMO_DATABASE_PATH,
  migrationsDirectory = MIGRATIONS_DIRECTORY,
) {
  if (!path.isAbsolute(databasePath)) {
    throw new Error("The demo database path must be absolute.");
  }
  const databaseDirectory = path.dirname(databasePath);
  await fs.mkdir(databaseDirectory, { recursive: true, mode: 0o700 });
  assertPrivateDirectory(databaseDirectory, "Demo database directory");

  let newDatabase = false;
  let createdIdentity;
  let descriptor;
  let database;
  let databaseClosed = false;
  let initialized = false;
  let failure;

  const closeDatabase = () => {
    if (!database || databaseClosed) return;
    databaseClosed = true;
    database.close();
  };

  try {
    try {
      descriptor = fsSync.openSync(databasePath, "wx", 0o600);
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
    }
    if (descriptor !== undefined) {
      newDatabase = true;
      createdIdentity = fsSync.fstatSync(descriptor);
      const createdDescriptor = descriptor;
      descriptor = undefined;
      try {
        fsSync.fchmodSync(createdDescriptor, 0o600);
      } finally {
        fsSync.closeSync(createdDescriptor);
      }
    }

    assertPrivateFile(databasePath, "Demo database file");
    database = new DatabaseSync(databasePath);
    database.exec("PRAGMA foreign_keys=ON");
    const applicationId = Number(database.prepare("PRAGMA application_id").get().application_id);
    if (newDatabase) {
      const tables = database.prepare(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
      ).all();
      if (applicationId !== 0 || tables.length) {
        throw new Error("Refusing to initialize a database that is not new and empty.");
      }
    } else if (applicationId !== DEMO_DATABASE_APPLICATION_ID) {
      throw new Error("Refusing to modify a database that is not marked as the local demo database.");
    } else {
      let marker;
      try {
        marker = database.prepare(
          "SELECT value FROM system_settings WHERE key='demo_environment'",
        ).get();
      } catch (error) {
        throw new Error("Refusing to modify a database without a valid demo marker.", { cause: error });
      }
      if (marker?.value !== DEMO_MARKER) {
        throw new Error("Refusing to modify a database without a valid demo marker.");
      }
    }

    const migrations = (await fs.readdir(migrationsDirectory))
      .filter((name) => /^\d{4}_.+\.sql$/.test(name))
      .sort();
    const currentVersion = Number(database.prepare("PRAGMA user_version").get().user_version);
    if (currentVersion > migrations.length) {
      throw new Error("The local demo database schema is newer than this source tree.");
    }
    for (let index = currentVersion; index < migrations.length; index += 1) {
      const sql = await fs.readFile(path.join(migrationsDirectory, migrations[index]), "utf8");
      database.exec("BEGIN IMMEDIATE");
      try {
        database.exec(sql);
        database.exec(`PRAGMA user_version=${index + 1}`);
        database.exec("COMMIT");
      } catch (error) {
        try {
          database.exec("ROLLBACK");
        } catch (rollbackError) {
          throw new AggregateError(
            [error, rollbackError],
            `Could not apply or roll back local demo schema ${migrations[index]}.`,
          );
        }
        throw new Error(`Could not apply local demo schema ${migrations[index]}.`, { cause: error });
      }
    }

    if (newDatabase) {
      database.prepare(
        `INSERT INTO system_settings(key,value,updated_at)
         VALUES ('demo_environment',?,?)`,
      ).run(DEMO_MARKER, new Date().toISOString());
      database.exec(`PRAGMA application_id=${DEMO_DATABASE_APPLICATION_ID}`);
    }
    closeDatabase();
    await fs.chmod(databasePath, 0o600);
    assertPrivateFile(databasePath, "Demo database file");
    initialized = true;
    if (databasePath === DEMO_DATABASE_PATH) {
      console.log(`Initialized the isolated local demo database at ${DEMO_DATABASE_PATH}.`);
    }
  } catch (error) {
    failure = error;
  } finally {
    if (descriptor !== undefined) {
      const createdDescriptor = descriptor;
      descriptor = undefined;
      try {
        fsSync.closeSync(createdDescriptor);
      } catch (error) {
        failure = combineErrors(failure, error, "Database initialization and file close both failed.");
      }
    }
    try {
      closeDatabase();
    } catch (error) {
      failure = combineErrors(failure, error, "Database initialization and connection close both failed.");
    }
    if (newDatabase && !initialized) {
      try {
        removeCreatedDatabaseFile(databasePath, createdIdentity);
      } catch (error) {
        failure = combineErrors(failure, error, "Database initialization and new-file cleanup both failed.");
      }
    }
  }
  if (failure) throw failure;
}

async function bootstrap() {
  const credentials = await ensureCredentials();
  const result = await requestApi(
    "/api/vms/demo/bootstrap",
    { password: credentials.coordinator.password },
  );
  console.log(
    `Demo Coordinator ready; session state: ${result.session.state}. ` +
    `Credentials are stored in ${CREDENTIAL_PATH}.`,
  );
  console.log("Run `node demo/demo-control.mjs credentials` to display the local demo credentials.");
}

async function seed() {
  const credentials = await ensureCredentials(true);
  const result = await withCoordinator(credentials, (token) =>
    requestApi(
      "/api/vms/demo/seed",
      { pins: credentials.visitorPins },
      token,
    ),
  );
  console.log(
    `Synthetic dataset ready: ${result.visitors} visitors, ` +
    `${result.visits} visits, ${result.inside} currently inside.`,
  );
}

export async function createSecretary({
  credentialDirectory = CREDENTIAL_DIRECTORY,
  credentialPath = CREDENTIAL_PATH,
  api = requestApi,
  write = writeCredentials,
} = {}) {
  return withCredentialLock(credentialDirectory, credentialPath, api, async () => {
    const credentials = readCredentials(credentialDirectory, credentialPath);
    if (credentials.secretary) {
      throw new Error(
        "A synthetic Secretary account is already recorded; refusing to create or overwrite another one.",
      );
    }

    const secretaryPassword = randomBytes(32).toString("base64url");
    let result;
    try {
      result = await withCoordinator(
        credentials,
        async (token) => {
          let offset = 0;
          while (true) {
            const page = await api(
              `/api/vms/staff/accounts?limit=100&offset=${offset}`,
              null,
              token,
            );
            if (
              !Array.isArray(page.accounts) ||
              typeof page.pagination?.hasMore !== "boolean"
            ) {
              throw new Error("The staff directory response was invalid.");
            }
            if (page.accounts.some((account) => account.role === "SECRETARY")) {
              const error = new Error("A Secretary account already exists in the local demo.");
              error.status = 409;
              throw error;
            }
            if (!page.pagination.hasMore) break;
            const nextOffset = page.pagination.nextOffset;
            if (!Number.isSafeInteger(nextOffset) || nextOffset <= offset) {
              throw new Error("The staff directory pagination was invalid.");
            }
            offset = nextOffset;
          }
          return api(
            "/api/vms/staff/accounts/create",
            {
              name: "DEMO SECRETARY",
              username: DEMO_SECRETARY_USERNAME,
              password: secretaryPassword,
              confirmPassword: secretaryPassword,
              role: "SECRETARY",
            },
            token,
          );
        },
        api,
      );
    } catch (error) {
      if (error.status === 409) {
        throw new Error(
          "A Secretary account already exists in the local demo; refusing to create or overwrite it.",
        );
      }
      throw new Error("The local demo API could not create the synthetic Secretary account.");
    }

    if (
      result?.ok !== true ||
      result.account?.username !== DEMO_SECRETARY_USERNAME ||
      result.account?.role !== "SECRETARY"
    ) {
      throw new Error(
        "The API did not confirm the Secretary account; it may exist, but its credentials were not saved. Reconcile the account before retrying.",
      );
    }

    const updatedCredentials = {
      ...credentials,
      secretary: {
        username: DEMO_SECRETARY_USERNAME,
        password: secretaryPassword,
      },
    };
    try {
      await write(updatedCredentials, false, credentialDirectory, credentialPath);
    } catch {
      throw new Error(
        "The synthetic Secretary account was created, but saving its credentials failed. The generated password was not displayed; reconcile the account before retrying.",
      );
    }

    console.log(
      `Synthetic Secretary account created (${DEMO_SECRETARY_USERNAME}); ` +
      `credentials stored in ${credentialPath}.`,
    );
    return { username: DEMO_SECRETARY_USERNAME, role: "SECRETARY" };
  });
}

export async function recoverSecretary({
  credentialDirectory = CREDENTIAL_DIRECTORY,
  credentialPath = CREDENTIAL_PATH,
  api = requestApi,
  write = writeCredentials,
} = {}) {
  return withCredentialLock(credentialDirectory, credentialPath, api, async () => {
    let credentials = readCredentials(credentialDirectory, credentialPath);
    const savedSecretary = credentials.secretary;
    if (savedSecretary && savedSecretary.pending !== true) {
      throw new Error(
        "Secretary credentials are already recorded; refusing to replace them.",
      );
    }

    const secretaryPassword = savedSecretary?.password ||
      randomBytes(32).toString("base64url");
    let phase = "preflight";
    try {
      await withCoordinator(credentials, async (token) => {
        const checked = await api(
          "/api/vms/demo/secretary/recovery/check",
          {},
          token,
        );
        if (
          checked?.ok !== true ||
          checked.account?.username !== DEMO_SECRETARY_USERNAME ||
          checked.account?.role !== "SECRETARY" ||
          checked.account?.active !== true
        ) {
          throw new Error("The local API did not confirm an active synthetic Secretary.");
        }

        if (!savedSecretary) {
          phase = "save-pending";
          credentials = {
            ...credentials,
            secretary: {
              username: DEMO_SECRETARY_USERNAME,
              password: secretaryPassword,
              pending: true,
            },
          };
          await write(credentials, false, credentialDirectory, credentialPath);
        }

        phase = "reset";
        const result = await api(
          "/api/vms/demo/secretary/recovery/reset",
          { password: secretaryPassword },
          token,
        );
        if (
          result?.ok !== true ||
          result.account?.username !== DEMO_SECRETARY_USERNAME ||
          result.account?.role !== "SECRETARY" ||
          result.account?.active !== true
        ) {
          throw new Error("The local API did not confirm Secretary password recovery.");
        }

        phase = "finalize";
        credentials = {
          ...credentials,
          secretary: {
            username: DEMO_SECRETARY_USERNAME,
            password: secretaryPassword,
          },
        };
        await write(credentials, false, credentialDirectory, credentialPath);
      }, api);
    } catch (error) {
      if (phase === "preflight") {
        if (error.apiCode === "secretary_not_found") {
          throw new Error("No demo-secretary account exists; no credentials were changed.");
        }
        if (error.apiCode === "secretary_wrong_role") {
          throw new Error("The demo-secretary account is not a Secretary; no credentials were changed.");
        }
        if (error.apiCode === "secretary_inactive") {
          throw new Error("The demo-secretary account is inactive; no credentials were changed.");
        }
        if (error.status === 403) {
          throw new Error("Coordinator authorization is required; no credentials were changed.");
        }
        if (error.status === 404 && error.apiCode === "not_found") {
          throw new Error(
            "The local API does not support Secretary recovery yet. Restart it with the current demo code; no credentials were changed.",
          );
        }
        throw new Error("The local demo API could not confirm the Secretary account; no credentials were changed.");
      }
      if (phase === "save-pending") {
        throw new Error(
          "The pending Secretary credential could not be saved, so the account password was not changed.",
        );
      }
      if (phase === "reset") {
        throw new Error(
          "Secretary password recovery could not be confirmed. A pending credential is stored privately; rerun recover-secretary to reconcile.",
        );
      }
      throw new Error(
        "Secretary password recovery succeeded, but credential finalization failed. The pending password remains in the private file; rerun recover-secretary to finalize.",
      );
    }

    console.log(
      `Synthetic Secretary credentials recovered and stored in ${credentialPath}.`,
    );
    return { username: DEMO_SECRETARY_USERNAME, role: "SECRETARY" };
  });
}

async function reset(args) {
  if (
    args.length !== 2 ||
    args[0] !== "--confirm" ||
    args[1] !== RESET_CONFIRMATION_ARGUMENT
  ) {
    throw new Error(
      `Destructive reset requires: reset --confirm ${RESET_CONFIRMATION_ARGUMENT}`,
    );
  }
  const credentials = await ensureCredentials(true);
  await withCoordinator(credentials, (token) =>
    requestApi(
      "/api/vms/demo/reset",
      {
        confirmation: DEMO_RESET_CONFIRMATION,
        password: credentials.coordinator.password,
      },
      token,
    ),
  );
  await seed();
  console.log("The local demo database has been reset and the synthetic visitors re-seeded.");
}

function showCredentials() {
  const credentials = readCredentials();
  console.log(`Local demo credentials (${CREDENTIAL_PATH})`);
  console.log(`Coordinator username: ${credentials.coordinator.username}`);
  console.log(`Coordinator password: ${credentials.coordinator.password}`);
  for (const [index, visitorId] of DEMO_VISITOR_IDS.entries()) {
    const number = index + 1;
    const pin = credentials.visitorPins[visitorId];
    if (pin) console.log(`Demo Visitor ${number} PIN: ${pin}`);
  }
}

async function status() {
  const credentials = readCredentials();
  const result = await withCoordinator(credentials, (token) =>
    requestApi("/api/vms/staff/dashboard", null, token),
  );
  console.log(JSON.stringify({
    demo: true,
    session: result.session.state,
    occupancy: result.occupancy,
    available: result.available,
    visitorsToday: result.totalVisitorsToday,
  }, null, 2));
}

async function main() {
  const [command, ...args] = process.argv.slice(2);
  if (command === "init" && args.length === 0) return initializeDatabase();
  if (command === "rotate-credentials" && args.length === 0) {
    return rotateCredentials();
  }
  if (command === "create-secretary" && args.length === 0) {
    return createSecretary();
  }
  if (command === "recover-secretary" && args.length === 0) {
    return recoverSecretary();
  }
  return withCredentialLock(CREDENTIAL_DIRECTORY, CREDENTIAL_PATH, requestApi, async () => {
    if (command === "bootstrap" && args.length === 0) return bootstrap();
    if (command === "seed" && args.length === 0) return seed();
    if (command === "reset") return reset(args);
    if (command === "credentials" && args.length === 0) return showCredentials();
    if (command === "status" && args.length === 0) return status();
    throw new Error(
      "Use init, bootstrap, seed, reset --confirm RESET-ACM-DEMO, " +
      "rotate-credentials, create-secretary, recover-secretary, credentials, or status.",
    );
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
