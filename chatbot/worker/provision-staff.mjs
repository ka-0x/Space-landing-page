import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptDirectory = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(scriptDirectory, "../..");
const expectedWorkerName = "american-spaces-chat-api-staging";
const expectedDatabaseName = "ac-mtaani-vms-staging";
const expectedConfigName = "wrangler.staging.toml";
const iterations = 200_000;
const bootstrapOutputName = "staff-bootstrap.sql";
const bootstrapMarkerName = ".acm-staging-staff-bootstrap";
const bootstrapMarkerContents = "American Corner Mtaani staging staff bootstrap v1\n";

function readSingleSetting(contents, key) {
  const expression = new RegExp(`^\\s*${key}\\s*=\\s*"([^"]*)"\\s*$`, "gm");
  const values = [...contents.matchAll(expression)].map((match) => match[1]);
  return values.length === 1 ? values[0] : null;
}

function assertStagingConfig(contents, databaseName) {
  const workerName = readSingleSetting(contents, "name");
  const configuredDatabase = readSingleSetting(contents, "database_name");
  const databaseId = readSingleSetting(contents, "database_id");
  const bindingMatches = contents.match(/^\s*binding\s*=\s*"VMS_DB"\s*$/gm) || [];

  if (
    workerName !== expectedWorkerName ||
    configuredDatabase !== expectedDatabaseName ||
    databaseName !== expectedDatabaseName ||
    bindingMatches.length !== 1 ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(databaseId || "")
  ) {
    throw new Error("Refusing bootstrap: local config must name the expected staging Worker and D1 database and contain a UUID-shaped database ID.");
  }
  return { workerName, databaseName: configuredDatabase };
}

function parseArguments(args) {
  const options = new Map();
  for (let index = 0; index < args.length; index += 1) {
    const key = args[index];
    if (!["--config", "--database", "--confirm-target"].includes(key) || options.has(key)) {
      throw new Error("Use --config, --database, and --confirm-target exactly once each.");
    }
    const value = args[index + 1];
    if (!value || value.startsWith("--")) throw new Error(`Missing value for ${key}.`);
    options.set(key, value);
    index += 1;
  }
  if (
    options.size !== 3 ||
    options.get("--config") !== expectedConfigName ||
    options.get("--database") !== expectedDatabaseName ||
    options.get("--confirm-target") !== expectedDatabaseName
  ) {
    throw new Error("Explicit staging config, database, and matching target confirmation are required.");
  }
  return {
    configName: options.get("--config"),
    databaseName: options.get("--database"),
  };
}

function sqlString(value) {
  return `'${value.replaceAll("'", "''")}'`;
}

async function assertBootstrapDirectory(directoryPath) {
  if (typeof directoryPath !== "string" || !path.isAbsolute(directoryPath)) {
    throw new Error("Bootstrap output must be an absolute path in the designated temporary directory.");
  }

  const directoryInfo = await fs.lstat(directoryPath);
  if (directoryInfo.isSymbolicLink() || !directoryInfo.isDirectory()) {
    throw new Error("Bootstrap output directory must be a real directory.");
  }

  const realDirectory = await fs.realpath(directoryPath);
  const realTemporaryRoot = await fs.realpath(os.tmpdir());
  if (
    path.dirname(realDirectory) !== realTemporaryRoot ||
    !/^acm-staging-staff-[A-Za-z0-9_-]{6,}$/.test(path.basename(realDirectory))
  ) {
    throw new Error("Bootstrap output directory is outside the designated temporary location.");
  }

  const realDirectoryInfo = await fs.stat(realDirectory);
  if (
    (typeof process.getuid === "function" && realDirectoryInfo.uid !== process.getuid()) ||
    (realDirectoryInfo.mode & 0o777) !== 0o700
  ) {
    throw new Error("Bootstrap output directory ownership or permissions are unsafe.");
  }
  return realDirectory;
}

async function assertPrivateBootstrapFile(filePath) {
  const fileInfo = await fs.lstat(filePath);
  if (
    fileInfo.isSymbolicLink() ||
    !fileInfo.isFile() ||
    fileInfo.nlink !== 1 ||
    (typeof process.getuid === "function" && fileInfo.uid !== process.getuid()) ||
    (fileInfo.mode & 0o777) !== 0o600
  ) {
    throw new Error("Bootstrap output contains an unexpected or unsafe file.");
  }
}

async function removeCreatedBootstrapFiles(directoryPath, createdFiles) {
  const allowedNames = new Set([bootstrapOutputName, bootstrapMarkerName]);
  if (
    !Array.isArray(createdFiles) ||
    createdFiles.some((name) => !allowedNames.has(name)) ||
    new Set(createdFiles).size !== createdFiles.length
  ) {
    throw new Error("Refusing to remove unexpected bootstrap files.");
  }

  const realDirectory = await assertBootstrapDirectory(directoryPath);
  for (const name of createdFiles) {
    const filePath = path.join(realDirectory, name);
    await assertPrivateBootstrapFile(filePath);
    await fs.unlink(filePath);
  }
  await fs.rmdir(realDirectory);
}

export async function writeBootstrapArtifacts(directoryPath, sql, openFile = fs.open) {
  const realDirectory = await assertBootstrapDirectory(directoryPath);
  const createdFiles = [];
  let handle;
  try {
    for (const [name, contents] of [
      [bootstrapOutputName, `${sql}\n`],
      [bootstrapMarkerName, bootstrapMarkerContents],
    ]) {
      handle = await openFile(path.join(realDirectory, name), "wx", 0o600);
      createdFiles.push(name);
      await handle.writeFile(contents, "utf8");
      await handle.sync();
      await handle.chmod(0o600);
      await handle.close();
      handle = undefined;
    }
    return path.join(realDirectory, bootstrapOutputName);
  } catch (error) {
    await handle?.close().catch(() => {});
    try {
      await removeCreatedBootstrapFiles(realDirectory, createdFiles);
    } catch (cleanupError) {
      throw new AggregateError(
        [error, cleanupError],
        "Bootstrap output failed and partial-file cleanup was incomplete.",
      );
    }
    throw error;
  }
}

export async function cleanupStaffBootstrap(outputPath) {
  if (
    typeof outputPath !== "string" ||
    !path.isAbsolute(outputPath) ||
    path.basename(path.resolve(outputPath)) !== bootstrapOutputName
  ) {
    throw new Error("Cleanup requires the exact generated staff-bootstrap.sql path.");
  }

  const requestedDirectory = path.dirname(path.resolve(outputPath));
  const realDirectory = await assertBootstrapDirectory(requestedDirectory);
  const entries = (await fs.readdir(realDirectory)).sort();
  const expectedEntries = [bootstrapMarkerName, bootstrapOutputName].sort();
  if (entries.length !== expectedEntries.length || entries.some((entry, index) => entry !== expectedEntries[index])) {
    throw new Error("Refusing cleanup because the bootstrap directory contains unexpected files.");
  }

  const markerPath = path.join(realDirectory, bootstrapMarkerName);
  const generatedOutputPath = path.join(realDirectory, bootstrapOutputName);
  await assertPrivateBootstrapFile(markerPath);
  await assertPrivateBootstrapFile(generatedOutputPath);
  if (await fs.readFile(markerPath, "utf8") !== bootstrapMarkerContents) {
    throw new Error("Refusing cleanup because the bootstrap marker is not recognised.");
  }
  await removeCreatedBootstrapFiles(realDirectory, [bootstrapOutputName, bootstrapMarkerName]);
}

export async function generateStaffBootstrap({
  workerDirectory = scriptDirectory,
  configName,
  databaseName,
  confirmTarget,
  name,
  username,
  password,
  role,
}) {
  if (
    configName !== expectedConfigName ||
    databaseName !== expectedDatabaseName ||
    confirmTarget !== expectedDatabaseName
  ) {
    throw new Error("Explicit staging config, database, and matching target confirmation are required.");
  }

  const root = path.resolve(workerDirectory, "../..");
  const configPath = path.join(path.resolve(workerDirectory), expectedConfigName);
  const configInfo = await fs.lstat(configPath);
  if (!configInfo.isFile() || configInfo.isSymbolicLink()) {
    throw new Error("The staging Wrangler config must be a regular, non-symlink file.");
  }
  const target = assertStagingConfig(await fs.readFile(configPath, "utf8"), databaseName);

  const staffName = typeof name === "string" ? name.trim() : "";
  const staffUsername = typeof username === "string" ? username.trim().toLowerCase() : "";
  const staffRole = typeof role === "string" ? role.trim().toUpperCase() : "";
  if (
    !/^Staging Test [A-Za-z0-9][A-Za-z0-9 .'-]{0,80}$/.test(staffName) ||
    !/^staging-test-[a-z0-9][a-z0-9._-]{0,60}$/.test(staffUsername) ||
    !["SECRETARY", "COORDINATOR"].includes(staffRole) ||
    typeof password !== "string" ||
    password.length < 16
  ) {
    throw new Error("Use a synthetic Staging Test identity and a password of at least 16 characters.");
  }

  const salt = crypto.randomBytes(16);
  const hash = crypto.pbkdf2Sync(password, salt, iterations, 32, "sha256");
  const now = new Date().toISOString();
  const id = crypto.randomUUID();
  const sql = `INSERT INTO staff (id,name,username,password_salt,password_hash,password_iterations,role,active,created_at,updated_at) VALUES (${sqlString(id)},${sqlString(staffName)},${sqlString(staffUsername)},${sqlString(salt.toString("base64url"))},${sqlString(hash.toString("base64url"))},${iterations},${sqlString(staffRole)},1,${sqlString(now)},${sqlString(now)});`;

  const temporaryDirectory = await fs.mkdtemp(path.join(os.tmpdir(), "acm-staging-staff-"));
  const relativePath = path.relative(root, temporaryDirectory);
  if (!relativePath.startsWith("..") || path.isAbsolute(relativePath)) {
    await fs.rmdir(temporaryDirectory);
    throw new Error("Refusing to write bootstrap SQL inside the project workspace.");
  }
  try {
    await fs.chmod(temporaryDirectory, 0o700);
  } catch (error) {
    try {
      await fs.rmdir(temporaryDirectory);
    } catch (cleanupError) {
      throw new AggregateError(
        [error, cleanupError],
        "Bootstrap directory setup failed and cleanup was incomplete.",
      );
    }
    throw error;
  }
  let outputPath;
  try {
    outputPath = await writeBootstrapArtifacts(temporaryDirectory, sql);
  } catch (error) {
    try {
      await fs.rmdir(temporaryDirectory);
    } catch (cleanupError) {
      if (cleanupError.code !== "ENOENT") {
        throw new AggregateError(
          [error, cleanupError],
          "Bootstrap generation failed and empty-directory cleanup was incomplete.",
        );
      }
    }
    throw error;
  }

  return { ...target, outputPath, temporaryDirectory: path.dirname(outputPath) };
}

async function main() {
  const args = process.argv.slice(2);
  if (args[0] === "--cleanup") {
    if (args.length !== 2 || !args[1] || args[1].startsWith("--")) {
      throw new Error("Use --cleanup with the exact generated staff-bootstrap.sql path.");
    }
    await cleanupStaffBootstrap(args[1]);
    console.log("Removed the verified staging staff bootstrap SQL file and its temporary directory.");
    return;
  }

  const { configName, databaseName } = parseArguments(args);
  const result = await generateStaffBootstrap({
    configName,
    databaseName,
    confirmTarget: databaseName,
    name: process.env.STAFF_NAME,
    username: process.env.STAFF_USERNAME,
    password: process.env.STAFF_PASSWORD,
    role: process.env.STAFF_ROLE,
  });
  delete process.env.STAFF_PASSWORD;
  console.log(`Configured target: Worker ${result.workerName}; D1 ${result.databaseName}.`);
  console.log("The database ID is read from local config and has not been verified against Cloudflare.");
  console.log(`Restricted staging-only SQL for manual review was created at: ${result.outputPath}`);
  console.log("It contains a salted credential hash; no plaintext credential is written or logged. This script does not execute it or run remote commands.");
  console.log(`After approved manual use, clean up with: node provision-staff.mjs --cleanup ${JSON.stringify(result.outputPath)}`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    await main();
  } catch (error) {
    delete process.env.STAFF_PASSWORD;
    console.error(error.message);
    process.exitCode = 1;
  }
}
