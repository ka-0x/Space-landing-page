import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  DEMO_DATABASE_APPLICATION_ID,
  DEMO_MARKER,
} from "./constants.mjs";

export const DEMO_DIRECTORY = path.join(
  os.homedir(),
  ".local",
  "share",
  "ac-mtaani-vms-demo",
);
export const DEMO_DATABASE_PATH = path.join(DEMO_DIRECTORY, "vms.sqlite");

class SqliteStatement {
  constructor(database, sql) {
    this.database = database;
    this.sql = sql;
    this.values = [];
  }

  bind(...values) {
    this.values = values;
    return this;
  }

  first() {
    return this.database.prepare(this.sql).get(...this.values) || null;
  }

  all() {
    return { results: this.database.prepare(this.sql).all(...this.values) };
  }

  run() {
    const result = this.database.prepare(this.sql).run(...this.values);
    return { meta: { changes: Number(result.changes) } };
  }
}

export class LocalDemoD1 {
  constructor(database) {
    this.database = database;
  }

  prepare(sql) {
    return new SqliteStatement(this.database, sql);
  }

  batch(statements) {
    this.database.exec("BEGIN IMMEDIATE");
    try {
      const results = statements.map((statement) => statement.run());
      this.database.exec("COMMIT");
      return results;
    } catch (error) {
      this.database.exec("ROLLBACK");
      throw error;
    }
  }

  close() {
    this.database.close();
  }
}

export function openInitializedDemoDatabase() {
  const directoryInfo = fs.lstatSync(DEMO_DIRECTORY);
  if (
    directoryInfo.isSymbolicLink() ||
    !directoryInfo.isDirectory() ||
    (directoryInfo.mode & 0o777) !== 0o700 ||
    (typeof process.getuid === "function" && directoryInfo.uid !== process.getuid())
  ) {
    throw new Error("The local demo database directory is not private and owned by this user.");
  }
  const databaseInfo = fs.lstatSync(DEMO_DATABASE_PATH);
  if (
    databaseInfo.isSymbolicLink() ||
    !databaseInfo.isFile() ||
    (databaseInfo.mode & 0o777) !== 0o600 ||
    (typeof process.getuid === "function" && databaseInfo.uid !== process.getuid())
  ) {
    throw new Error("The local demo database file is not private and owned by this user.");
  }

  const database = new DatabaseSync(DEMO_DATABASE_PATH);
  database.exec("PRAGMA foreign_keys=ON");
  const applicationId = Number(database.prepare("PRAGMA application_id").get().application_id);
  if (applicationId !== DEMO_DATABASE_APPLICATION_ID) {
    database.close();
    throw new Error("The selected file is not the initialized local demo database.");
  }
  let marker;
  try {
    marker = database.prepare(
      "SELECT value FROM system_settings WHERE key='demo_environment'",
    ).get();
  } catch (error) {
    database.close();
    throw new Error("The local demo database schema is not initialized.", { cause: error });
  }
  if (marker?.value !== DEMO_MARKER) {
    database.close();
    throw new Error("The selected file is not the initialized local demo database.");
  }
  return new LocalDemoD1(database);
}
