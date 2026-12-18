import fs from "node:fs/promises";
import fsSync from "node:fs";
import path from "node:path";

const directoryFlags = fsSync.constants.O_RDONLY |
  fsSync.constants.O_DIRECTORY |
  fsSync.constants.O_NOFOLLOW;
const noFollowFlags = fsSync.constants.O_NOFOLLOW;

export function assertSecureFilesystemSupport() {
  if (
    process.platform !== "linux" ||
    !directoryFlags ||
    !noFollowFlags ||
    !fsSync.existsSync("/proc/self/fd")
  ) {
    throw new Error("Staging requires Linux with /proc/self/fd support for safe filesystem access.");
  }
}

function assertEntryName(name) {
  if (
    typeof name !== "string" ||
    name.length === 0 ||
    name === "." ||
    name === ".." ||
    name.includes("/") ||
    name.includes("\\") ||
    name.includes("\0")
  ) {
    throw new Error("Invalid staging filesystem entry name.");
  }
}

function descriptorPath(parentFd, name) {
  assertEntryName(name);
  return `/proc/self/fd/${parentFd}/${name}`;
}

function sameIdentity(first, second) {
  return first.dev === second.dev && first.ino === second.ino;
}

function assertOwnedRegularFile(stats) {
  if (
    !stats.isFile() ||
    stats.nlink !== 1 ||
    (typeof process.getuid === "function" && stats.uid !== process.getuid())
  ) {
    throw new Error("Staging files must be owned regular files without hard links.");
  }
}

function assertOwnedDirectory(stats) {
  if (
    !stats.isDirectory() ||
    (typeof process.getuid === "function" && stats.uid !== process.getuid())
  ) {
    throw new Error("Staging directories must be owned directories.");
  }
}

function assertDirectory(stats) {
  if (!stats.isDirectory()) {
    throw new Error("Staging directory paths must resolve to directories.");
  }
}

export async function openDirectoryPath(directoryPath) {
  assertSecureFilesystemSupport();
  const absolutePath = path.resolve(directoryPath);
  const root = path.parse(absolutePath).root;
  let current = await fs.open(root, directoryFlags);

  try {
    const parts = absolutePath.slice(root.length).split(path.sep).filter(Boolean);
    for (const part of parts) {
      const entryPath = descriptorPath(current.fd, part);
      const before = await fs.lstat(entryPath);
      if (before.isSymbolicLink() || !before.isDirectory()) {
        throw new Error("Staging directory paths must not contain symbolic links.");
      }

      const next = await fs.open(entryPath, directoryFlags);
      try {
        const after = await next.stat();
        if (!sameIdentity(before, after)) {
          throw new Error("A staging directory changed while it was being opened.");
        }
        assertDirectory(after);
      } catch (error) {
        await next.close();
        throw error;
      }
      await current.close();
      current = next;
    }

    assertOwnedDirectory(await current.stat());
    return current;
  } catch (error) {
    await current.close().catch(() => {});
    throw error;
  }
}

export function openDirectoryPathSync(directoryPath) {
  assertSecureFilesystemSupport();
  const absolutePath = path.resolve(directoryPath);
  const root = path.parse(absolutePath).root;
  let currentFd = fsSync.openSync(root, directoryFlags);

  try {
    const parts = absolutePath.slice(root.length).split(path.sep).filter(Boolean);
    for (const part of parts) {
      const entryPath = descriptorPath(currentFd, part);
      const before = fsSync.lstatSync(entryPath);
      if (before.isSymbolicLink() || !before.isDirectory()) {
        throw new Error("Staging directory paths must not contain symbolic links.");
      }

      const nextFd = fsSync.openSync(entryPath, directoryFlags);
      try {
        const after = fsSync.fstatSync(nextFd);
        if (!sameIdentity(before, after)) {
          throw new Error("A staging directory changed while it was being opened.");
        }
        assertDirectory(after);
      } catch (error) {
        fsSync.closeSync(nextFd);
        throw error;
      }
      fsSync.closeSync(currentFd);
      currentFd = nextFd;
    }

    assertOwnedDirectory(fsSync.fstatSync(currentFd));
    return currentFd;
  } catch (error) {
    fsSync.closeSync(currentFd);
    throw error;
  }
}

export async function openDirectoryAt(parentFd, name, { create = false, mode = 0o700 } = {}) {
  const entryPath = descriptorPath(parentFd, name);
  if (create) {
    try {
      await fs.mkdir(entryPath, { mode });
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
    }
  }

  const before = await fs.lstat(entryPath);
  if (before.isSymbolicLink() || !before.isDirectory()) {
    throw new Error("Staging directory paths must not contain symbolic links.");
  }

  const handle = await fs.open(entryPath, directoryFlags);
  try {
    const after = await handle.stat();
    if (!sameIdentity(before, after)) {
      throw new Error("A staging directory changed while it was being opened.");
    }
    assertOwnedDirectory(after);
  } catch (error) {
    await handle.close();
    throw error;
  }
  return handle;
}

export function openDirectoryAtSync(parentFd, name) {
  const entryPath = descriptorPath(parentFd, name);
  const before = fsSync.lstatSync(entryPath);
  if (before.isSymbolicLink() || !before.isDirectory()) {
    throw new Error("Staging directory paths must not contain symbolic links.");
  }

  const fd = fsSync.openSync(entryPath, directoryFlags);
  try {
    const after = fsSync.fstatSync(fd);
    if (!sameIdentity(before, after)) {
      throw new Error("A staging directory changed while it was being opened.");
    }
    assertOwnedDirectory(after);
  } catch (error) {
    fsSync.closeSync(fd);
    throw error;
  }
  return fd;
}

export function openOrCreateDirectoryAtSync(parentFd, name, mode = 0o700) {
  const entryPath = descriptorPath(parentFd, name);
  try {
    fsSync.mkdirSync(entryPath, { mode });
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
  }
  return openDirectoryAtSync(parentFd, name);
}

export async function openRegularFileAt(parentFd, name) {
  const filePath = descriptorPath(parentFd, name);
  const before = await fs.lstat(filePath);
  if (before.isSymbolicLink()) {
    throw new Error("Staging files must not be symbolic links.");
  }

  const handle = await fs.open(
    filePath,
    fsSync.constants.O_RDONLY | fsSync.constants.O_NOFOLLOW | fsSync.constants.O_NONBLOCK,
  );
  try {
    const after = await handle.stat();
    if (!sameIdentity(before, after)) {
      throw new Error("A staging file changed while it was being opened.");
    }
    assertOwnedRegularFile(after);
  } catch (error) {
    await handle.close();
    throw error;
  }
  return handle;
}

export function openRegularFileAtSync(parentFd, name) {
  const filePath = descriptorPath(parentFd, name);
  const before = fsSync.lstatSync(filePath);
  if (before.isSymbolicLink()) {
    throw new Error("Staging files must not be symbolic links.");
  }

  const fd = fsSync.openSync(
    filePath,
    fsSync.constants.O_RDONLY | fsSync.constants.O_NOFOLLOW | fsSync.constants.O_NONBLOCK,
  );
  try {
    const after = fsSync.fstatSync(fd);
    if (!sameIdentity(before, after)) {
      throw new Error("A staging file changed while it was being opened.");
    }
    assertOwnedRegularFile(after);
  } catch (error) {
    fsSync.closeSync(fd);
    throw error;
  }
  return fd;
}

export function createRegularFileAtSync(parentFd, name, mode = 0o600) {
  const fd = fsSync.openSync(
    descriptorPath(parentFd, name),
    fsSync.constants.O_RDWR |
      fsSync.constants.O_CREAT |
      fsSync.constants.O_EXCL |
      fsSync.constants.O_NOFOLLOW,
    mode,
  );
  try {
    assertOwnedRegularFile(fsSync.fstatSync(fd));
  } catch (error) {
    fsSync.closeSync(fd);
    throw error;
  }
  return fd;
}

export function renameEntryAtSync(parentFd, oldName, newName) {
  fsSync.renameSync(
    descriptorPath(parentFd, oldName),
    descriptorPath(parentFd, newName),
  );
}

export function unlinkEntryAtSync(parentFd, name) {
  fsSync.unlinkSync(descriptorPath(parentFd, name));
}

export async function createRegularFileAt(parentFd, name, data, mode = 0o600) {
  const filePath = descriptorPath(parentFd, name);
  const handle = await fs.open(
    filePath,
    fsSync.constants.O_WRONLY |
      fsSync.constants.O_CREAT |
      fsSync.constants.O_EXCL |
      fsSync.constants.O_NOFOLLOW,
    mode,
  );

  try {
    assertOwnedRegularFile(await handle.stat());
    await handle.writeFile(data);
    await handle.sync();
  } finally {
    await handle.close();
  }
}

export async function removeEntryAt(parentFd, name) {
  const entryPath = descriptorPath(parentFd, name);
  const before = await fs.lstat(entryPath);
  if (before.isDirectory() && !before.isSymbolicLink()) {
    throw new Error("Refusing to remove a staging directory as a file.");
  }
  await fs.unlink(entryPath);
}

export async function openFilePathAt(rootFd, relativePath) {
  const parts = relativePath.split("/");
  if (parts.length === 0 || parts.some((part) => !part)) {
    throw new Error("Invalid staging file path.");
  }

  const directories = [];
  let parentFd = rootFd;
  try {
    for (const part of parts.slice(0, -1)) {
      const handle = await openDirectoryAt(parentFd, part);
      directories.push(handle);
      parentFd = handle.fd;
    }
    return await openRegularFileAt(parentFd, parts.at(-1));
  } finally {
    for (const directory of directories.reverse()) await directory.close();
  }
}

export async function writeFilePathAt(rootFd, relativePath, data) {
  const parts = relativePath.split("/");
  if (parts.length === 0 || parts.some((part) => !part)) {
    throw new Error("Invalid staging file path.");
  }

  const directories = [];
  let parentFd = rootFd;
  try {
    for (const part of parts.slice(0, -1)) {
      const handle = await openDirectoryAt(parentFd, part, { create: true });
      directories.push(handle);
      parentFd = handle.fd;
    }
    await createRegularFileAt(parentFd, parts.at(-1), data);
  } finally {
    for (const directory of directories.reverse()) await directory.close();
  }
}
