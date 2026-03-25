import os from 'node:os';
import path from 'node:path';
import { mkdir, readFile, writeFile } from 'node:fs/promises';

const CONFIG_DIR = path.join(os.homedir(), '.cpanel-acme-ssl');
const ACCOUNTS_FILE = path.join(CONFIG_DIR, 'accounts.json');

function normalizeAccounts(payload) {
  if (!payload || typeof payload !== 'object') {
    return [];
  }

  if (Array.isArray(payload.accounts)) {
    return payload.accounts.filter((account) => account && typeof account === 'object');
  }

  if (Array.isArray(payload)) {
    return payload.filter((account) => account && typeof account === 'object');
  }

  return [];
}

export async function loadAccounts() {
  try {
    const raw = await readFile(ACCOUNTS_FILE, 'utf8');
    return normalizeAccounts(JSON.parse(raw));
  } catch (error) {
    if (error.code === 'ENOENT') {
      return [];
    }

    throw error;
  }
}

export async function saveAccounts(accounts) {
  await mkdir(CONFIG_DIR, { recursive: true });
  await writeFile(
    ACCOUNTS_FILE,
    JSON.stringify({ accounts }, null, 2),
    { mode: 0o600 }
  );
}

export function upsertAccount(accounts, account) {
  const key = `${account.host}:${account.port}:${account.username}`.toLowerCase();
  const next = accounts.filter((item) => `${item.host}:${item.port}:${item.username}`.toLowerCase() !== key);

  next.push({
    name: account.name,
    host: account.host,
    port: account.port,
    username: account.username,
    password: account.password
  });

  return next.sort((a, b) => a.name.localeCompare(b.name));
}

export function getAccountsFilePath() {
  return ACCOUNTS_FILE;
}
