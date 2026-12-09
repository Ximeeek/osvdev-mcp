import path from 'node:path';
import { AppError } from './errors.js';

export type TransportMode = 'auto' | 'http' | 'solver';

export interface Config {
  mode: TransportMode;
  timeoutMs: number;
  operationTimeoutMs: number;
  cacheTtlMs: number;
  requestIntervalMs: number;
  solverURL: string;
  solverAutoStart: boolean;
  dataDir: string;
}

function integer(env: NodeJS.ProcessEnv, key: string, fallback: number, min: number, max: number): number {
  const raw = env[`OSVDEV_${key}`];
  if (raw === undefined || raw === '') return fallback;
  if (!/^\d+$/.test(raw)) throw new AppError('INVALID_CONFIGURATION', `OSVDEV_${key} must be an integer from ${min} to ${max}.`);
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new AppError('INVALID_CONFIGURATION', `OSVDEV_${key} must be an integer from ${min} to ${max}.`);
  }
  return value;
}

function boolean(env: NodeJS.ProcessEnv, key: string, fallback: boolean): boolean {
  const raw = env[`OSVDEV_${key}`];
  if (raw === undefined || raw === '') return fallback;
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  throw new AppError('INVALID_CONFIGURATION', `OSVDEV_${key} must be true or false.`);
}

export function readConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const rawMode = env.OSVDEV_TRANSPORT ?? 'auto';
  if (!['auto', 'http', 'solver'].includes(rawMode)) {
    throw new AppError('INVALID_CONFIGURATION', 'OSVDEV_TRANSPORT must be auto, http, or solver.');
  }
  const dataDir = env.OSVDEV_DATA_DIR?.trim();
  if (dataDir && (!path.isAbsolute(dataDir) || dataDir.includes('\0'))) {
    throw new AppError('INVALID_CONFIGURATION', 'OSVDEV_DATA_DIR must be an absolute path.');
  }
  const solverURL = env.OSVDEV_SOLVER_URL?.trim() || 'http://127.0.0.1:8191/v1';
  let solver: URL;
  try { solver = new URL(solverURL); }
  catch { throw new AppError('INVALID_CONFIGURATION', 'OSVDEV_SOLVER_URL must be a local FlareSolverr /v1 URL.'); }
  if (solver.protocol !== 'http:' || !['127.0.0.1', '::1', '[::1]', 'localhost'].includes(solver.hostname)
    || solver.pathname.replace(/\/$/, '') !== '/v1' || solver.search || solver.hash || solver.username || solver.password) {
    throw new AppError('INVALID_CONFIGURATION', 'OSVDEV_SOLVER_URL must use http://127.0.0.1:<port>/v1 or localhost.');
  }
  return {
    mode: rawMode as TransportMode,
    timeoutMs: integer(env, 'TIMEOUT_MS', 20_000, 250, 120_000),
    operationTimeoutMs: integer(env, 'OPERATION_TIMEOUT_MS', 180_000, 1_000, 300_000),
    cacheTtlMs: integer(env, 'CACHE_TTL_MS', 60_000, 0, 3_600_000),
    requestIntervalMs: integer(env, 'REQUEST_INTERVAL_MS', 200, 0, 10_000),
    solverURL: solver.href.replace(/\/$/, ''),
    solverAutoStart: boolean(env, 'SOLVER_AUTO_START', process.platform === 'win32'),
    dataDir: dataDir ? path.resolve(dataDir) : path.resolve(process.cwd(), '.osvdev-mcp'),
  };
}
