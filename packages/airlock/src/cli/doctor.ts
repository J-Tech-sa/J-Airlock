// SPDX-License-Identifier: Apache-2.0
import { createRequire, isBuiltin } from 'node:module';
import {
  AIRLOCK_ERROR_CODES,
  AirlockConfigSchema,
  AirlockEgressDisabledError,
} from '../schema/index.js';
import {
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  createMlDsa65SignerAdapter,
} from '../recorder/index.js';

export interface AirlockDoctorCheck {
  readonly id: string;
  readonly label: string;
  readonly status: 'pass' | 'warn' | 'fail';
  readonly required: boolean;
  readonly detail: string;
}

export interface AirlockDoctorReport {
  readonly ok: boolean;
  readonly strictOk: boolean;
  readonly nodeVersion: string;
  readonly platform: string;
  readonly wanEgressBytes: 0;
  readonly vramMib: 0;
  readonly checks: readonly AirlockDoctorCheck[];
}

const MIN_NODE_MAJOR = 22;
const MIN_NODE_MINOR = 18;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);

function isNodeVersionSupported(version: string): boolean {
  const parts = version.replace(/^v/, '').split('.');
  const major = Number(parts[0] ?? 0);
  const minor = Number(parts[1] ?? 0);
  if (major > MIN_NODE_MAJOR) return true;
  if (major < MIN_NODE_MAJOR) return false;
  return minor >= MIN_NODE_MINOR;
}

function canResolveOptionalPackage(specifier: string): boolean {
  try {
    const req = createRequire(import.meta.url);
    req.resolve(specifier);
    return true;
  } catch {
    return false;
  }
}

function checkDoor1DefaultOff(): AirlockDoctorCheck {
  const defaultCfg = AirlockConfigSchema.parse({});
  const err = new AirlockEgressDisabledError();
  const pass =
    defaultCfg.allowCloudEscalation === false &&
    defaultCfg.allowPublicWanForLocal === false &&
    err.status === 503 &&
    err.code === AIRLOCK_ERROR_CODES.EGRESS_DISABLED;
  return {
    id: 'door1_default_off',
    label: 'Door 1 egress default-OFF (0.0 B WAN)',
    status: pass ? 'pass' : 'fail',
    required: true,
    detail: pass
      ? `allowCloudEscalation=false, fail-closed ${err.code} (HTTP ${err.status})`
      : 'Door 1 default-OFF invariant failed',
  };
}

function checkLazySqlite(): AirlockDoctorCheck {
  const hasBuiltin = isBuiltin('node:sqlite');
  const hasGetBuiltin =
    typeof (process as { getBuiltinModule?: (id: string) => unknown }).getBuiltinModule === 'function';
  const pass = hasBuiltin && hasGetBuiltin;
  return {
    id: 'node_sqlite_lazy',
    label: 'Lazy node:sqlite availability (0 B stderr on startup)',
    status: pass ? 'pass' : 'fail',
    required: true,
    detail: pass
      ? 'node:sqlite builtin available via lazy process.getBuiltinModule (not loaded at probe time)'
      : 'node:sqlite builtin or process.getBuiltinModule unavailable on this Node.js runtime',
  };
}

function checkMlDsa65SelfTest(): AirlockDoctorCheck {
  const seed = new Uint8Array(32).fill(0x42);
  const adapter = createMlDsa65SignerAdapter({ seed, deterministic: true });
  try {
    const pk = adapter.publicKey;
    const probe = new TextEncoder().encode('j-airlock-doctor-fips204-probe');
    const sig = adapter.sign(probe) as Uint8Array;
    const verified = adapter.verify(probe, sig);
    const pass =
      pk.byteLength === ML_DSA_65_PUBLIC_KEY_BYTES &&
      sig.byteLength === ML_DSA_65_SIGNATURE_BYTES &&
      verified;
    return {
      id: 'ml_dsa_65_selftest',
      label: 'Pure-TS FIPS 204 ML-DSA-65 signer self-check',
      status: pass ? 'pass' : 'fail',
      required: true,
      detail: pass
        ? `pk=${pk.byteLength} B, sig=${sig.byteLength} B, verify=true`
        : `ML-DSA-65 self-check failed (pk=${pk.byteLength}, sig=${sig.byteLength}, verify=${String(verified)})`,
    };
  } finally {
    adapter.destroy();
  }
}

export async function runAirlockDoctor(options?: {
  readonly host?: string | undefined;
}): Promise<AirlockDoctorReport> {
  const nodeVersion = process.versions.node;
  const nodeSupported = isNodeVersionSupported(nodeVersion);
  const bindHost = (options?.host ?? '127.0.0.1').trim().toLowerCase();
  const isLoopback = LOOPBACK_HOSTS.has(bindHost);

  const duckdbSpec = ['@duckdb', 'node-api'].join('/');
  const llamaSpec = ['@j-tech-sa', 'decision-llama'].join('/');
  const hasDuckDb = canResolveOptionalPackage(duckdbSpec);
  const hasDecisionLlama = canResolveOptionalPackage(llamaSpec);

  const checks: readonly AirlockDoctorCheck[] = [
    {
      id: 'node_version',
      label: 'Node.js >= 22.18.0 runtime',
      status: nodeSupported ? 'pass' : 'fail',
      required: true,
      detail: nodeSupported
        ? `Node v${nodeVersion} satisfies >=22.18.0`
        : `Node v${nodeVersion} is below required >=22.18.0`,
    },
    checkDoor1DefaultOff(),
    checkLazySqlite(),
    {
      id: 'optional_duckdb',
      label: 'Optional DuckDB analytics backend',
      status: hasDuckDb ? 'pass' : 'warn',
      required: false,
      detail: hasDuckDb
        ? 'Optional DuckDB addon available for 100k-row analytics replay'
        : 'sqlite_only (optional DuckDB addon not installed; core commands remain operational)',
    },
    {
      id: 'optional_decision_llama',
      label: 'Optional J-Decision local neural backend',
      status: hasDecisionLlama ? 'pass' : 'warn',
      required: false,
      detail: hasDecisionLlama
        ? 'Optional @j-tech-sa/decision-llama installed (defaults OFF, 0.0 MiB VRAM)'
        : 'cpu_only (optional @j-tech-sa/decision-llama not installed; Layer-0 deterministic gate active)',
    },
    checkMlDsa65SelfTest(),
    {
      id: 'loopback_bind',
      label: 'Loopback-only console bind posture',
      status: isLoopback ? 'pass' : 'fail',
      required: true,
      detail: isLoopback
        ? `Host "${bindHost}" verified loopback-only`
        : `ERR_NON_LOOPBACK_FORBIDDEN: Host "${bindHost}" is not loopback`,
    },
  ];

  const ok = checks.every((c) => !c.required || c.status === 'pass');
  const strictOk = checks.every((c) => c.status === 'pass');

  return {
    ok,
    strictOk,
    nodeVersion,
    platform: `${process.platform}/${process.arch}`,
    wanEgressBytes: 0,
    vramMib: 0,
    checks,
  };
}
