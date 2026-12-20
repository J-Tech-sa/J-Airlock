// SPDX-License-Identifier: Apache-2.0
import * as fs from 'node:fs';
import * as path from 'node:path';
import { randomBytes } from 'node:crypto';
import {
  AIRLOCK_ERROR_CODES,
  AirlockEgressDisabledError,
  AirlockError,
  AirlockForbiddenError,
  CANONICAL_EXTERNAL_RUNTIME_IDS,
  ROLE_RANKS,
  normalizeExternalRuntimeId,
  type AirlockProfileId,
  type CanonicalExternalRuntimeId,
  type ExternalToggleSnapshot,
  type ExternalToggleStateUpdate,
  type Role,
} from '../schema/index.js';
import {
  assertNonPrcAirlockTarget,
  assertSafeResolvedIp,
  parseIpv4Uint32,
  parseIpv6Hextets,
  validateExternalUrl,
} from '../policy/index.js';

const MODEL_RUNTIME_IDS: readonly CanonicalExternalRuntimeId[] = CANONICAL_EXTERNAL_RUNTIME_IDS.filter(
  (id) => id !== 'mcp_http_sse',
);

const LOCAL_DEFAULT_RUNTIMES = new Set<CanonicalExternalRuntimeId>(['ollama', 'lmstudio']);

export interface AirlockToggleStoreOptions {
  readonly filePath?: string | undefined;
  readonly profile?: AirlockProfileId | undefined;
  readonly env?: Readonly<Record<string, string | undefined>> | undefined;
  readonly extraAirgapEnvKeys?: readonly string[] | undefined;
  readonly reservedControlPorts?: ReadonlyArray<number | readonly [number, number]> | undefined;
  readonly allowPrivateNetwork?: boolean | undefined;
  readonly allowPublicWan?: boolean | undefined;
}

function createEmptyRuntimesMap(): Record<CanonicalExternalRuntimeId, boolean> {
  return {
    ollama: false,
    lmstudio: false,
    openai: false,
    gemini: false,
    anthropic: false,
    grok: false,
    openai_compatible: false,
    mcp_http_sse: false,
  };
}

export class AirlockToggleStore {
  private readonly filePath: string | undefined;
  private readonly profile: AirlockProfileId;
  private readonly envOverride: Readonly<Record<string, string | undefined>> | undefined;
  private readonly extraAirgapEnvKeys: readonly string[];
  private readonly reservedControlPorts: ReadonlyArray<number | readonly [number, number]> | undefined;
  private readonly allowPrivateNetwork: boolean;
  private readonly allowPublicWan: boolean;

  private masterEnabled = false;
  private runtimes: Record<CanonicalExternalRuntimeId, boolean> = createEmptyRuntimesMap();
  private baseUrls: Partial<Record<CanonicalExternalRuntimeId, string>> = {};
  private updatedAt: string = new Date().toISOString();

  constructor(options?: AirlockToggleStoreOptions) {
    this.filePath = options?.filePath;
    this.profile = options?.profile ?? 'saudi-sme';
    this.envOverride = options?.env;
    this.extraAirgapEnvKeys = options?.extraAirgapEnvKeys ?? [];
    this.reservedControlPorts = options?.reservedControlPorts;
    this.allowPrivateNetwork = options?.allowPrivateNetwork ?? false;
    this.allowPublicWan = options?.allowPublicWan ?? false;

    if (this.filePath) {
      this.loadFromDisk();
    }
    if (this.isAirgapLocked()) {
      this.forceAirgapLockInMemory();
    }
  }

  getProfile(): AirlockProfileId {
    return this.profile;
  }

  isAirgapLocked(): boolean {
    const activeEnv = this.envOverride ?? process.env;
    if (activeEnv['J_AIRLOCK_AIRGAP_LOCK'] === '1' || this.profile === 'strict-airgap') {
      return true;
    }
    for (const key of this.extraAirgapEnvKeys) {
      if (activeEnv[key] === '1') return true;
    }
    return false;
  }

  isMasterEnabled(): boolean {
    if (this.isAirgapLocked()) return false;
    return this.masterEnabled;
  }

  isRuntimeEnabled(rawId: CanonicalExternalRuntimeId | string): boolean {
    if (!this.isMasterEnabled()) return false;
    const canonical = normalizeExternalRuntimeId(rawId);
    if (!canonical) return false;
    return this.runtimes[canonical] === true;
  }

  hasActiveExternalModel(): boolean {
    if (!this.isMasterEnabled()) return false;
    return MODEL_RUNTIME_IDS.some((id) => this.runtimes[id] === true);
  }

  getBaseUrl(id: CanonicalExternalRuntimeId): string | undefined {
    return this.baseUrls[id];
  }

  getSnapshot(): ExternalToggleSnapshot {
    const locked = this.isAirgapLocked();
    const runtimesCopy = createEmptyRuntimesMap();
    if (!locked) {
      for (const id of CANONICAL_EXTERNAL_RUNTIME_IDS) {
        runtimesCopy[id] = this.runtimes[id];
      }
    }
    const baseUrlsCopy: Partial<Record<CanonicalExternalRuntimeId, string>> = {};
    for (const id of CANONICAL_EXTERNAL_RUNTIME_IDS) {
      const url = this.baseUrls[id];
      if (url !== undefined) baseUrlsCopy[id] = url;
    }
    return {
      masterEnabled: locked ? false : this.masterEnabled,
      runtimes: Object.freeze(runtimesCopy),
      baseUrls: Object.freeze(baseUrlsCopy),
      updatedAt: this.updatedAt,
    };
  }

  setToggleState(
    updates: ExternalToggleStateUpdate,
    callerRole: Role = 'admin',
  ): ExternalToggleSnapshot {
    this.assertAdminRole(callerRole);

    if (this.isAirgapLocked()) {
      const requestsActivation =
        updates.masterEnabled === true ||
        updates.enableAll === true ||
        Object.values(updates.runtimes ?? {}).some((v) => v === true);
      if (requestsActivation) {
        throw new AirlockEgressDisabledError(
          'Door 1 external egress is locked OFF by sovereign air-gap policy',
          AIRLOCK_ERROR_CODES.SOVEREIGN_AIRGAP_LOCKED,
        );
      }
    }

    const nextRuntimes = { ...this.runtimes };
    const nextBaseUrls = { ...this.baseUrls };
    let nextMaster = this.masterEnabled;

    if (updates.enableAll === true) {
      for (const id of MODEL_RUNTIME_IDS) {
        nextRuntimes[id] = true;
      }
      nextRuntimes.mcp_http_sse = updates.includeRemoteMcp === true;
    }

    if (updates.runtimes) {
      for (const [rawKey, enabled] of Object.entries(updates.runtimes)) {
        if (enabled === undefined) continue;
        const canonical = normalizeExternalRuntimeId(rawKey);
        if (!canonical) {
          throw new AirlockError(
            AIRLOCK_ERROR_CODES.EXTERNAL_URL_INVALID,
            `Unknown external runtime identifier '${rawKey}'`,
            { status: 400, details: { runtime: rawKey, wanEgressBytes: 0 } },
          );
        }
        if (
          canonical === 'mcp_http_sse' &&
          updates.enableAll === true &&
          updates.includeRemoteMcp !== true &&
          enabled === true
        ) {
          continue;
        }
        nextRuntimes[canonical] = Boolean(enabled);
      }
    }

    if (updates.baseUrls) {
      for (const [rawKey, rawUrl] of Object.entries(updates.baseUrls)) {
        const canonical = normalizeExternalRuntimeId(rawKey);
        if (!canonical) {
          throw new AirlockError(
            AIRLOCK_ERROR_CODES.EXTERNAL_URL_INVALID,
            `Unknown external runtime identifier '${rawKey}' in baseUrls`,
            { status: 400, details: { runtime: rawKey, wanEgressBytes: 0 } },
          );
        }
        if (rawUrl === undefined || rawUrl === '') {
          delete nextBaseUrls[canonical];
          continue;
        }
        this.validateRuntimeBaseUrl(canonical, rawUrl);
        nextBaseUrls[canonical] = rawUrl;
      }
    }

    if (updates.masterEnabled !== undefined) {
      nextMaster = Boolean(updates.masterEnabled);
    }

    if (this.isAirgapLocked()) {
      nextMaster = false;
      for (const id of CANONICAL_EXTERNAL_RUNTIME_IDS) {
        nextRuntimes[id] = false;
      }
    }

    this.masterEnabled = nextMaster;
    this.runtimes = nextRuntimes;
    this.baseUrls = nextBaseUrls;
    this.updatedAt = new Date().toISOString();
    this.persistAtomically();
    return this.getSnapshot();
  }

  restoreSnapshot(snapshot: ExternalToggleSnapshot, callerRole: Role = 'admin'): ExternalToggleSnapshot {
    this.assertAdminRole(callerRole);
    const nextRuntimes = createEmptyRuntimesMap();
    for (const id of CANONICAL_EXTERNAL_RUNTIME_IDS) {
      nextRuntimes[id] = Boolean(snapshot.runtimes[id]);
    }
    const nextBaseUrls: Partial<Record<CanonicalExternalRuntimeId, string>> = {};
    if (snapshot.baseUrls) {
      for (const id of CANONICAL_EXTERNAL_RUNTIME_IDS) {
        const url = snapshot.baseUrls[id];
        if (typeof url === 'string' && url.length > 0) {
          this.validateRuntimeBaseUrl(id, url);
          nextBaseUrls[id] = url;
        }
      }
    }
    if (this.isAirgapLocked() && (snapshot.masterEnabled || Object.values(nextRuntimes).some(Boolean))) {
      throw new AirlockEgressDisabledError(
        'Cannot restore active Door 1 toggles while sovereign air-gap lock is active',
        AIRLOCK_ERROR_CODES.SOVEREIGN_AIRGAP_LOCKED,
      );
    }
    this.masterEnabled = snapshot.masterEnabled;
    this.runtimes = nextRuntimes;
    this.baseUrls = nextBaseUrls;
    this.updatedAt = new Date().toISOString();
    this.persistAtomically();
    return this.getSnapshot();
  }

  assertReadyForRuntime(runtimeId: CanonicalExternalRuntimeId): void {
    if (this.isAirgapLocked()) {
      throw new AirlockEgressDisabledError(
        'Door 1 external egress is locked OFF by sovereign air-gap policy',
        AIRLOCK_ERROR_CODES.SOVEREIGN_AIRGAP_LOCKED,
      );
    }
    if (!this.masterEnabled || this.runtimes[runtimeId] !== true) {
      throw new AirlockEgressDisabledError(
        `Door 1 external runtime '${runtimeId}' is disabled (masterEnabled=${this.masterEnabled}, runtimeEnabled=${this.runtimes[runtimeId]})`,
        AIRLOCK_ERROR_CODES.EXTERNAL_ABSENT,
      );
    }
  }

  private assertAdminRole(callerRole: Role): void {
    if (ROLE_RANKS[callerRole] < ROLE_RANKS.admin) {
      throw new AirlockForbiddenError(
        `Role '${callerRole}' cannot modify Door 1 external toggle state (requires admin rank ${ROLE_RANKS.admin})`,
      );
    }
  }

  private validateRuntimeBaseUrl(runtimeId: CanonicalExternalRuntimeId, url: string): void {
    assertNonPrcAirlockTarget({ url, provider: runtimeId });
    const parsed = validateExternalUrl(url, { reservedControlPorts: this.reservedControlPorts });
    const normHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    const isIpLiteral = parseIpv4Uint32(normHost) !== null || parseIpv6Hextets(normHost) !== null;
    if (isIpLiteral) {
      const isLocalDefault = LOCAL_DEFAULT_RUNTIMES.has(runtimeId);
      assertSafeResolvedIp(normHost, {
        allowPrivateNetwork: isLocalDefault ? true : this.allowPrivateNetwork,
        requireLocalPrivate: isLocalDefault ? !this.allowPublicWan : false,
      });
    }
  }

  private forceAirgapLockInMemory(): void {
    this.masterEnabled = false;
    this.runtimes = createEmptyRuntimesMap();
  }

  private loadFromDisk(): void {
    if (!this.filePath) return;
    let fd: number;
    try {
      fd = fs.openSync(this.filePath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT') return;
      if (code === 'ELOOP') {
        throw new AirlockError(
          AIRLOCK_ERROR_CODES.EXTERNAL_URL_INVALID,
          `Refusing non-regular or symlinked toggle state file '${this.filePath}'`,
          { status: 400, details: { wanEgressBytes: 0 } },
        );
      }
      throw err;
    }
    let rawText: string;
    try {
      if (!fs.fstatSync(fd).isFile()) {
        throw new AirlockError(
          AIRLOCK_ERROR_CODES.EXTERNAL_URL_INVALID,
          `Refusing non-regular or symlinked toggle state file '${this.filePath}'`,
          { status: 400, details: { wanEgressBytes: 0 } },
        );
      }
      rawText = fs.readFileSync(fd, 'utf8');
    } finally {
      fs.closeSync(fd);
    }
    const parsed = JSON.parse(rawText) as Partial<ExternalToggleSnapshot>;
    const loadedRuntimes = createEmptyRuntimesMap();
    if (parsed.runtimes && typeof parsed.runtimes === 'object') {
      for (const [rawKey, val] of Object.entries(parsed.runtimes)) {
        const canonical = normalizeExternalRuntimeId(rawKey);
        if (!canonical) {
          throw new AirlockError(
            AIRLOCK_ERROR_CODES.EXTERNAL_URL_INVALID,
            `Invalid runtime key '${rawKey}' in toggle file`,
            { status: 400, details: { wanEgressBytes: 0 } },
          );
        }
        loadedRuntimes[canonical] = Boolean(val);
      }
    }
    const loadedBaseUrls: Partial<Record<CanonicalExternalRuntimeId, string>> = {};
    if (parsed.baseUrls && typeof parsed.baseUrls === 'object') {
      for (const [rawKey, rawUrl] of Object.entries(parsed.baseUrls)) {
        const canonical = normalizeExternalRuntimeId(rawKey);
        if (!canonical || typeof rawUrl !== 'string') {
          throw new AirlockError(
            AIRLOCK_ERROR_CODES.EXTERNAL_URL_INVALID,
            `Invalid baseUrls entry '${rawKey}' in toggle file`,
            { status: 400, details: { wanEgressBytes: 0 } },
          );
        }
        this.validateRuntimeBaseUrl(canonical, rawUrl);
        loadedBaseUrls[canonical] = rawUrl;
      }
    }
    this.masterEnabled = Boolean(parsed.masterEnabled);
    this.runtimes = loadedRuntimes;
    this.baseUrls = loadedBaseUrls;
    if (typeof parsed.updatedAt === 'string') {
      this.updatedAt = parsed.updatedAt;
    }
  }

  private persistAtomically(): void {
    if (!this.filePath) return;
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.chmodSync(dir, 0o700);
    const tmpPath = `${this.filePath}.tmp.${process.pid}.${randomBytes(6).toString('hex')}`;
    const payload = JSON.stringify(this.getSnapshot(), null, 2);
    try {
      fs.writeFileSync(tmpPath, payload, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
      fs.renameSync(tmpPath, this.filePath);
      fs.chmodSync(this.filePath, 0o600);
    } catch (err) {
      try {
        if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
      } catch {
        // Ignore cleanup failure when rethrowing original atomic write error
      }
      throw err;
    }
  }
}
