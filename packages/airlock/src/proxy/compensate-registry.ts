// SPDX-License-Identifier: Apache-2.0
import { TaacError, type ToolContext } from '@j-tech-sa/taac';

export type TierACompensateHandler<
  TInput = Record<string, unknown>,
  TReceipt = unknown,
> = (input: TInput, receipt: TReceipt, ctx: ToolContext) => Promise<void> | void;

export interface TierACompensateRegistration<
  TInput = Record<string, unknown>,
  TReceipt = unknown,
> {
  readonly toolId: string;
  readonly hookId: string;
  readonly description: string;
  readonly verified: boolean;
  readonly registeredAtIso: string;
  readonly registeredBy: string;
  readonly verifyHook?: (() => Promise<boolean> | boolean) | undefined;
  readonly compensate: TierACompensateHandler<TInput, TReceipt>;
}

export interface TierACompensatePublicDescriptor {
  readonly toolId: string;
  readonly hookId: string;
  readonly description: string;
  readonly verified: boolean;
  readonly registeredAtIso: string;
  readonly registeredBy: string;
}

export interface RegisterTierACompensationInput<
  TInput = Record<string, unknown>,
  TReceipt = unknown,
> {
  readonly toolId: string;
  readonly hookId?: string | undefined;
  readonly description?: string | undefined;
  readonly verified?: boolean | undefined;
  readonly registeredBy?: string | undefined;
  readonly verifyHook?: (() => Promise<boolean> | boolean) | undefined;
  readonly compensate: TierACompensateHandler<TInput, TReceipt>;
}

export interface TierAReversibilityResolution {
  readonly reversibility: 'reversible' | 'irreversible';
  readonly reversible: boolean;
  readonly verified: boolean;
  readonly compensateRegistered: boolean;
  readonly compensateHookId: string | null;
}

function toPublicDescriptor(entry: TierACompensateRegistration<any, any>): TierACompensatePublicDescriptor {
  return Object.freeze({
    toolId: entry.toolId,
    hookId: entry.hookId,
    description: entry.description,
    verified: entry.verified,
    registeredAtIso: entry.registeredAtIso,
    registeredBy: entry.registeredBy,
  });
}

function defaultHookIdForTool(toolId: string): string {
  return `comp_${toolId.trim().replace(/[^a-zA-Z0-9._-]/g, '_')}`;
}

export class TierACompensateRegistry {
  private readonly entries = new Map<string, TierACompensateRegistration<any, any>>();

  register<TInput = Record<string, unknown>, TReceipt = unknown>(
    input: RegisterTierACompensationInput<TInput, TReceipt>,
  ): TierACompensateRegistration<TInput, TReceipt> {
    const toolId = typeof input.toolId === 'string' ? input.toolId.trim() : '';
    if (!toolId) {
      throw TaacError.inputValidationFailed('Tier A compensation requires a non-empty toolId');
    }
    if (typeof input.compensate !== 'function') {
      throw TaacError.needsUndoHandler(toolId, {
        reason: 'Tier A compensation hook must provide an executable compensate(input, receipt) function',
      });
    }
    const hookId = input.hookId?.trim() || defaultHookIdForTool(toolId);
    const description =
      input.description?.trim() || `Verified opt-in compensation handler for Tier A tool '${toolId}'`;
    const registered: TierACompensateRegistration<TInput, TReceipt> = Object.freeze({
      toolId,
      hookId,
      description,
      verified: input.verified === true,
      registeredAtIso: new Date().toISOString(),
      registeredBy: input.registeredBy?.trim() || 'system',
      ...(input.verifyHook !== undefined ? { verifyHook: input.verifyHook } : {}),
      compensate: input.compensate,
    });
    this.entries.set(toolId, registered);
    return registered;
  }

  async verify(
    toolId: string,
    probe?: (handler: TierACompensateHandler<any, any>) => Promise<boolean> | boolean,
  ): Promise<TierACompensateRegistration<any, any>> {
    const entry = this.entries.get(toolId);
    if (!entry) {
      throw TaacError.toolNotFound(toolId);
    }
    if (typeof entry.compensate !== 'function') {
      throw TaacError.needsUndoHandler(toolId);
    }
    if (entry.verifyHook !== undefined) {
      const ok = Boolean(await entry.verifyHook());
      if (!ok) {
        throw TaacError.needsUndoHandler(toolId, { reason: 'Compensation verifyHook returned false' });
      }
    }
    if (probe !== undefined) {
      const ok = Boolean(await probe(entry.compensate));
      if (!ok) {
        throw TaacError.needsUndoHandler(toolId, { reason: 'Compensation verification probe returned false' });
      }
    }
    const verifiedEntry: TierACompensateRegistration<any, any> = Object.freeze({
      ...entry,
      verified: true,
    });
    this.entries.set(toolId, verifiedEntry);
    return verifiedEntry;
  }

  unregister(toolId: string): boolean {
    return this.entries.delete(toolId);
  }

  get(toolId: string): TierACompensateRegistration<any, any> | undefined {
    return this.entries.get(toolId);
  }

  list(): readonly TierACompensatePublicDescriptor[] {
    return Array.from(this.entries.values(), toPublicDescriptor);
  }

  resolveReversibility(toolId: string): TierAReversibilityResolution {
    const entry = this.entries.get(toolId);
    if (!entry || !entry.verified) {
      return Object.freeze({
        reversibility: 'irreversible',
        reversible: false,
        verified: false,
        compensateRegistered: Boolean(entry),
        compensateHookId: null,
      });
    }
    return Object.freeze({
      reversibility: 'reversible',
      reversible: true,
      verified: true,
      compensateRegistered: true,
      compensateHookId: entry.hookId,
    });
  }
}
