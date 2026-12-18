// SPDX-License-Identifier: Apache-2.0
import {
  ROLE_RANKS,
  TaacError,
  checkRbac,
  definePort,
  defineTool,
  z,
  type ToolDefinition,
} from '@j-tech-sa/taac';
import {
  TierACompensateRegistry,
  type TierACompensateHandler,
} from './compensate-registry.js';

z.config({ jitless: true });

export interface TierACompensatePorts {
  readonly compensateRegistry: TierACompensateRegistry;
  readonly resolveCompensateHook?:
    | ((hookId: string, toolId: string) => TierACompensateHandler<any, any> | undefined)
    | undefined;
  readonly onRegistryChanged?: ((toolId: string) => Promise<void> | void) | undefined;
}

export const TIER_A_COMPENSATE_PORT = definePort<TierACompensatePorts>({
  id: 'tierACompensate',
  summary: 'Port for inspecting and registering verified Tier A MCP compensation hooks',
});

const ListCompensationsInputSchema = z.object({
  toolId: z.string().min(1).optional(),
  verifiedOnly: z.boolean().optional(),
});

const CompensationDescriptorSchema = z.object({
  toolId: z.string(),
  hookId: z.string(),
  description: z.string(),
  verified: z.boolean(),
  registeredAtIso: z.string(),
  registeredBy: z.string(),
});

const ListCompensationsOutputSchema = z.object({
  items: z.array(CompensationDescriptorSchema),
  total: z.number().int().nonnegative(),
});

export function createTierAListCompensationsTool(): ToolDefinition<
  z.infer<typeof ListCompensationsInputSchema>,
  z.infer<typeof ListCompensationsOutputSchema>,
  TierACompensatePorts,
  'airlock.tier_a.list_compensations'
> {
  return defineTool<
    z.infer<typeof ListCompensationsInputSchema>,
    z.infer<typeof ListCompensationsOutputSchema>,
    TierACompensatePorts,
    'airlock.tier_a.list_compensations'
  >({
    id: 'airlock.tier_a.list_compensations',
    version: '1.0.0',
    summary: 'List undo hooks',
    summaryAr: 'عرض خطافات التراجع',
    tags: ['airlock', 'tier_a', 'mcp', 'compensation', 'audit'],
    mutates: false,
    policy: {
      minRole: 'auditor',
      plane: 'plane-2',
      auditClassification: 'tier_a_compensation_list',
    },
    input: ListCompensationsInputSchema,
    output: ListCompensationsOutputSchema,
    async execute(input, ctx) {
      checkRbac(ctx.callerRole, { mutates: false, policy: { minRole: 'auditor' } });
      const reg = ctx.ports.compensateRegistry;
      const filtered = reg.list().filter((entry) => {
        if (input.toolId !== undefined && entry.toolId !== input.toolId) return false;
        if (input.verifiedOnly === true && !entry.verified) return false;
        return true;
      });
      return { data: { items: [...filtered], total: filtered.length } };
    },
    goldenTests: [
      {
        name: 'list-compensations-auditor-readonly',
        mockPorts: () => ({ compensateRegistry: new TierACompensateRegistry() }),
        input: {},
        expectOutput: (out) => Array.isArray(out.items) && out.total === 0,
      },
    ],
  });
}

const RegisterCompensationInputSchema = z.object({
  toolId: z.string().min(1),
  hookId: z.string().min(1),
  description: z.string().min(1).max(240).optional(),
  verifyNow: z.boolean().optional(),
});

const RegisterCompensationOutputSchema = z.object({
  registered: z.boolean(),
  toolId: z.string(),
  hookId: z.string(),
  verified: z.boolean(),
  reversibility: z.enum(['reversible', 'irreversible']),
  reversible: z.boolean(),
});

interface RegisterCompensationUndoPayload {
  readonly toolId: string;
  readonly previousHookId: string | null;
  readonly previousDescription: string | null;
  readonly previousVerified: boolean;
  readonly previousRegisteredBy: string | null;
}

export function createTierARegisterCompensationTool(): ToolDefinition<
  z.infer<typeof RegisterCompensationInputSchema>,
  z.infer<typeof RegisterCompensationOutputSchema>,
  TierACompensatePorts,
  'airlock.tier_a.register_compensation'
> {
  return defineTool<
    z.infer<typeof RegisterCompensationInputSchema>,
    z.infer<typeof RegisterCompensationOutputSchema>,
    TierACompensatePorts,
    'airlock.tier_a.register_compensation'
  >({
    id: 'airlock.tier_a.register_compensation',
    version: '1.0.0',
    summary: 'Bind undo hook',
    summaryAr: 'ربط خطاف التراجع',
    tags: ['airlock', 'tier_a', 'mcp', 'compensation', 'admin'],
    mutates: true,
    policy: {
      minRole: 'team',
      plane: 'plane-2',
      reversibility: 'reversible',
      requireDryRunBeforeExecute: false,
      riskLevel: 'high',
      auditClassification: 'tier_a_compensation_register',
    },
    input: RegisterCompensationInputSchema,
    output: RegisterCompensationOutputSchema,
    async dryRun(input, ctx) {
      checkRbac(ctx.callerRole, { mutates: true, policy: { minRole: 'team' } });
      const handler = ctx.ports.resolveCompensateHook?.(input.hookId, input.toolId);
      if (typeof handler !== 'function') {
        return {
          canExecute: false,
          preconditionStateHash: await ctx.computeStateHash(input),
          summary: `No verified compensation handler bound for hook '${input.hookId}'`,
          riskLevel: 'high',
          reversible: false,
          reversibility: 'needs_undo_handler',
        };
      }
      return {
        canExecute: true,
        preconditionStateHash: await ctx.computeStateHash(input),
        summary: `Bind compensation hook '${input.hookId}' to Tier A tool '${input.toolId}'`,
        riskLevel: 'high',
        reversible: true,
        reversibility: 'reversible',
        diff: {
          before: ctx.ports.compensateRegistry.resolveReversibility(input.toolId),
          after: {
            reversibility: input.verifyNow !== false ? 'reversible' : 'irreversible',
            reversible: input.verifyNow !== false,
            compensateHookId: input.hookId,
          },
        },
      };
    },
    async execute(input, ctx) {
      if (ctx.callerRole === 'auditor') {
        throw TaacError.forbidden('Auditors cannot register Tier A compensation hooks');
      }
      if (ROLE_RANKS[ctx.callerRole] < ROLE_RANKS.team) {
        throw TaacError.rbacDenied(`Role '${ctx.callerRole}' cannot register Tier A compensation hooks`);
      }
      const handler = ctx.ports.resolveCompensateHook?.(input.hookId, input.toolId);
      if (typeof handler !== 'function') {
        throw TaacError.needsUndoHandler(input.toolId, { hookId: input.hookId });
      }
      const previous = ctx.ports.compensateRegistry.get(input.toolId);
      const undoPayload: RegisterCompensationUndoPayload = {
        toolId: input.toolId,
        previousHookId: previous?.hookId ?? null,
        previousDescription: previous?.description ?? null,
        previousVerified: previous?.verified ?? false,
        previousRegisteredBy: previous?.registeredBy ?? null,
      };
      ctx.ports.compensateRegistry.register({
        toolId: input.toolId,
        hookId: input.hookId,
        ...(input.description !== undefined ? { description: input.description } : {}),
        registeredBy: ctx.callerId,
        verified: false,
        compensate: handler,
      });
      if (input.verifyNow !== false) {
        await ctx.ports.compensateRegistry.verify(input.toolId);
      }
      await ctx.ports.onRegistryChanged?.(input.toolId);
      const resolved = ctx.ports.compensateRegistry.resolveReversibility(input.toolId);
      return {
        data: {
          registered: true,
          toolId: input.toolId,
          hookId: input.hookId,
          verified: resolved.verified,
          reversibility: resolved.reversibility,
          reversible: resolved.reversible,
        },
        undoPayload,
      };
    },
    async undo(undoPayload: RegisterCompensationUndoPayload, ctx) {
      if (ctx.callerRole === 'auditor') {
        throw TaacError.forbidden('Auditors cannot revert Tier A compensation registrations');
      }
      if (!undoPayload.previousHookId) {
        ctx.ports.compensateRegistry.unregister(undoPayload.toolId);
      } else {
        const prevFn = ctx.ports.resolveCompensateHook?.(undoPayload.previousHookId, undoPayload.toolId);
        if (typeof prevFn !== 'function') {
          ctx.ports.compensateRegistry.unregister(undoPayload.toolId);
        } else {
          ctx.ports.compensateRegistry.register({
            toolId: undoPayload.toolId,
            hookId: undoPayload.previousHookId,
            ...(undoPayload.previousDescription ? { description: undoPayload.previousDescription } : {}),
            registeredBy: undoPayload.previousRegisteredBy ?? 'system',
            verified: undoPayload.previousVerified,
            compensate: prevFn,
          });
        }
      }
      await ctx.ports.onRegistryChanged?.(undoPayload.toolId);
    },
    goldenTests: [
      {
        name: 'register-and-undo-tier-a-compensation',
        verifyUndo: true,
        mockPorts: () => {
          const reg = new TierACompensateRegistry();
          const hookFn: TierACompensateHandler = async () => {};
          return {
            compensateRegistry: reg,
            resolveCompensateHook: (hookId: string) => (hookId === 'boot-hook' ? hookFn : undefined),
            computeStateHash: async () => String(reg.list().length),
          };
        },
        input: { toolId: 'demo.writeFile', hookId: 'boot-hook', verifyNow: true },
        expectOutput: (out) => out.registered && out.verified && out.reversible,
      },
    ],
  });
}
