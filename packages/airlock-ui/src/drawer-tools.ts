// SPDX-License-Identifier: Apache-2.0
import { definePort, defineTool, z, type ToolDefinition } from '@j-tech-sa/taac';
import type { AirlockRole, UiLocale } from './i18n.js';

z.config({ jitless: true });

export interface ConsoleActionToolHost {
  listActions(filter?: string): Promise<{ count: number; ids: readonly string[] }>;
  inspectAction(actionId: string): Promise<{ id: string; status: string; allowedOps: readonly string[] }>;
  approveAction(actionId: string, role: AirlockRole, confirmed: boolean, locale?: UiLocale): Promise<{ id: string; status: string }>;
  rejectAction(actionId: string, role: AirlockRole, reason?: string, locale?: UiLocale): Promise<{ id: string; status: string }>;
  revertAction(actionId: string, role: AirlockRole, locale?: UiLocale): Promise<{ id: string; status: string }>;
  resumeAction(actionId: string, role: AirlockRole, locale?: UiLocale): Promise<{ id: string; status: string }>;
  rerunAction(actionId: string, role: AirlockRole, locale?: UiLocale): Promise<{ id: string; status: string }>;
}

export const CONSOLE_HOST_PORT = definePort<ConsoleActionToolHost>({
  id: 'airlock.consoleHost',
  summary: 'Delegation port connecting J-TaaC console tools to AirlockConsoleHost.',
});

function makeMockConsoleHost(): {
  consoleHost: ConsoleActionToolHost;
  computeStateHash: (inp: { actionId?: string }) => string;
} {
  const statusById = new Map<string, string>([
    ['#ACT-001', 'pending'],
    ['#ACT-002', 'applied'],
  ]);
  return {
    consoleHost: {
      listActions: async () => ({ count: statusById.size, ids: [...statusById.keys()] }),
      inspectAction: async (id) => ({ id, status: statusById.get(id) ?? 'pending', allowedOps: ['approve', 'reject', 'rerun'] }),
      approveAction: async (id) => { statusById.set(id, 'applied'); return { id, status: 'applied' }; },
      rejectAction: async (id) => { statusById.set(id, 'blocked'); return { id, status: 'blocked' }; },
      revertAction: async (id) => { statusById.set(id, 'pending'); return { id, status: 'pending' }; },
      resumeAction: async (id) => { statusById.set(id, 'rewound'); return { id, status: 'rewound' }; },
      rerunAction: async (id) => {
        if (statusById.get(id) === 'blocked') statusById.set(id, 'pending');
        return { id, status: statusById.get(id) ?? 'pending' };
      },
    },
    computeStateHash: (inp) => `state:${String(inp?.actionId ?? 'ok')}:${statusById.get(String(inp?.actionId ?? '')) ?? 'none'}`,
  };
}

function getHost(ports: Readonly<Record<string, unknown>>): ConsoleActionToolHost {
  const host = ports['consoleHost'] as ConsoleActionToolHost | undefined;
  if (!host) throw new Error('ERR_MISSING_CONSOLE_HOST_PORT: ports.consoleHost is required');
  return host;
}

const ActionIdInput = z.object({ actionId: z.string().min(1) });
const ActionStatusOutput = z.object({ id: z.string(), status: z.string() });

function createReadOnlyDrawerTools(): ToolDefinition[] {
  const listTool = defineTool({
    id: 'airlock.actions.list',
    version: '1.0.0',
    summary: 'List J-Airlock approval queue and rewind entries (read-only)',
    summaryAr: 'عرض قائمة الموافقات واستعادة التراجع للقراءة فقط',
    mutates: false,
    policy: { minRole: 'auditor', plane: 'plane-3', auditClassification: 'airlock_read' },
    input: z.object({ filter: z.string().optional() }),
    output: z.object({ count: z.number(), ids: z.array(z.string()), status: z.literal('ok') }),
    execute: async (input, ctx) => {
      const res = await getHost(ctx.ports).listActions(input.filter);
      return { data: { count: res.count, ids: [...res.ids], status: 'ok' as const } };
    },
    goldenTests: [{
      name: 'list-actions-ro',
      mockPorts: makeMockConsoleHost,
      input: {},
      expectOutput: (out) => out.status === 'ok' && out.count >= 1,
    }],
  });

  const inspectTool = defineTool({
    id: 'airlock.actions.inspect',
    version: '1.0.0',
    summary: 'Inspect a single J-Airlock action record and its allowed operations',
    summaryAr: 'فحص سجل إجراء واحد والعمليات المسموح بها',
    mutates: false,
    policy: { minRole: 'auditor', plane: 'plane-3', auditClassification: 'airlock_read' },
    input: ActionIdInput,
    output: z.object({ id: z.string(), status: z.string(), allowedOps: z.array(z.string()) }),
    execute: async (input, ctx) => {
      const res = await getHost(ctx.ports).inspectAction(input.actionId);
      return { data: { id: res.id, status: res.status, allowedOps: [...res.allowedOps] } };
    },
    goldenTests: [{
      name: 'inspect-action-ro',
      mockPorts: makeMockConsoleHost,
      input: { actionId: '#ACT-001' },
      expectOutput: (out) => out.id === '#ACT-001' && out.allowedOps.includes('approve'),
    }],
  });

  return [listTool, inspectTool];
}

function createMutatingDrawerTools(): ToolDefinition[] {
  const approveTool = defineTool({
    id: 'airlock.actions.approve',
    version: '1.0.0',
    summary: 'Approve a pending J-Airlock action with step-up review confirmation',
    summaryAr: 'اعتماد إجراء معلّق مع تأكيد التحقق الإضافي',
    mutates: true,
    policy: { minRole: 'team', reversibility: 'reversible', riskLevel: 'medium', requiresStepUp: true, plane: 'plane-2' },
    input: z.object({ actionId: z.string().min(1), confirmed: z.boolean().default(false) }),
    output: ActionStatusOutput,
    execute: async (input, ctx) => {
      const res = await getHost(ctx.ports).approveAction(input.actionId, ctx.callerRole as AirlockRole, input.confirmed);
      return { data: res, undoPayload: { actionId: res.id } };
    },
    undo: async (payload: { actionId: string }, ctx) => {
      await getHost(ctx.ports).revertAction(payload.actionId, ctx.callerRole as AirlockRole);
    },
    goldenTests: [{
      name: 'approve-roundtrip',
      mockPorts: makeMockConsoleHost,
      input: { actionId: '#ACT-001', confirmed: true },
      expectOutput: (out) => out.status === 'applied',
      verifyUndo: true,
    }],
  });

  const rejectTool = defineTool({
    id: 'airlock.actions.reject',
    version: '1.0.0',
    summary: 'Reject a pending J-Airlock action and record scrubbed reviewer feedback',
    summaryAr: 'رفض إجراء معلّق وتوثيق ملاحظات المراجع المنقّاة',
    mutates: true,
    policy: { minRole: 'team', reversibility: 'reversible', riskLevel: 'medium', plane: 'plane-2' },
    input: z.object({ actionId: z.string().min(1), reason: z.string().optional() }),
    output: ActionStatusOutput,
    execute: async (input, ctx) => {
      const res = await getHost(ctx.ports).rejectAction(input.actionId, ctx.callerRole as AirlockRole, input.reason);
      return { data: res, undoPayload: { actionId: res.id } };
    },
    undo: async (payload: { actionId: string }, ctx) => {
      await getHost(ctx.ports).rerunAction(payload.actionId, ctx.callerRole as AirlockRole);
    },
    goldenTests: [{
      name: 'reject-roundtrip',
      mockPorts: makeMockConsoleHost,
      input: { actionId: '#ACT-001', reason: 'Needs review' },
      expectOutput: (out) => out.status === 'blocked',
      verifyUndo: true,
    }],
  });

  const revertTool = defineTool({
    id: 'airlock.actions.revert',
    version: '1.0.0',
    summary: 'Revert an applied J-Airlock action using its active undo token',
    summaryAr: 'التراجع عن إجراء مطبّق باستخدام رمز التراجع النشط',
    mutates: true,
    policy: { minRole: 'team', reversibility: 'reversible', riskLevel: 'medium', plane: 'plane-2' },
    input: ActionIdInput,
    output: ActionStatusOutput,
    execute: async (input, ctx) => {
      const res = await getHost(ctx.ports).revertAction(input.actionId, ctx.callerRole as AirlockRole);
      return { data: res, undoPayload: { actionId: res.id } };
    },
    undo: async (payload: { actionId: string }, ctx) => {
      await getHost(ctx.ports).approveAction(payload.actionId, ctx.callerRole as AirlockRole, true);
    },
    goldenTests: [{
      name: 'revert-roundtrip',
      mockPorts: makeMockConsoleHost,
      input: { actionId: '#ACT-002' },
      expectOutput: (out) => out.status === 'pending',
      verifyUndo: true,
    }],
  });

  const resumeTool = defineTool({
    id: 'airlock.actions.resume',
    version: '1.0.0',
    summary: 'Resume a partial UNDO_FAILED rewind sequence in reverse order',
    summaryAr: 'استئناف عملية تراجع جزئية متوقفة بالترتيب العكسي',
    mutates: true,
    policy: { minRole: 'team', reversibility: 'reversible', riskLevel: 'high', plane: 'plane-2' },
    input: ActionIdInput,
    output: ActionStatusOutput,
    execute: async (input, ctx) => {
      const res = await getHost(ctx.ports).resumeAction(input.actionId, ctx.callerRole as AirlockRole);
      return { data: res, undoPayload: { actionId: res.id } };
    },
    undo: async () => undefined,
    goldenTests: [{
      name: 'resume-roundtrip',
      mockPorts: makeMockConsoleHost,
      input: { actionId: '#ACT-001' },
      expectOutput: (out) => out.status === 'rewound',
    }],
  });

  const rerunTool = defineTool({
    id: 'airlock.actions.rerun',
    version: '1.0.0',
    summary: 'Re-run dry-run preview checks for a blocked or pending action',
    summaryAr: 'إعادة تشغيل فحص المعاينة لإجراء معلّق أو محظور',
    mutates: true,
    policy: { minRole: 'user', reversibility: 'reversible', riskLevel: 'low', plane: 'plane-3' },
    input: ActionIdInput,
    output: ActionStatusOutput,
    execute: async (input, ctx) => {
      const res = await getHost(ctx.ports).rerunAction(input.actionId, ctx.callerRole as AirlockRole);
      return { data: res, undoPayload: { actionId: res.id } };
    },
    undo: async () => undefined,
    goldenTests: [{
      name: 'rerun-roundtrip',
      mockPorts: makeMockConsoleHost,
      input: { actionId: '#ACT-001' },
      expectOutput: (out) => out.id === '#ACT-001',
      verifyUndo: true,
    }],
  });

  return [approveTool, rejectTool, revertTool, resumeTool, rerunTool];
}

export function createDrawerTools(): ToolDefinition[] {
  return [...createReadOnlyDrawerTools(), ...createMutatingDrawerTools()];
}
