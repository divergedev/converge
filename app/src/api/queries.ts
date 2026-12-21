import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AppState, Platform } from 'react-native';
import { create } from '@bufbuild/protobuf';
import { createClient, type Client } from '@connectrpc/connect';
import type { Timestamp } from '@bufbuild/protobuf/wkt';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { parseConvergeError } from '@/src/api/errors';
import { createConvergeTransport } from '@/src/api/transport';
import {
  AutonomyTier,
  Priority,
  RepoTaskSpecSchema,
  WorkOrderKind,
  WorkOrderSchema,
} from '@/src/gen/converge/v1/converge_pb';
import {
  MissionLane,
  MissionTemplateSchema,
  type MissionMessage,
  type MissionSummary,
} from '@/src/gen/converge/v1/mission_pb';
import { ConvergeService } from '@/src/gen/converge/v1/service_pb';
import type { RunArtifact, RunEvent } from '@/src/gen/converge/v1/studio_pb';
import { useSessionStore } from '@/src/stores/session-store';

export const MOBILE_INITIAL_DIFF_MAX_BYTES = 64 * 1024;

export function formatTimestamp(ts?: Timestamp): string {
  if (!ts) {
    return '—';
  }
  const ms = Number(ts.seconds) * 1000 + Math.floor(ts.nanos / 1_000_000);
  if (!Number.isFinite(ms) || ms <= 0) {
    return '—';
  }
  return new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + 'Z';
}

export function useConvergeClient(): Client<typeof ConvergeService> | null {
  const activeCellUrl = useSessionStore((s) => s.activeCellUrl);
  const pairedCells = useSessionStore((s) => s.pairedCells);
  const setLastError = useSessionStore((s) => s.setLastError);

  const cell = useMemo(
    () => (activeCellUrl ? pairedCells.find((c) => c.apiBaseUrl === activeCellUrl) ?? null : null),
    [activeCellUrl, pairedCells],
  );

  return useMemo(() => {
    if (Platform.OS !== 'web' && !cell) {
      return null;
    }
    const transport = createConvergeTransport(cell, {
      onUnauthorized: () => {
        setLastError(parseConvergeError(new Error('UNAUTHENTICATED: Your session has expired.')));
      },
      onRedirectBlocked: () => {
        setLastError(parseConvergeError(new Error('REDIRECT_BLOCKED: Unexpected redirect from API endpoint.')));
      },
    });
    return createClient(ConvergeService, transport);
  }, [cell, setLastError]);
}

function useCellQueryKeyPrefix(): [string, number] {
  const activeCellUrl = useSessionStore((s) => s.activeCellUrl) ?? 'same-origin';
  const sessionEpoch = useSessionStore((s) => s.sessionEpoch);
  return [activeCellUrl, sessionEpoch];
}

export function useCallerIdentity() {
  const client = useConvergeClient();
  const prefix = useCellQueryKeyPrefix();
  const setPrincipalId = useSessionStore((s) => s.setPrincipalId);
  const setLastError = useSessionStore((s) => s.setLastError);

  return useQuery({
    queryKey: ['identity', ...prefix],
    enabled: Boolean(client),
    queryFn: async () => {
      const expectedCellUrl = useSessionStore.getState().activeCellUrl;
      const expectedEpoch = useSessionStore.getState().sessionEpoch;
      try {
        const res = await client!.getCallerIdentity({});
        const cur = useSessionStore.getState();
        if (cur.activeCellUrl === expectedCellUrl && cur.sessionEpoch === expectedEpoch) {
          setPrincipalId(res.identity?.id ?? null, expectedCellUrl, expectedEpoch);
          setLastError(null);
        }
        return res.identity ?? null;
      } catch (err) {
        const cur = useSessionStore.getState();
        if (cur.activeCellUrl === expectedCellUrl && cur.sessionEpoch === expectedEpoch) {
          setLastError(parseConvergeError(err));
        }
        throw err;
      }
    },
  });
}

export function useActionInbox(limit = 50) {
  const client = useConvergeClient();
  const prefix = useCellQueryKeyPrefix();

  return useQuery({
    queryKey: ['inbox', ...prefix, limit],
    enabled: Boolean(client),
    queryFn: async () => {
      const res = await client!.listActionInbox({ limit });
      return res.items;
    },
  });
}

export function useMissions(pageSize = 50) {
  const client = useConvergeClient();
  const prefix = useCellQueryKeyPrefix();

  return useQuery({
    queryKey: ['missions', ...prefix, pageSize],
    enabled: Boolean(client),
    queryFn: async () => {
      const res = await client!.listMissions({ pageSize });
      return res.missions;
    },
  });
}

export function useTemplates() {
  const client = useConvergeClient();
  const prefix = useCellQueryKeyPrefix();

  return useQuery({
    queryKey: ['templates', ...prefix],
    enabled: Boolean(client),
    queryFn: async () => {
      const res = await client!.listTemplates({});
      return res.templates;
    },
  });
}

export function useMissionDetail(missionId: string) {
  const client = useConvergeClient();
  const prefix = useCellQueryKeyPrefix();

  return useQuery({
    queryKey: ['mission', ...prefix, missionId],
    enabled: Boolean(client && missionId),
    queryFn: async () => {
      const res = await client!.getMissionDetail({ missionId });
      return res.detail ?? null;
    },
  });
}

export function useRuns(pageSize = 50) {
  const client = useConvergeClient();
  const prefix = useCellQueryKeyPrefix();

  return useQuery({
    queryKey: ['runs', ...prefix, pageSize],
    enabled: Boolean(client),
    queryFn: async () => {
      const res = await client!.listRuns({ pageSize });
      return res.runs;
    },
  });
}

export function useRunDetail(workflowId: string) {
  const client = useConvergeClient();
  const prefix = useCellQueryKeyPrefix();

  return useQuery({
    queryKey: ['run', ...prefix, workflowId],
    enabled: Boolean(client && workflowId),
    queryFn: async () => {
      const res = await client!.getRunDetail({ workflowId });
      return res.detail ?? null;
    },
  });
}

export function useRunDiff(workflowId: string, loadFull = false) {
  const client = useConvergeClient();
  const prefix = useCellQueryKeyPrefix();
  const maxBytes = loadFull || Platform.OS === 'web' ? 0 : MOBILE_INITIAL_DIFF_MAX_BYTES;

  return useQuery({
    queryKey: ['runDiff', ...prefix, workflowId, maxBytes],
    enabled: Boolean(client && workflowId),
    queryFn: async () => {
      const res = await client!.getRunDiff({ workflowId, maxBytes });
      return res.diff ?? null;
    },
  });
}

export function useFactorySummary() {
  const client = useConvergeClient();
  const prefix = useCellQueryKeyPrefix();

  return useQuery({
    queryKey: ['factorySummary', ...prefix],
    enabled: Boolean(client),
    queryFn: async () => {
      const res = await client!.getFactorySummary({});
      return res.summary ?? null;
    },
  });
}

export function useControlFlags() {
  const client = useConvergeClient();
  const prefix = useCellQueryKeyPrefix();

  return useQuery({
    queryKey: ['controlFlags', ...prefix],
    enabled: Boolean(client),
    queryFn: async () => {
      const res = await client!.getControlFlags({});
      return res.flags ?? null;
    },
  });
}

export function useLeases() {
  const client = useConvergeClient();
  const prefix = useCellQueryKeyPrefix();

  return useQuery({
    queryKey: ['leases', ...prefix],
    enabled: Boolean(client),
    queryFn: async () => {
      const res = await client!.listLeases({});
      return res.leases;
    },
  });
}

export function useCatalogRepos(query = '') {
  const client = useConvergeClient();
  const prefix = useCellQueryKeyPrefix();

  return useQuery({
    queryKey: ['catalogRepos', ...prefix, query],
    enabled: Boolean(client),
    queryFn: async () => {
      const res = await client!.listCatalogRepos({ query });
      return res.repos;
    },
  });
}

export function useConnectedOAuth() {
  const client = useConvergeClient();
  const prefix = useCellQueryKeyPrefix();

  return useQuery({
    queryKey: ['connectedOAuth', ...prefix],
    enabled: Boolean(client),
    queryFn: async () => {
      const res = await client!.listConnectedOAuth({});
      return {
        accounts: res.accounts,
        availableConnectors: res.availableConnectors,
        dataRegion: res.dataRegion,
      };
    },
  });
}

function useReportMutationError() {
  const setLastError = useSessionStore((s) => s.setLastError);
  return (err: unknown) => setLastError(parseConvergeError(err));
}

export function useSetControlFlags() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: { paused: boolean; autoMergePaused: boolean; reason: string }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.setControlFlags(input);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['controlFlags'] });
      void qc.invalidateQueries({ queryKey: ['factorySummary'] });
    },
    onError,
  });
}

export function useResetCanaryCircuit() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (reason: string) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.resetCanaryCircuit({ reason });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['factorySummary'] });
    },
    onError,
  });
}

export function useVerifyAuditChain() {
  const client = useConvergeClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: { date: string; maxRecords?: number }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.verifyAuditChain({ date: input.date, maxRecords: input.maxRecords ?? 100 });
    },
    onError,
  });
}

export function useExplainAuthz() {
  const client = useConvergeClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: {
      action: string;
      resourceId?: string;
      team?: string;
      tenantId?: string;
      dataRegion?: string;
      repoPath?: string;
    }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.explainAuthz(input);
    },
    onError,
  });
}

export function useStartOAuthConnect() {
  const client = useConvergeClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: { connector: string; returnPath: string }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.startOAuthConnect({
        connector: input.connector,
        returnPath: input.returnPath,
      });
    },
    onError,
  });
}

export function useRevokeConnectedOAuth() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (connector: string) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.revokeConnectedOAuth({ connector });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['connectedOAuth'] });
      void qc.invalidateQueries({ queryKey: ['callerIdentity'] });
    },
    onError,
  });
}

export function generateWorkOrderRunId(): string {
  const randomUuid = globalThis.crypto?.randomUUID?.();
  if (randomUuid) {
    return `run-${randomUuid}`;
  }
  return `run-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

export interface SubmitWorkOrderInput {
  runId?: string;
  repoPath: string;
  team: string;
  tenantId: string;
  dataRegion: string;
  tier: AutonomyTier;
  priority: Priority;
  intentSummary: string;
  sourceRef: string;
  command: string;
  codemodOnly: boolean;
  allowAutoMerge: boolean;
}

export function useSubmitWorkOrder() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: SubmitWorkOrderInput) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      const runId = input.runId?.trim() || generateWorkOrderRunId();
      return client.submitWorkOrder({
        spec: {
          case: 'task',
          value: create(RepoTaskSpecSchema, {
            repoPath: input.repoPath,
            effectiveTier: input.tier,
            codemodOnly: input.codemodOnly,
            command: input.command,
            order: create(WorkOrderSchema, {
              runId,
              kind: WorkOrderKind.TICKET,
              tier: input.tier,
              priority: input.priority,
              team: input.team,
              tenantId: input.tenantId,
              dataRegion: input.dataRegion,
              targetRepos: [input.repoPath],
              intentSummary: input.intentSummary,
              sourceRef: input.sourceRef,
              allowAutoMerge: input.allowAutoMerge,
            }),
          }),
        },
      });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['runs'] });
      void qc.invalidateQueries({ queryKey: ['inbox'] });
    },
    onError,
  });
}

export function useAbortTask() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: { workflowId: string; reason: string; actor?: string }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.abortTask(input);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['run'] });
      void qc.invalidateQueries({ queryKey: ['inbox'] });
      void qc.invalidateQueries({ queryKey: ['runs'] });
    },
    onError,
  });
}

export function useRedactMissionContent() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: { targetId: string; reason: string }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.redactMissionContent(input);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['run'] });
      void qc.invalidateQueries({ queryKey: ['runs'] });
      void qc.invalidateQueries({ queryKey: ['mission'] });
      void qc.invalidateQueries({ queryKey: ['missions'] });
    },
    onError,
  });
}

export function useCommentOnChange() {
  const client = useConvergeClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: {
      workflowId: string;
      filePath: string;
      line: number;
      body: string;
      expectedHeadSha: string;
      requestChanges: boolean;
    }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.commentOnChange(input);
    },
    onError,
  });
}

export function useFetchRunArtifact() {
  const client = useConvergeClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: { workflowId: string; artifactId: string }): Promise<RunArtifact> => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      const res = await client.getRunArtifact(input);
      if (!res.artifact) {
        throw new Error('Artifact payload was empty.');
      }
      return res.artifact;
    },
    onError,
  });
}

export function useProposeFactoryRule() {
  const client = useConvergeClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: {
      missionId: string;
      workflowId: string;
      title: string;
      category: string;
      targetRepo: string;
      ruleMarkdown: string;
      rationale: string;
    }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.proposeFactoryRule(input);
    },
    onError,
  });
}

export function useEscalateRun() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: {
      workflowId: string;
      targetRungId: string;
      budgetTopUpCentsUsd: number;
      reason: string;
    }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.escalateRun(input);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['runs'] });
      void qc.invalidateQueries({ queryKey: ['inbox'] });
    },
    onError,
  });
}

export function useCreateMission() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: {
      title: string;
      initialPrompt: string;
      targetRepos: string[];
      team?: string;
      lane?: MissionLane;
      tier?: AutonomyTier;
      priority?: Priority;
      tenantId?: string;
      dataRegion?: string;
      templateId?: string;
    }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.createMission({
        title: input.title,
        initialPrompt: input.initialPrompt,
        targetRepos: input.targetRepos,
        team: input.team ?? '',
        lane: input.lane ?? MissionLane.SPEC,
        tier: input.tier ?? AutonomyTier.AUTONOMY_TIER_UNSPECIFIED,
        priority: input.priority ?? Priority.P2_PRODUCT,
        tenantId: input.tenantId ?? '',
        dataRegion: input.dataRegion ?? '',
        templateId: input.templateId ?? '',
      });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['missions'] });
    },
    onError,
  });
}

export function useSaveTemplate() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: {
      name: string;
      description: string;
      lane: MissionLane;
      defaultTier: AutonomyTier;
      targetRepos: string[];
      promptTemplate: string;
    }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.saveTemplate({
        template: create(MissionTemplateSchema, input),
      });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['templates'] });
    },
    onError,
  });
}

export function useSendMissionChat() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: { missionId: string; bodyMarkdown: string }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.sendMissionChat(input);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['mission'] });
    },
    onError,
  });
}

export function useAnswerClarification() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: {
      missionId: string;
      questionId: string;
      selectedOptionId?: string;
      freeTextAnswer?: string;
    }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.answerClarification(input);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['mission'] });
    },
    onError,
  });
}

export function useAttachMissionSource() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: {
      missionId: string;
      kind: string;
      url: string;
      title: string;
      content: string;
    }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.attachMissionSource({
        missionId: input.missionId,
        kind: input.kind,
        url: input.url,
        title: input.title,
        content: input.content,
        contentType: input.content ? 'text/plain' : '',
      });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['mission'] });
    },
    onError,
  });
}

export function useMarkMissionReady() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (missionId: string) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.markMissionReady({ missionId });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['mission'] });
    },
    onError,
  });
}

export function usePreviewWorkOrder() {
  const client = useConvergeClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (missionId: string) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.previewWorkOrder({ missionId });
    },
    onError,
  });
}

export function useApprovePlan() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: { missionId: string; expectedSpecSha256: string; comment: string }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.approvePlan(input);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['mission'] });
      void qc.invalidateQueries({ queryKey: ['missions'] });
      void qc.invalidateQueries({ queryKey: ['runs'] });
    },
    onError,
  });
}

export function useRevisePlan() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: { missionId: string; feedback: string }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.revisePlan(input);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['mission'] });
    },
    onError,
  });
}

export function useCreateReviewThread() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: {
      missionId: string;
      workflowId: string;
      anchorKind: string;
      anchorRef: string;
      body: string;
    }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.createReviewThread(input);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['mission'] });
    },
    onError,
  });
}

export function useSteerTask() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: {
      missionId: string;
      workflowId: string;
      expectedHeadSha: string;
      instructions: string;
      forkFromCell?: string;
    }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.steerTask(input);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['mission'] });
      void qc.invalidateQueries({ queryKey: ['run'] });
      void qc.invalidateQueries({ queryKey: ['runs'] });
    },
    onError,
  });
}

export function usePromoteCell() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: {
      missionId: string;
      workflowId: string;
      cellId: string;
      expectedHeadSha: string;
    }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.promoteCell(input);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['run'] });
      void qc.invalidateQueries({ queryKey: ['runs'] });
    },
    onError,
  });
}

export function useControlRollout() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: {
      missionId: string;
      workflowId: string;
      action: string;
      reason: string;
    }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.controlRollout(input);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['mission'] });
      void qc.invalidateQueries({ queryKey: ['runs'] });
    },
    onError,
  });
}

export function useApproveAndMerge() {
  const client = useConvergeClient();
  const qc = useQueryClient();
  const onError = useReportMutationError();

  return useMutation({
    mutationFn: async (input: {
      workflowId: string;
      expectedHeadSha: string;
      comment: string;
      missionId?: string;
      repoPath?: string;
      changeId?: string;
    }) => {
      if (!client) throw new Error('UNAUTHENTICATED: No active cell.');
      return client.approveAndMerge({
        workflowId: input.workflowId,
        expectedHeadSha: input.expectedHeadSha,
        comment: input.comment,
        missionId: input.missionId ?? '',
        repoPath: input.repoPath ?? '',
        changeId: input.changeId ?? '',
      });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['run'] });
      void qc.invalidateQueries({ queryKey: ['runs'] });
      void qc.invalidateQueries({ queryKey: ['inbox'] });
      void qc.invalidateQueries({ queryKey: ['mission'] });
    },
    onError,
  });
}

/**
 * Foreground-aware server stream for WatchRunEvents:
 * - Automatically aborts when AppState !== 'active'
 * - Resumes from last seen seq with exponential backoff
 * - Ignores empty keepalive heartbeat frames
 */
export function useRunEventStream(workflowId: string, initialAfterSeq = 0n) {
  const client = useConvergeClient();
  const [events, setEvents] = useState<RunEvent[]>([]);
  const [connected, setConnected] = useState(false);
  const [epoch, setEpoch] = useState(0);
  const lastSeqRef = useRef<bigint>(initialAfterSeq);

  const reconnect = useCallback(() => {
    setEpoch((n) => n + 1);
  }, []);

  const clearEvents = useCallback(() => {
    setEvents([]);
  }, []);

  useEffect(() => {
    setEvents([]);
    lastSeqRef.current = initialAfterSeq;
  }, [workflowId, initialAfterSeq]);

  useEffect(() => {
    if (!client || !workflowId) {
      return;
    }
    let stopped = false;
    let ctrl: AbortController | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let attempt = 0;

    const start = async () => {
      if (stopped || (Platform.OS !== 'web' && AppState.currentState !== 'active')) {
        return;
      }
      ctrl?.abort();
      ctrl = new AbortController();
      setConnected(true);
      try {
        for await (const frame of client.watchRunEvents(
          { workflowId, afterSeq: lastSeqRef.current },
          { signal: ctrl.signal },
        )) {
          attempt = 0;
          if (frame.heartbeat || !frame.event) {
            continue;
          }
          const ev = frame.event;
          if (ev.seq > lastSeqRef.current) {
            lastSeqRef.current = ev.seq;
          }
          setEvents((prev) => (prev.some((p) => p.seq === ev.seq) ? prev : [...prev, ev]));
        }
      } catch {
        if (!ctrl.signal.aborted && !stopped) {
          attempt = Math.min(attempt + 1, 5);
          const delay = Math.min(1000 * 2 ** attempt, 30_000);
          retryTimer = setTimeout(() => void start(), delay);
        }
      } finally {
        if (ctrl && !ctrl.signal.aborted) {
          setConnected(false);
        }
      }
    };

    void start();
    const sub = AppState.addEventListener('change', (state) => {
      if (state === 'active') {
        void start();
      } else {
        ctrl?.abort();
        if (retryTimer) clearTimeout(retryTimer);
        setConnected(false);
      }
    });

    return () => {
      stopped = true;
      ctrl?.abort();
      if (retryTimer) clearTimeout(retryTimer);
      sub.remove();
    };
  }, [client, workflowId, epoch]);

  return { events, connected, reconnect, clearEvents };
}

/**
 * Foreground-aware server stream for WatchMission (skips heartbeat frames cleanly).
 */
export function useMissionStream(missionId: string, initialAfterSeq = 0n) {
  const client = useConvergeClient();
  const [liveMessages, setLiveMessages] = useState<MissionMessage[]>([]);
  const [liveSummary, setLiveSummary] = useState<MissionSummary | null>(null);
  const [connected, setConnected] = useState(false);
  const [epoch, setEpoch] = useState(0);
  const lastSeqRef = useRef<bigint>(initialAfterSeq);

  const reconnect = useCallback(() => {
    setEpoch((n) => n + 1);
  }, []);

  const clearLiveSummary = useCallback(() => {
    setLiveSummary(null);
    setEpoch((n) => n + 1);
  }, []);

  useEffect(() => {
    setLiveMessages([]);
    setLiveSummary(null);
    lastSeqRef.current = initialAfterSeq;
  }, [missionId, initialAfterSeq]);

  useEffect(() => {
    if (!client || !missionId) {
      return;
    }
    let stopped = false;
    let ctrl: AbortController | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let attempt = 0;

    const start = async () => {
      if (stopped || (Platform.OS !== 'web' && AppState.currentState !== 'active')) {
        return;
      }
      ctrl?.abort();
      ctrl = new AbortController();
      setConnected(true);
      try {
        for await (const frame of client.watchMission(
          { missionId, afterSeq: lastSeqRef.current },
          { signal: ctrl.signal },
        )) {
          attempt = 0;
          if (frame.heartbeat) {
            continue;
          }
          if (frame.summary) {
            setLiveSummary(frame.summary);
          }
          if (frame.message) {
            const msg = frame.message;
            if (msg.seq > lastSeqRef.current) {
              lastSeqRef.current = msg.seq;
            }
            setLiveMessages((prev) => (prev.some((m) => m.seq === msg.seq) ? prev : [...prev, msg]));
          }
        }
      } catch {
        if (!ctrl.signal.aborted && !stopped) {
          attempt = Math.min(attempt + 1, 5);
          const delay = Math.min(1000 * 2 ** attempt, 30_000);
          retryTimer = setTimeout(() => void start(), delay);
        }
      } finally {
        if (ctrl && !ctrl.signal.aborted) {
          setConnected(false);
        }
      }
    };

    void start();
    const sub = AppState.addEventListener('change', (state) => {
      if (state === 'active') {
        void start();
      } else {
        ctrl?.abort();
        if (retryTimer) clearTimeout(retryTimer);
        setConnected(false);
      }
    });

    return () => {
      stopped = true;
      ctrl?.abort();
      if (retryTimer) clearTimeout(retryTimer);
      sub.remove();
    };
  }, [client, missionId, epoch]);

  return { liveMessages, liveSummary, connected, reconnect, clearLiveSummary };
}
