import React, { useMemo, useState } from 'react';
import {
  ActivityIndicator,
  Linking,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { useLocalSearchParams } from 'expo-router';
import { isSafeHttpUrl } from '@/src/api/errors';
import {
  formatTimestamp,
  useAbortTask,
  useApproveAndMerge,
  useCallerIdentity,
  useCommentOnChange,
  useCreateReviewThread,
  useEscalateRun,
  useFetchRunArtifact,
  useProposeFactoryRule,
  usePromoteCell,
  useRedactMissionContent,
  useRunDetail,
  useRunDiff,
  useRunEventStream,
  useSteerTask,
  useVerifyAuditChain,
} from '@/src/api/queries';
import { ArchiveMatrix } from '@/src/components/ArchiveMatrix';
import { DiffViewer } from '@/src/components/DiffViewer';
import { EscalateRunDialog } from '@/src/components/EscalateRunDialog';
import { SaveRuleDialog } from '@/src/components/SaveRuleDialog';
import { SessionErrorBanner } from '@/src/components/SessionErrorBanner';
import { SlideToConfirm } from '@/src/components/SlideToConfirm';
import { VisualComparator, isRasterArtifact } from '@/src/components/VisualComparator';
import type {
  ApproveAndMergeResponse,
  EscalateRunResponse,
  ProposeFactoryRuleResponse,
} from '@/src/gen/converge/v1/mission_pb';
import type { RunArtifact, VerifyAuditChainResponse } from '@/src/gen/converge/v1/studio_pb';
import { useTheme } from '@/src/theme/tokens';

const WORKBENCH_TABS = [
  { id: 'diff', label: 'Diff' },
  { id: 'fences', label: 'Fence Matrix' },
  { id: 'proofs', label: 'Proofs & WORM' },
  { id: 'events', label: 'Live Events' },
  { id: 'artifacts', label: 'Artifacts' },
] as const;

type TabId = (typeof WORKBENCH_TABS)[number]['id'];

export default function RunWorkbenchScreen() {
  const theme = useTheme();
  const { id } = useLocalSearchParams<{ id: string }>();
  const workflowId = decodeURIComponent(id ?? '');

  const [activeTab, setActiveTab] = useState<TabId>('diff');
  const [loadFullDiff, setLoadFullDiff] = useState(false);
  const [artifactIdInput, setArtifactIdInput] = useState('preview-shot');
  const [designIdInput, setDesignIdInput] = useState('');
  const [previewArtifact, setPreviewArtifact] = useState<RunArtifact | undefined>(undefined);
  const [designSpecArtifact, setDesignSpecArtifact] = useState<RunArtifact | undefined>(undefined);
  const [artifactError, setArtifactError] = useState('');
  const [auditResult, setAuditResult] = useState<VerifyAuditChainResponse | undefined>(undefined);
  const [mergeResult, setMergeResult] = useState<ApproveAndMergeResponse | undefined>(undefined);
  const [ruleResult, setRuleResult] = useState<ProposeFactoryRuleResponse | undefined>(undefined);
  const [escalateResult, setEscalateResult] = useState<EscalateRunResponse | undefined>(undefined);
  const [annotationStatus, setAnnotationStatus] = useState('');
  const [ruleDlgOpen, setRuleDlgOpen] = useState(false);
  const [escalateDlgOpen, setEscalateDlgOpen] = useState(false);

  const { data: identity } = useCallerIdentity();
  const { data: detail, isLoading } = useRunDetail(workflowId);
  const { data: diff } = useRunDiff(workflowId, loadFullDiff);
  const { events, connected, reconnect, clearEvents } = useRunEventStream(workflowId);

  const abortTask = useAbortTask();
  const redactContent = useRedactMissionContent();
  const approveAndMerge = useApproveAndMerge();
  const commentOnChange = useCommentOnChange();
  const fetchArtifact = useFetchRunArtifact();
  const verifyAudit = useVerifyAuditChain();
  const proposeRule = useProposeFactoryRule();
  const escalateRun = useEscalateRun();
  const createReviewThread = useCreateReviewThread();
  const steerTask = useSteerTask();
  const promoteCell = usePromoteCell();

  const summary = detail?.summary;
  const capabilities = identity?.capabilities;

  const fenceRows = useMemo(() => {
    if (!detail || !summary) {
      return [];
    }
    return [
      ...(detail.mergeGates ?? []),
      {
        name: 'residency_pinned',
        passed: Boolean(summary.dataRegion),
        status: summary.dataRegion ? 'passed' : 'pending',
        detail: summary.dataRegion || 'unset',
        required: true,
      },
      {
        name: 'tenant_isolated',
        passed: true,
        status: 'passed',
        detail: summary.tenantId || 'org-scoped',
        required: true,
      },
      {
        name: 'budget_within_limit',
        passed: summary.budgetLimitCentsUsd === 0 || summary.budgetSpentCentsUsd <= summary.budgetLimitCentsUsd,
        status:
          summary.budgetLimitCentsUsd === 0 || summary.budgetSpentCentsUsd <= summary.budgetLimitCentsUsd
            ? 'passed'
            : 'failed',
        detail: `${summary.budgetSpentCentsUsd}/${summary.budgetLimitCentsUsd} cents`,
        required: true,
      },
      {
        name: 'tier_declared',
        passed: Boolean(summary.tier),
        status: summary.tier ? 'passed' : 'pending',
        detail: summary.tier || 'unspecified',
        required: true,
      },
      {
        name: 'intent_hashed',
        passed: Boolean(summary.intentSummarySha256),
        status: summary.intentSummarySha256 ? 'passed' : 'pending',
        detail: summary.intentSummarySha256 || 'n/a',
        required: true,
      },
      {
        name: 'content_redaction_state',
        passed: !summary.contentRedacted,
        status: summary.contentRedacted ? 'redacted' : 'active',
        detail: summary.contentRedacted ? 'Class A scrubbed' : 'Class A active',
        required: false,
      },
      {
        name: 'audit_receipt_verified',
        passed: Boolean(auditResult?.valid),
        status: auditResult ? (auditResult.valid ? 'passed' : 'failed') : 'unchecked',
        detail: auditResult?.latestRecordHash || 'run WORM verify',
        required: false,
      },
      {
        name: 'reason_code_bounded',
        passed: true,
        status: detail.reasonCode || 'ok',
        detail: detail.reasonCode || 'none',
        required: true,
      },
    ];
  }, [detail, summary, auditResult]);

  if (isLoading && !detail) {
    return (
      <View style={styles.center}>
        <ActivityIndicator color={theme.primary} />
      </View>
    );
  }

  const canAbort = Boolean(capabilities?.canAbortTask);
  const canRedact = Boolean(capabilities?.canRedactContent) && !summary?.contentRedacted;
  const canProposeRule = Boolean(capabilities?.canProposeRule);
  const canSteer = Boolean(capabilities?.canSteerTask);
  const isMerged = (summary?.state ?? '').toUpperCase() === 'MERGED';
  const mergeHeadSha = diff?.headSha || summary?.headSha || '';
  const canMerge = Boolean(capabilities?.canMergeChange) && !isMerged && Boolean(mergeHeadSha);

  const abortHint = capabilities?.elevationHints?.['task:abort'] ?? '';
  const redactHint = capabilities?.elevationHints?.['mission:redact'] ?? '';
  const ruleHint = capabilities?.elevationHints?.['rule:propose'] ?? '';
  const steerHint = capabilities?.elevationHints?.['task:steer'] ?? '';
  const mergeHint = capabilities?.elevationHints?.['change:merge'] ?? '';

  const changeUrl = summary?.changeUrl ?? '';
  const previewUrl = summary?.previewUrl ?? '';
  const allEvents = events.length > 0 ? events : detail?.recentEvents ?? [];

  const handleLoadArtifact = async (target: 'preview' | 'design', idVal: string) => {
    setArtifactError('');
    try {
      const art = await fetchArtifact.mutateAsync({ workflowId, artifactId: idVal.trim() });
      const contentType = art.contentType;
      if (!isRasterArtifact(art)) {
        setArtifactError(`Rejected non-raster artifact type "${contentType}". Only image/png and image/webp are allowed.`);
        return;
      }
      if (target === 'preview') {
        setPreviewArtifact(art);
      } else {
        setDesignSpecArtifact(art);
      }
    } catch (err) {
      setArtifactError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <ScrollView contentContainerStyle={styles.container}>
      <SessionErrorBanner />
      <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
        <Text accessibilityRole="header" style={[styles.heading, { color: theme.text }]}>
          Run Workbench: {workflowId}
        </Text>
        <Text style={[styles.meta, { color: theme.textMuted }]}>
          {summary?.repoPath || '—'} · State: {summary?.state || 'UNKNOWN'} · Region:{' '}
          {summary?.dataRegion || '—'} · Team: {summary?.team || '—'} · Stream:{' '}
          {connected ? 'Live' : 'Idle'}
        </Text>

        <View style={styles.actionRow}>
          {changeUrl && isSafeHttpUrl(changeUrl) ? (
            <Pressable
              accessibilityRole="link"
              onPress={() => void Linking.openURL(changeUrl)}
              style={[styles.secondaryBtn, { borderColor: theme.primary }]}
            >
              <Text style={{ color: theme.primary, fontWeight: '600', fontSize: 13 }}>Open MR ↗</Text>
            </Pressable>
          ) : null}
          {previewUrl && isSafeHttpUrl(previewUrl) ? (
            <Pressable
              accessibilityRole="link"
              onPress={() => void Linking.openURL(previewUrl)}
              style={[styles.secondaryBtn, { borderColor: theme.primary }]}
            >
              <Text style={{ color: theme.primary, fontWeight: '600', fontSize: 13 }}>
                Open Live Preview ↗
              </Text>
            </Pressable>
          ) : null}
          <Pressable
            accessibilityRole="button"
            disabled={!canProposeRule}
            onPress={() => setRuleDlgOpen(true)}
            style={[
              styles.secondaryBtn,
              { borderColor: canProposeRule ? theme.border : theme.border, opacity: canProposeRule ? 1 : 0.5 },
            ]}
          >
            <Text style={{ color: canProposeRule ? theme.text : theme.textMuted, fontWeight: '600', fontSize: 13 }}>
              Save as Factory Rule
            </Text>
          </Pressable>
          <Pressable
            accessibilityRole="button"
            disabled={!canSteer}
            onPress={() => setEscalateDlgOpen(true)}
            style={[
              styles.primaryBtn,
              { backgroundColor: canSteer ? theme.primary : theme.border, opacity: canSteer ? 1 : 0.6 },
            ]}
          >
            <Text style={{ color: theme.primaryText, fontWeight: '700', fontSize: 13 }}>
              Escalate Model/Driver
            </Text>
          </Pressable>
        </View>

        {!canProposeRule && ruleHint ? <Text style={[styles.meta, { color: theme.textMuted }]}>{ruleHint}</Text> : null}
        {!canSteer && steerHint ? <Text style={[styles.meta, { color: theme.textMuted }]}>{steerHint}</Text> : null}

        <SlideToConfirm
          label="Approve & Merge"
          confirmLabel="Merge"
          disabled={!canMerge}
          danger={false}
          busy={approveAndMerge.isPending}
          onConfirm={async (comment) => {
            const res = await approveAndMerge.mutateAsync({
              missionId: summary?.missionId || '',
              workflowId,
              repoPath: summary?.repoPath || '',
              changeId: summary?.changeId || diff?.changeId || '',
              expectedHeadSha: mergeHeadSha,
              comment,
            });
            setMergeResult(res);
          }}
        />
        {!canMerge && mergeHint ? <Text style={[styles.meta, { color: theme.textMuted }]}>{mergeHint}</Text> : null}

        <SlideToConfirm
          label="Abort Task"
          confirmLabel="Abort"
          requireReason
          disabled={!canAbort}
          danger
          busy={abortTask.isPending}
          onConfirm={async (reason) => {
            await abortTask.mutateAsync({ workflowId, reason: reason || 'operator_abort' });
          }}
        />
        {!canAbort && abortHint ? <Text style={[styles.meta, { color: theme.textMuted }]}>{abortHint}</Text> : null}

        <SlideToConfirm
          label="Redact Content"
          confirmLabel="Redact"
          requireReason
          disabled={!canRedact}
          danger
          busy={redactContent.isPending}
          onConfirm={async (reason) => {
            await redactContent.mutateAsync({ targetId: workflowId, reason: reason || 'operator_redaction' });
            clearEvents();
          }}
        />
        {!canRedact && redactHint ? <Text style={[styles.meta, { color: theme.textMuted }]}>{redactHint}</Text> : null}

        {mergeResult ? (
          <View
            accessibilityRole="alert"
            style={[
              styles.statusCard,
              {
                borderColor: mergeResult.merged ? theme.ok : theme.warn,
                backgroundColor: mergeResult.merged ? theme.okBg : theme.warnBg,
              },
            ]}
          >
            <Text style={{ color: mergeResult.merged ? theme.okText : theme.warnText, fontSize: 13 }}>
              {mergeResult.merged ? 'Merged: ' : 'Manual Forge Merge Required: '}
              {mergeResult.message || (mergeResult.merged ? 'Change merged cleanly.' : 'Complete merge in VCS forge.')}
            </Text>
          </View>
        ) : null}

        {ruleResult ? (
          <View
            accessibilityRole="alert"
            style={[styles.statusCard, { borderColor: theme.ok, backgroundColor: theme.okBg }]}
          >
            <Text style={{ color: theme.okText, fontSize: 13 }}>
              Rule MR Proposed: {ruleResult.rulePath} (branch {ruleResult.branch})
            </Text>
          </View>
        ) : null}

        {escalateResult ? (
          <View
            accessibilityRole="alert"
            style={[styles.statusCard, { borderColor: theme.primary, backgroundColor: theme.surfaceAlt }]}
          >
            <Text style={{ color: theme.text, fontSize: 13 }}>
              Escalated Run Launched: {escalateResult.newWorkflowId} (rung{' '}
              {escalateResult.appliedRung?.id || 'next'}, budget {escalateResult.effectiveBudgetCentsUsd}¢)
            </Text>
          </View>
        ) : null}
      </View>

      <View
        accessibilityRole="tablist"
        accessibilityLabel="Run inspection views"
        style={[styles.tabBar, { borderColor: theme.border, backgroundColor: theme.surface }]}
      >
        {WORKBENCH_TABS.map((tab) => {
          const selected = activeTab === tab.id;
          return (
            <Pressable
              key={tab.id}
              accessibilityRole="tab"
              accessibilityState={{ selected }}
              onPress={() => setActiveTab(tab.id)}
              style={[
                styles.tabBtn,
                selected ? { backgroundColor: theme.primary } : undefined,
              ]}
            >
              <Text
                style={{
                  color: selected ? theme.primaryText : theme.text,
                  fontSize: 13,
                  fontWeight: selected ? '700' : '500',
                }}
              >
                {tab.label}
              </Text>
            </Pressable>
          );
        })}
      </View>

      {activeTab === 'diff' ? (
        <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
          {diff ? (
            <DiffViewer
              workflowId={workflowId}
              diff={diff}
              canComment={canSteer}
              commentHint={steerHint}
              loading={commentOnChange.isPending}
              onLoadFullDiff={diff.truncated && !loadFullDiff ? () => setLoadFullDiff(true) : undefined}
              onCommentOnChange={async (input) => commentOnChange.mutateAsync(input)}
            />
          ) : (
            <Text style={[styles.meta, { color: theme.textMuted }]}>No inspected diff loaded for this run yet.</Text>
          )}
        </View>
      ) : null}

      {activeTab === 'fences' ? (
        <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
          <Text style={[styles.sectionTitle, { color: theme.text }]}>
            Auto-Merge Safety Fence Matrix ({fenceRows.length} gates)
          </Text>
          {fenceRows.map((gate) => (
            <View
              key={gate.name}
              style={[styles.fenceRow, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}
            >
              <View style={styles.fenceHeader}>
                <Text style={[styles.fenceName, { color: theme.text }]}>{gate.name}</Text>
                <View
                  style={[
                    styles.pill,
                    {
                      backgroundColor: gate.passed ? theme.okBg : theme.warnBg,
                      borderColor: gate.passed ? theme.ok : theme.warn,
                    },
                  ]}
                >
                  <Text
                    style={{
                      color: gate.passed ? theme.okText : theme.warnText,
                      fontSize: 11,
                      fontWeight: '700',
                    }}
                  >
                    {gate.passed ? 'PASS' : 'PENDING'} ({gate.status})
                  </Text>
                </View>
              </View>
              <Text style={[styles.meta, { color: theme.textMuted }]}>
                {gate.required ? 'Required' : 'Advisory'} · {gate.detail || '—'}
              </Text>
            </View>
          ))}
          {(detail?.snapshot?.archiveCells ?? []).length > 0 ? (
            <ArchiveMatrix
              cells={detail?.snapshot?.archiveCells ?? []}
              canPromote={Boolean(capabilities?.canPromoteCell)}
              canSteer={Boolean(capabilities?.canSteerTask)}
              loading={promoteCell.isPending || steerTask.isPending}
              onPromoteCell={(cellId) => {
                void promoteCell.mutateAsync({
                  missionId: summary?.missionId ?? '',
                  workflowId,
                  cellId,
                  expectedHeadSha: detail?.snapshot?.headSha || summary?.headSha || '',
                });
              }}
              onForkFromCell={(cellId) => {
                void steerTask.mutateAsync({
                  missionId: summary?.missionId ?? '',
                  workflowId,
                  expectedHeadSha: detail?.snapshot?.headSha || summary?.headSha || '',
                  instructions: `Fork from archived cell ${cellId.slice(0, 8)}`,
                  forkFromCell: cellId,
                });
              }}
            />
          ) : null}
        </View>
      ) : null}

      {activeTab === 'proofs' ? (
        <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
          <View style={styles.row}>
            <Text style={[styles.sectionTitle, { color: theme.text }]}>Proofs & WORM Audit Chain</Text>
            <Pressable
              accessibilityRole="button"
              disabled={verifyAudit.isPending}
              onPress={async () => {
                const res = await verifyAudit.mutateAsync({ date: '', maxRecords: 100 });
                setAuditResult(res);
              }}
              style={[styles.primaryBtn, { backgroundColor: theme.primary }]}
            >
              <Text style={{ color: theme.primaryText, fontWeight: '700', fontSize: 13 }}>
                {verifyAudit.isPending ? 'Verifying...' : 'Verify WORM Chain'}
              </Text>
            </Pressable>
          </View>

          <Text style={[styles.mono, { color: theme.textMuted }]}>
            Intent SHA-256: {summary?.intentSummarySha256 || 'n/a'}
          </Text>
          <Text style={[styles.mono, { color: theme.textMuted }]}>
            Snapshot Head: {detail?.snapshot?.headSha || summary?.headSha || 'n/a'}
          </Text>

          {auditResult ? (
            <View
              style={[
                styles.statusCard,
                {
                  borderColor: auditResult.valid ? theme.ok : theme.danger,
                  backgroundColor: auditResult.valid ? theme.okBg : theme.dangerBg,
                },
              ]}
            >
              <Text style={{ color: auditResult.valid ? theme.okText : theme.dangerText, fontSize: 13 }}>
                WORM Chain: {auditResult.valid ? 'VALID' : 'INVALID'} · Checked:{' '}
                {auditResult.recordsChecked} · Schema: {auditResult.schemaVersion} · Head:{' '}
                {auditResult.latestRecordHash || 'n/a'}
              </Text>
            </View>
          ) : null}

          {(detail?.proof?.results ?? []).length === 0 ? (
            <Text style={[styles.meta, { color: theme.textMuted }]}>
              No proof criteria recorded on this snapshot.
            </Text>
          ) : (
            (detail?.proof?.results ?? []).map((r) => (
              <View
                key={r.criterionId}
                style={[styles.fenceRow, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}
              >
                <Text style={{ color: theme.text, fontWeight: '700', fontSize: 13 }}>
                  {r.criterionId} ({r.proofKind})
                </Text>
                <Text style={[styles.mono, { color: theme.textMuted }]}>
                  SHA-256: {r.sha256 || 'n/a'}
                </Text>
              </View>
            ))
          )}
        </View>
      ) : null}

      {activeTab === 'events' ? (
        <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
          <View style={styles.row}>
            <View
              style={[
                styles.pill,
                {
                  backgroundColor: connected ? theme.okBg : theme.warnBg,
                  borderColor: connected ? theme.ok : theme.warn,
                },
              ]}
            >
              <Text style={{ color: connected ? theme.okText : theme.warnText, fontSize: 11, fontWeight: '700' }}>
                {connected ? 'Streaming WatchRunEvents' : 'Stream Idle'}
              </Text>
            </View>
            <Pressable
              accessibilityRole="button"
              onPress={reconnect}
              style={[styles.secondaryBtn, { borderColor: theme.border }]}
            >
              <Text style={{ color: theme.text, fontWeight: '600', fontSize: 12 }}>Reconnect Stream</Text>
            </Pressable>
          </View>
          {allEvents.length === 0 ? (
            <Text style={[styles.meta, { color: theme.textMuted }]}>No execution events recorded yet.</Text>
          ) : (
            allEvents.map((ev) => (
              <View
                key={`${ev.workflowId}-${ev.seq.toString()}`}
                style={[styles.fenceRow, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}
              >
                <Text style={{ color: theme.text, fontWeight: '700', fontSize: 12 }}>
                  #{ev.seq.toString()} [{ev.eventType}] ({formatTimestamp(ev.createdAt)})
                </Text>
                {summary?.contentRedacted ? (
                  <Text style={[styles.mono, { color: theme.textMuted }]}>[REDACTED]</Text>
                ) : ev.payloadJson ? (
                  <Text style={[styles.mono, { color: theme.textMuted }]}>{ev.payloadJson}</Text>
                ) : null}
              </View>
            ))
          )}
        </View>
      ) : null}

      {activeTab === 'artifacts' ? (
        <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
          <Text style={[styles.sectionTitle, { color: theme.text }]}>Artifacts & Visual Comparator</Text>
          <Text style={[styles.meta, { color: theme.textMuted }]}>
            Screenshots load strictly on demand (PNG/WebP only).
          </Text>

          <View style={styles.artifactForm}>
            <View style={styles.artifactField}>
              <Text style={[styles.meta, { color: theme.text }]}>Artifact ID (PNG/WebP only)</Text>
              <TextInput
                value={artifactIdInput}
                onChangeText={setArtifactIdInput}
                autoCapitalize="none"
                accessibilityLabel="Artifact ID"
                style={[styles.input, { borderColor: theme.border, color: theme.text }]}
              />
            </View>
            <Pressable
              accessibilityRole="button"
              disabled={fetchArtifact.isPending || !artifactIdInput.trim()}
              onPress={() => void handleLoadArtifact('preview', artifactIdInput)}
              style={[styles.primaryBtn, { backgroundColor: theme.primary }]}
            >
              <Text style={{ color: theme.primaryText, fontWeight: '700', fontSize: 13 }}>
                Load Artifact
              </Text>
            </Pressable>
          </View>

          <View style={styles.artifactForm}>
            <View style={styles.artifactField}>
              <Text style={[styles.meta, { color: theme.text }]}>Design Spec ID (PNG/WebP)</Text>
              <TextInput
                value={designIdInput}
                onChangeText={setDesignIdInput}
                placeholder="design-spec-shot"
                placeholderTextColor={theme.textMuted}
                autoCapitalize="none"
                accessibilityLabel="Design Spec ID"
                style={[styles.input, { borderColor: theme.border, color: theme.text }]}
              />
            </View>
            <Pressable
              accessibilityRole="button"
              disabled={fetchArtifact.isPending || !designIdInput.trim()}
              onPress={() => void handleLoadArtifact('design', designIdInput)}
              style={[styles.secondaryBtn, { borderColor: theme.primary }]}
            >
              <Text style={{ color: theme.primary, fontWeight: '600', fontSize: 13 }}>
                Load Design Spec
              </Text>
            </Pressable>
          </View>

          {artifactError ? (
            <View
              accessibilityRole="alert"
              style={[styles.statusCard, { borderColor: theme.danger, backgroundColor: theme.dangerBg }]}
            >
              <Text style={{ color: theme.dangerText, fontSize: 13 }}>{artifactError}</Text>
            </View>
          ) : null}

          {annotationStatus ? (
            <View
              accessibilityRole="alert"
              style={[styles.statusCard, { borderColor: theme.ok, backgroundColor: theme.okBg }]}
            >
              <Text style={{ color: theme.okText, fontSize: 13 }}>{annotationStatus}</Text>
            </View>
          ) : null}

          {isRasterArtifact(previewArtifact) || isRasterArtifact(designSpecArtifact) ? (
            <VisualComparator
              workflowId={workflowId}
              missionId={summary?.missionId}
              previewUrl={previewUrl}
              expectedHeadSha={mergeHeadSha}
              designSpecArtifact={designSpecArtifact}
              previewArtifact={previewArtifact}
              canSteerTask={canSteer}
              loading={createReviewThread.isPending || steerTask.isPending}
              onAnnotateScreenshot={
                summary?.missionId
                  ? async (input) => {
                      await createReviewThread.mutateAsync({
                        missionId: input.missionId,
                        workflowId: input.workflowId,
                        anchorKind: 'screenshot',
                        anchorRef: input.anchorRef,
                        body: input.body,
                      });
                      if (input.alsoSteer && canSteer) {
                        try {
                          await steerTask.mutateAsync({
                            missionId: input.missionId,
                            workflowId: input.workflowId,
                            expectedHeadSha: input.expectedHeadSha,
                            instructions: `${input.anchorRef}: ${input.body}`,
                          });
                          setAnnotationStatus(`Saved screenshot annotation and steered task at ${input.anchorRef}.`);
                        } catch {
                          setAnnotationStatus(`Saved screenshot annotation at ${input.anchorRef}, but task steering failed.`);
                        }
                        return;
                      }
                      setAnnotationStatus(`Saved screenshot annotation at ${input.anchorRef}.`);
                    }
                  : undefined
              }
            />
          ) : null}
        </View>
      ) : null}

      <SaveRuleDialog
        open={ruleDlgOpen}
        missionId={summary?.missionId || ''}
        workflowId={workflowId}
        defaultRepo={summary?.repoPath || ''}
        loading={proposeRule.isPending}
        onCancel={() => setRuleDlgOpen(false)}
        onSubmit={async (input) => {
          try {
            const res = await proposeRule.mutateAsync(input);
            setRuleResult(res);
            setRuleDlgOpen(false);
          } catch {
            // Keep dialog open; error is surfaced via SessionErrorBanner.
          }
        }}
      />

      <EscalateRunDialog
        open={escalateDlgOpen}
        workflowId={workflowId}
        loading={escalateRun.isPending}
        onCancel={() => setEscalateDlgOpen(false)}
        onSubmit={async (input) => {
          try {
            const res = await escalateRun.mutateAsync(input);
            setEscalateResult(res);
            setEscalateDlgOpen(false);
          } catch {
            // Keep dialog open; error is surfaced via SessionErrorBanner.
          }
        }}
      />
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  center: {
    flex: 1,
    alignItems: 'center',
    justifyContent: 'center',
  },
  container: {
    padding: 16,
    gap: 12,
    maxWidth: 1080,
    width: '100%',
    alignSelf: 'center',
  },
  row: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: 8,
  },
  actionRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    alignItems: 'center',
    gap: 8,
  },
  heading: {
    fontSize: 19,
    fontWeight: '700',
  },
  sectionTitle: {
    fontSize: 16,
    fontWeight: '700',
  },
  meta: {
    fontSize: 12,
  },
  card: {
    borderWidth: 1,
    borderRadius: 12,
    padding: 14,
    gap: 10,
  },
  statusCard: {
    borderWidth: 1,
    borderRadius: 8,
    padding: 10,
  },
  tabBar: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    borderWidth: 1,
    borderRadius: 10,
    padding: 4,
    gap: 4,
  },
  tabBtn: {
    borderRadius: 7,
    paddingHorizontal: 12,
    paddingVertical: 8,
  },
  fenceRow: {
    borderWidth: 1,
    borderRadius: 8,
    padding: 10,
    gap: 4,
  },
  fenceHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: 8,
    flexWrap: 'wrap',
  },
  fenceName: {
    fontSize: 13,
    fontWeight: '700',
  },
  pill: {
    borderWidth: 1,
    borderRadius: 999,
    paddingHorizontal: 8,
    paddingVertical: 2,
    alignSelf: 'flex-start',
  },
  mono: {
    fontFamily: 'monospace',
    fontSize: 12,
  },
  artifactForm: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    alignItems: 'flex-end',
    gap: 8,
  },
  artifactField: {
    flex: 1,
    minWidth: 200,
    gap: 4,
  },
  input: {
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 10,
    paddingVertical: 8,
    fontSize: 13,
  },
  primaryBtn: {
    alignSelf: 'flex-start',
    borderRadius: 8,
    paddingHorizontal: 14,
    paddingVertical: 8,
  },
  secondaryBtn: {
    alignSelf: 'flex-start',
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 7,
  },
});
