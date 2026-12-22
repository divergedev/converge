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
import { useLocalSearchParams, useRouter } from 'expo-router';
import {
  formatTimestamp,
  useAnswerClarification,
  useApproveAndMerge,
  useApprovePlan,
  useAttachMissionSource,
  useCallerIdentity,
  useControlRollout,
  useCreateReviewThread,
  useMarkMissionReady,
  useMissionDetail,
  useMissionStream,
  usePreviewWorkOrder,
  useProposeFactoryRule,
  useRevisePlan,
  useSendMissionChat,
  useSteerTask,
} from '@/src/api/queries';
import { SaveRuleDialog } from '@/src/components/SaveRuleDialog';
import { SessionErrorBanner } from '@/src/components/SessionErrorBanner';
import { SlideToConfirm } from '@/src/components/SlideToConfirm';
import {
  MissionLane,
  MissionState,
  type PreviewWorkOrderResponse,
  type ProposeFactoryRuleResponse,
} from '@/src/gen/converge/v1/mission_pb';
import { useUIStore } from '@/src/stores/ui-store';
import { useTheme } from '@/src/theme/tokens';
import { resolveDiagnosticBriefInput } from '@/src/utils/diagnostic-brief';

const WORKSPACE_TABS = [
  { id: 'chat', label: 'Spec Chat' },
  { id: 'sources', label: 'Sources' },
  { id: 'plan', label: 'Plan & Flight Check' },
  { id: 'review', label: 'Review & Steering' },
] as const;

type WorkspaceTabId = (typeof WORKSPACE_TABS)[number]['id'];

const SOURCE_KINDS = [
  { value: 'issue_tracker', label: 'Issue Tracker' },
  { value: 'wiki_doc', label: 'Wiki Doc' },
  { value: 'design_spec', label: 'Design Spec' },
  { value: 'vcs_change', label: 'VCS Change' },
  { value: 'incident_alert', label: 'Incident Alert' },
  { value: 'api_contract', label: 'API Contract' },
  { value: 'diagnostic_brief', label: 'Diagnostic Brief' },
  { value: 'upload', label: 'Manual Upload' },
] as const;

const ANCHOR_KINDS = ['spec', 'diff', 'screenshot', 'criterion'] as const;

export default function MissionWorkspaceScreen() {
  const theme = useTheme();
  const router = useRouter();
  const { id } = useLocalSearchParams<{ id: string }>();
  const missionId = decodeURIComponent(id ?? '');

  const [activeTab, setActiveTab] = useState<WorkspaceTabId>('chat');
  const [freeTextByQ, setFreeTextByQ] = useState<Record<string, string>>({});

  const [sourceKind, setSourceKind] = useState('design_spec');
  const [sourceUrl, setSourceUrl] = useState('');
  const [sourceTitle, setSourceTitle] = useState('');
  const [sourceContent, setSourceContent] = useState('');

  const [preview, setPreview] = useState<PreviewWorkOrderResponse | undefined>(undefined);
  const [reviseFeedback, setReviseFeedback] = useState('');
  const [ruleOpen, setRuleOpen] = useState(false);
  const [ruleResult, setRuleResult] = useState<ProposeFactoryRuleResponse | undefined>(undefined);

  const [anchorKind, setAnchorKind] = useState('diff');
  const [anchorRef, setAnchorRef] = useState('');
  const [threadWfId, setThreadWfId] = useState('');
  const [threadBody, setThreadBody] = useState('');

  const [steerWfId, setSteerWfId] = useState('');
  const [steerHeadSha, setSteerHeadSha] = useState('');
  const [steerInstructions, setSteerInstructions] = useState('');
  const [rolloutReason, setRolloutReason] = useState('Operator intervention');
  const [statusNote, setStatusNote] = useState('');

  const { data: identity } = useCallerIdentity();
  const { data: detail, isLoading, refetch } = useMissionDetail(missionId);
  const { liveMessages, liveSummary, connected, clearLiveSummary } = useMissionStream(missionId);

  const draft = useUIStore((s) => s.missionDrafts[missionId] ?? '');
  const setDraft = useUIStore((s) => s.setMissionDraft);
  const clearDraft = useUIStore((s) => s.clearMissionDraft);

  const sendChat = useSendMissionChat();
  const answerClarification = useAnswerClarification();
  const attachSource = useAttachMissionSource();
  const markReady = useMarkMissionReady();
  const previewWorkOrder = usePreviewWorkOrder();
  const approvePlan = useApprovePlan();
  const revisePlan = useRevisePlan();
  const createReviewThread = useCreateReviewThread();
  const steerTask = useSteerTask();
  const controlRollout = useControlRollout();
  const approveAndMerge = useApproveAndMerge();
  const proposeRule = useProposeFactoryRule();

  const summary = liveSummary ?? detail?.summary ?? null;
  const messages = useMemo(() => {
    const base = detail?.messages ?? [];
    const seen = new Set(base.map((m) => m.seq));
    return [...base, ...liveMessages.filter((m) => !seen.has(m.seq))];
  }, [detail?.messages, liveMessages]);

  const clarifications = useMemo(() => messages.flatMap((m) => m.clarifications), [messages]);

  if (isLoading && !detail) {
    return (
      <View style={styles.center}>
        <ActivityIndicator color={theme.primary} />
      </View>
    );
  }

  const capabilities = identity?.capabilities;
  const canApprovePlan = Boolean(capabilities?.canApprovePlan);
  const canSteer = Boolean(capabilities?.canSteerTask);
  const canControlRollout = Boolean(capabilities?.canFleetRollout);
  const canMerge = Boolean(capabilities?.canMergeChange);
  const canProposeRule = Boolean(capabilities?.canProposeRule);
  const approveHint = capabilities?.elevationHints?.['plan:approve'] ?? '';
  const steerHint = capabilities?.elevationHints?.['task:steer'] ?? '';
  const ruleHint = capabilities?.elevationHints?.['rule:propose'] ?? '';

  const specVersions = detail?.specVersions ?? [];
  const latestSpec = specVersions.length > 0 ? specVersions[specVersions.length - 1] : undefined;
  const displayedSha = latestSpec?.specSha256 || detail?.summary?.activeSpecSha256 || '';
  const liveSha = summary?.activeSpecSha256 || '';
  const specDrifted = Boolean(liveSha && displayedSha && liveSha !== displayedSha);
  const isPlanReview = summary?.state === MissionState.PLAN_REVIEW;
  const activeRun = detail?.runs?.[0];
  const defaultWfId = activeRun?.workflowId || summary?.workflowId || '';
  const defaultRepo = activeRun?.repoPath || summary?.targetRepos?.[0] || '';
  const defaultHeadSha = activeRun?.headSha || '';
  const isDiag = sourceKind === 'diagnostic_brief';
  const hasDiagnosticEnclave = Boolean(identity?.diagnosticEnclaveUrl);
  const visibleSourceKinds = hasDiagnosticEnclave
    ? SOURCE_KINDS
    : SOURCE_KINDS.filter((k) => k.value !== 'diagnostic_brief');
  const diagResolution = isDiag
    ? resolveDiagnosticBriefInput(sourceUrl, identity?.diagnosticEnclaveUrl)
    : null;
  const attachDisabled =
    attachSource.isPending || (isDiag ? !diagResolution?.ok : !sourceTitle.trim());

  return (
    <ScrollView contentContainerStyle={styles.container}>
      <SessionErrorBanner />
      <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
        <View style={styles.row}>
          <View style={{ flex: 1, minWidth: 200, gap: 2 }}>
            <Text accessibilityRole="header" style={[styles.heading, { color: theme.text }]}>
              {summary?.title || missionId}
            </Text>
            <Text style={[styles.meta, { color: theme.textMuted }]}>
              State: {summary ? MissionState[summary.state] ?? 'UNKNOWN' : 'UNKNOWN'} · Lane:{' '}
              {summary ? MissionLane[summary.lane] ?? 'SPEC' : 'SPEC'} · Stream:{' '}
              {connected ? 'Live' : 'Idle'}
            </Text>
          </View>
          <Pressable
            accessibilityRole="button"
            disabled={!canProposeRule}
            onPress={() => setRuleOpen(true)}
            style={[
              styles.secondaryBtn,
              { borderColor: theme.border, opacity: canProposeRule ? 1 : 0.5 },
            ]}
          >
            <Text style={{ color: canProposeRule ? theme.text : theme.textMuted, fontWeight: '600', fontSize: 12 }}>
              Save as Factory Rule
            </Text>
          </Pressable>
        </View>
        {!canProposeRule && ruleHint ? <Text style={[styles.meta, { color: theme.textMuted }]}>{ruleHint}</Text> : null}
        {ruleResult ? (
          <View style={[styles.statusCard, { borderColor: theme.ok, backgroundColor: theme.okBg }]}>
            <Text style={{ color: theme.okText, fontSize: 13 }}>
              Rule MR Proposed: {ruleResult.rulePath} (branch {ruleResult.branch})
            </Text>
          </View>
        ) : null}
        {statusNote ? (
          <View style={[styles.statusCard, { borderColor: theme.primary, backgroundColor: theme.surfaceAlt }]}>
            <Text style={{ color: theme.text, fontSize: 13 }}>{statusNote}</Text>
          </View>
        ) : null}
      </View>

      <View
        accessibilityRole="tablist"
        accessibilityLabel="Mission workspace views"
        style={[styles.tabBar, { borderColor: theme.border, backgroundColor: theme.surface }]}
      >
        {WORKSPACE_TABS.map((tab) => {
          const selected = activeTab === tab.id;
          return (
            <Pressable
              key={tab.id}
              accessibilityRole="tab"
              accessibilityState={{ selected }}
              aria-selected={selected}
              onPress={() => setActiveTab(tab.id)}
              style={[styles.tabBtn, selected ? { backgroundColor: theme.primary } : undefined]}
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

      {activeTab === 'chat' ? (
        <View style={{ gap: 12 }}>
          {summary?.state === MissionState.CLARIFYING ? (
            <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
              <Pressable
                accessibilityRole="button"
                disabled={markReady.isPending}
                onPress={() => void markReady.mutateAsync(missionId)}
                style={[styles.primaryBtn, { backgroundColor: theme.primary }]}
              >
                <Text style={{ color: theme.primaryText, fontWeight: '700' }}>Mark Ready for Build</Text>
              </Pressable>
            </View>
          ) : null}

          {clarifications.length > 0 ? (
            <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
              <Text style={[styles.sectionTitle, { color: theme.text }]}>Clarifications</Text>
              {clarifications.map((q) => {
                const freeText = freeTextByQ[q.id] ?? '';
                return (
                  <View
                    key={q.id}
                    style={[styles.subCard, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}
                  >
                    <Text style={{ color: theme.text, fontWeight: '600', fontSize: 14 }}>
                      {q.prompt} {q.answered ? '(Answered)' : ''}
                    </Text>
                    <View style={styles.chipRow}>
                      {q.options.map((opt) => (
                        <Pressable
                          key={opt.id}
                          accessibilityRole="button"
                          disabled={answerClarification.isPending}
                          onPress={() =>
                            void answerClarification.mutateAsync({
                              missionId,
                              questionId: q.id,
                              selectedOptionId: opt.id,
                            })
                          }
                          style={[styles.chip, { borderColor: theme.border, backgroundColor: theme.surface }]}
                        >
                          <Text style={{ color: theme.text, fontSize: 13 }}>{opt.label}</Text>
                        </Pressable>
                      ))}
                    </View>
                    <View style={styles.row}>
                      <TextInput
                        value={freeText}
                        onChangeText={(text) => setFreeTextByQ((prev) => ({ ...prev, [q.id]: text }))}
                        placeholder="Freeform clarification answer..."
                        placeholderTextColor={theme.textMuted}
                        accessibilityLabel={`Freeform answer for ${q.prompt}`}
                        style={[styles.inputInline, { borderColor: theme.border, backgroundColor: theme.surface, color: theme.text }]}
                      />
                      <Pressable
                        accessibilityRole="button"
                        disabled={!freeText.trim() || answerClarification.isPending}
                        onPress={async () => {
                          await answerClarification.mutateAsync({
                            missionId,
                            questionId: q.id,
                            freeTextAnswer: freeText.trim(),
                          });
                          setFreeTextByQ((prev) => ({ ...prev, [q.id]: '' }));
                        }}
                        style={[
                          styles.primaryBtn,
                          { backgroundColor: !freeText.trim() ? theme.border : theme.primary },
                        ]}
                      >
                        <Text style={{ color: theme.primaryText, fontWeight: '700', fontSize: 12 }}>
                          Submit Answer
                        </Text>
                      </Pressable>
                    </View>
                  </View>
                );
              })}
            </View>
          ) : null}

          <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
            <Text style={[styles.sectionTitle, { color: theme.text }]}>Conversation</Text>
            {messages.map((m) => (
              <View
                key={`${m.seq}`}
                style={[styles.subCard, { backgroundColor: theme.surfaceAlt, borderColor: theme.border }]}
              >
                <Text style={{ color: theme.textMuted, fontSize: 11, fontWeight: '700' }}>
                  {m.role || m.actor} · {formatTimestamp(m.createdAt)}
                </Text>
                <Text style={{ color: theme.text, fontSize: 14 }}>{m.bodyMarkdown}</Text>
              </View>
            ))}

            <TextInput
              value={draft}
              onChangeText={(text) => setDraft(missionId, text)}
              placeholder="Reply to mission planner..."
              placeholderTextColor={theme.textMuted}
              multiline
              accessibilityLabel="Mission chat message"
              style={[styles.textarea, { borderColor: theme.border, color: theme.text }]}
            />
            <Pressable
              accessibilityRole="button"
              disabled={!draft.trim() || sendChat.isPending}
              onPress={async () => {
                await sendChat.mutateAsync({ missionId, bodyMarkdown: draft.trim() });
                clearDraft(missionId);
              }}
              style={[
                styles.primaryBtn,
                { backgroundColor: !draft.trim() ? theme.border : theme.primary },
              ]}
            >
              <Text style={{ color: theme.primaryText, fontWeight: '700' }}>
                {sendChat.isPending ? 'Sending...' : 'Send Chat'}
              </Text>
            </Pressable>
          </View>
        </View>
      ) : null}

      {activeTab === 'sources' ? (
        <View style={{ gap: 12 }}>
          {identity?.diagnosticEnclaveUrl ? (
            <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
              <Text style={[styles.sectionTitle, { color: theme.text }]}>Regional Diagnostic Enclave</Text>
              <Text style={[styles.meta, { color: theme.textMuted }]}>
                Break-glass requests, template queries, and pre-sign-off review occur strictly inside the in-perimeter enclave. Off-prod Studio never displays pre-sign-off diagnostic data.
              </Text>
              <Pressable
                accessibilityRole="link"
                onPress={() => void Linking.openURL(identity.diagnosticEnclaveUrl)}
                style={[styles.secondaryBtn, { borderColor: theme.primary, alignSelf: 'flex-start' }]}
              >
                <Text style={{ color: theme.primary, fontWeight: '700', fontSize: 13 }}>
                  Open Regional Diagnostic Enclave
                </Text>
              </Pressable>
            </View>
          ) : null}
          <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
            <Text style={[styles.sectionTitle, { color: theme.text }]}>
              {sourceKind === 'diagnostic_brief' ? 'Attach Signed Brief (brief_id)' : 'Attach External Context Source'}
            </Text>
            <Text style={[styles.meta, { color: theme.text }]}>Source Kind</Text>
            <View style={styles.chipRow}>
              {visibleSourceKinds.map((k) => {
                const active = sourceKind === k.value;
                return (
                  <Pressable
                    key={k.value}
                    accessibilityRole="button"
                    accessibilityState={{ selected: active }}
                    onPress={() => setSourceKind(k.value)}
                    style={[
                      styles.chip,
                      {
                        borderColor: active ? theme.primary : theme.border,
                        backgroundColor: active ? theme.primary : theme.surfaceAlt,
                      },
                    ]}
                  >
                    <Text style={{ color: active ? theme.primaryText : theme.text, fontSize: 12, fontWeight: '600' }}>
                      {k.label}
                    </Text>
                  </Pressable>
                );
              })}
            </View>
            <TextInput
              value={sourceUrl}
              onChangeText={setSourceUrl}
              editable={!attachSource.isPending}
              placeholder={
                isDiag
                  ? 'brief_id or signed brief export URL'
                  : 'Source URI / URL (optional)'
              }
              placeholderTextColor={theme.textMuted}
              autoCapitalize="none"
              accessibilityLabel={isDiag ? 'Signed brief ID or URL' : 'Source URL'}
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />
            <TextInput
              value={sourceTitle}
              onChangeText={setSourceTitle}
              editable={!attachSource.isPending}
              placeholder={isDiag ? 'Source title (optional)' : 'Source title'}
              placeholderTextColor={theme.textMuted}
              accessibilityLabel="Source title"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />
            {isDiag ? (
              <>
                <Text style={[styles.meta, { color: theme.textMuted }]}>
                  Only signed, DLP/NER-verified briefs pulled from the enclave export endpoint may be attached.
                </Text>
                {sourceUrl.trim() && diagResolution && !diagResolution.ok ? (
                  <Text accessibilityRole="alert" style={[styles.meta, { color: theme.danger }]}>
                    {diagResolution.error}
                  </Text>
                ) : null}
              </>
            ) : (
              <TextInput
                value={sourceContent}
                onChangeText={setSourceContent}
                editable={!attachSource.isPending}
                placeholder="Sanitized specification notes (DLP enforced fail-closed)..."
                placeholderTextColor={theme.textMuted}
                multiline
                accessibilityLabel="Source inline content"
                style={[styles.textarea, { borderColor: theme.border, color: theme.text }]}
              />
            )}
            <Pressable
              accessibilityRole="button"
              disabled={attachDisabled}
              onPress={async () => {
                if (isDiag) {
                  if (!diagResolution || !diagResolution.ok) {
                    return;
                  }
                  const submittedUrl = sourceUrl;
                  const submittedTitle = sourceTitle;
                  await attachSource.mutateAsync({
                    missionId,
                    kind: sourceKind,
                    url: diagResolution.url,
                    title: sourceTitle.trim() || diagResolution.defaultTitle,
                    content: '',
                  });
                  setSourceUrl((cur) => (cur === submittedUrl ? '' : cur));
                  setSourceTitle((cur) => (cur === submittedTitle ? '' : cur));
                  setStatusNote('Attached signed diagnostic brief.');
                  return;
                }
                const submittedUrl = sourceUrl;
                const submittedTitle = sourceTitle;
                const submittedContent = sourceContent;
                await attachSource.mutateAsync({
                  missionId,
                  kind: sourceKind,
                  url: submittedUrl.trim(),
                  title: submittedTitle.trim(),
                  content: submittedContent.trim(),
                });
                setSourceUrl((cur) => (cur === submittedUrl ? '' : cur));
                setSourceTitle((cur) => (cur === submittedTitle ? '' : cur));
                setSourceContent((cur) => (cur === submittedContent ? '' : cur));
                setStatusNote('Attached external context source.');
              }}
              style={[
                styles.primaryBtn,
                { backgroundColor: attachDisabled ? theme.border : theme.primary },
              ]}
            >
              <Text style={{ color: theme.primaryText, fontWeight: '700' }}>
                {isDiag ? 'Attach Signed Brief' : 'Attach Source'}
              </Text>
            </Pressable>
          </View>

          <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
            <Text style={[styles.sectionTitle, { color: theme.text }]}>
              Pinned Context Snapshots ({detail?.sources?.length ?? 0})
            </Text>
            {(detail?.sources ?? []).length === 0 ? (
              <Text style={[styles.meta, { color: theme.textMuted }]}>No external context sources attached yet.</Text>
            ) : (
              (detail?.sources ?? []).map((src) => (
                <View
                  key={src.id}
                  style={[styles.subCard, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}
                >
                  <Text style={{ color: theme.text, fontWeight: '700', fontSize: 13 }}>
                    {src.title} ({src.kind}) — {src.driftDetected ? 'Drift detected' : 'Pinned'}
                  </Text>
                  <Text style={[styles.mono, { color: theme.textMuted }]}>
                    SHA-256: {src.contentSha256.slice(0, 12)} · Rev: {src.externalRevision || '—'}
                  </Text>
                  {src.sanitizedSummary ? (
                    <Text style={{ color: theme.text, fontSize: 13 }}>{src.sanitizedSummary}</Text>
                  ) : null}
                </View>
              ))
            )}
          </View>
        </View>
      ) : null}

      {activeTab === 'plan' ? (
        <View style={{ gap: 12 }}>
          <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
            <View style={styles.row}>
              <Text style={[styles.sectionTitle, { color: theme.text }]}>
                Specification Draft & Flight Check
              </Text>
              <Pressable
                accessibilityRole="button"
                disabled={!latestSpec || previewWorkOrder.isPending}
                onPress={async () => {
                  const res = await previewWorkOrder.mutateAsync(missionId);
                  setPreview(res);
                }}
                style={[
                  styles.primaryBtn,
                  { backgroundColor: !latestSpec ? theme.border : theme.primary },
                ]}
              >
                <Text style={{ color: theme.primaryText, fontWeight: '700', fontSize: 13 }}>
                  Preview Work Order
                </Text>
              </Pressable>
            </View>

            <Text style={[styles.mono, { color: theme.textMuted }]}>
              Active Spec SHA-256: {displayedSha || 'unpinned'} · Versions: {specVersions.length}
            </Text>

            {latestSpec?.draft ? (
              <View style={[styles.subCard, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}>
                <Text style={{ color: theme.text, fontSize: 13 }}>
                  Problem Statement: {latestSpec.draft.problemStatement}
                </Text>
                <Text style={{ color: theme.textMuted, fontSize: 12 }}>
                  Target Repos: {latestSpec.draft.targetRepos.join(', ') || summary?.targetRepos?.join(', ') || '—'}
                </Text>
              </View>
            ) : (
              <Text style={[styles.meta, { color: theme.textMuted }]}>
                Send a chat turn or Mark Ready to generate SpecDraft v1.
              </Text>
            )}

            {(latestSpec?.plan?.steps ?? []).map((st) => (
              <View
                key={st.stepId}
                style={[styles.subCard, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}
              >
                <Text style={{ color: theme.text, fontWeight: '700', fontSize: 13 }}>
                  {st.stepId} — {st.repoPath}
                </Text>
                <Text style={[styles.meta, { color: theme.textMuted }]}>
                  Depends on: {st.dependsOn.join(', ') || 'root'} · Proofs:{' '}
                  {st.requiredProofKinds.join(', ') || 'test'}
                </Text>
                {st.summary ? <Text style={{ color: theme.text, fontSize: 13 }}>{st.summary}</Text> : null}
              </View>
            ))}

            {preview?.factorySpec ? (
              <View style={[styles.statusCard, { borderColor: theme.primary, backgroundColor: theme.surfaceAlt }]}>
                <Text style={{ color: theme.text, fontWeight: '700', fontSize: 13 }}>
                  Flight Check Preview (SHA: {preview.specSha256.slice(0, 12)})
                </Text>
                <Text style={[styles.meta, { color: theme.textMuted }]}>
                  Run ID: {preview.factorySpec.order?.runId || '—'} · Concurrency:{' '}
                  {preview.factorySpec.concurrency} · DAG steps: {preview.factorySpec.plan?.dag.length ?? 0}
                </Text>
              </View>
            ) : null}

            {specDrifted ? (
              <View
                accessibilityRole="alert"
                style={[styles.statusCard, { borderColor: theme.warn, backgroundColor: theme.warnBg }]}
              >
                <Text style={{ color: theme.warnText, fontWeight: '700', fontSize: 13 }}>
                  Specification updated remotely — reload latest spec before approving.
                </Text>
                <Text style={{ color: theme.warnText, fontSize: 12 }}>
                  Displayed SHA: {displayedSha.slice(0, 12)} · Live SHA: {liveSha.slice(0, 12)}
                </Text>
                <Pressable
                  accessibilityRole="button"
                  onPress={async () => {
                    await refetch();
                    clearLiveSummary();
                  }}
                  style={[styles.secondaryBtn, { borderColor: theme.warn, alignSelf: 'flex-start' }]}
                >
                  <Text style={{ color: theme.warnText, fontWeight: '700', fontSize: 12 }}>Reload Spec</Text>
                </Pressable>
              </View>
            ) : null}

            <SlideToConfirm
              label="Approve Plan & Execute"
              confirmLabel="Approve"
              disabled={!canApprovePlan || !displayedSha || !isPlanReview || specDrifted}
              danger={false}
              busy={approvePlan.isPending}
              onConfirm={async (comment) => {
                await approvePlan.mutateAsync({
                  missionId,
                  expectedSpecSha256: displayedSha,
                  comment: comment || 'Verified spec and execution plan',
                });
                setStatusNote('Approved execution plan.');
              }}
            />
            {!isPlanReview ? (
              <Text style={[styles.meta, { color: theme.textMuted }]}>
                Plan approval is available only while mission state is PLAN_REVIEW.
              </Text>
            ) : null}
            {!canApprovePlan && approveHint ? (
              <Text style={[styles.meta, { color: theme.textMuted }]}>{approveHint}</Text>
            ) : null}
          </View>

          <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
            <Text style={[styles.sectionTitle, { color: theme.text }]}>Revise Plan</Text>
            <TextInput
              value={reviseFeedback}
              onChangeText={setReviseFeedback}
              placeholder="Provide feedback to revise the plan..."
              placeholderTextColor={theme.textMuted}
              multiline
              accessibilityLabel="Plan revision feedback"
              style={[styles.textarea, { borderColor: theme.border, color: theme.text }]}
            />
            <Pressable
              accessibilityRole="button"
              disabled={!reviseFeedback.trim() || revisePlan.isPending}
              onPress={async () => {
                await revisePlan.mutateAsync({ missionId, feedback: reviseFeedback.trim() });
                setReviseFeedback('');
                setStatusNote('Submitted plan revision feedback.');
              }}
              style={[
                styles.primaryBtn,
                { backgroundColor: !reviseFeedback.trim() ? theme.border : theme.primary },
              ]}
            >
              <Text style={{ color: theme.primaryText, fontWeight: '700' }}>Submit Revision</Text>
            </Pressable>
          </View>
        </View>
      ) : null}

      {activeTab === 'review' ? (
        <View style={{ gap: 12 }}>
          <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
            <Text style={[styles.sectionTitle, { color: theme.text }]}>
              Linked Runs ({detail?.runs?.length ?? 0})
            </Text>
            {(detail?.runs ?? []).length === 0 ? (
              <Text style={[styles.meta, { color: theme.textMuted }]}>No runs dispatched yet.</Text>
            ) : (
              (detail?.runs ?? []).map((r) => (
                <Pressable
                  key={r.workflowId}
                  accessibilityRole="button"
                  onPress={() => router.push(`/runs/${encodeURIComponent(r.workflowId)}` as never)}
                  style={[styles.subCard, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}
                >
                  <Text style={{ color: theme.primary, fontWeight: '700', fontSize: 13 }}>
                    {r.workflowId} →
                  </Text>
                  <Text style={[styles.meta, { color: theme.textMuted }]}>
                    {r.repoPath} · State: {r.state} · Head: {r.headSha || '—'}
                  </Text>
                </Pressable>
              ))
            )}
          </View>

          <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
            <Text style={[styles.sectionTitle, { color: theme.text }]}>Anchored Review Threads</Text>
            {(detail?.reviewThreads ?? []).map((th) => (
              <View
                key={th.id}
                style={[styles.subCard, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}
              >
                <Text style={{ color: theme.text, fontWeight: '700', fontSize: 12 }}>
                  [{th.anchorKind}] {th.anchorRef} ({th.status})
                </Text>
                <Text style={{ color: theme.text, fontSize: 13 }}>{th.body}</Text>
              </View>
            ))}

            <View style={styles.chipRow}>
              {ANCHOR_KINDS.map((k) => {
                const active = anchorKind === k;
                return (
                  <Pressable
                    key={k}
                    accessibilityRole="button"
                    accessibilityState={{ selected: active }}
                    onPress={() => setAnchorKind(k)}
                    style={[
                      styles.chip,
                      {
                        borderColor: active ? theme.primary : theme.border,
                        backgroundColor: active ? theme.primary : theme.surfaceAlt,
                      },
                    ]}
                  >
                    <Text style={{ color: active ? theme.primaryText : theme.text, fontSize: 12, fontWeight: '600' }}>
                      {k}
                    </Text>
                  </Pressable>
                );
              })}
            </View>
            <TextInput
              value={anchorRef}
              onChangeText={setAnchorRef}
              placeholder="Anchor ref (e.g. pkg/api/mission.go:42)"
              placeholderTextColor={theme.textMuted}
              accessibilityLabel="Review thread anchor ref"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />
            <TextInput
              value={threadWfId}
              onChangeText={setThreadWfId}
              placeholder={defaultWfId || 'Workflow ID (optional)'}
              placeholderTextColor={theme.textMuted}
              accessibilityLabel="Review thread workflow ID"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />
            <TextInput
              value={threadBody}
              onChangeText={setThreadBody}
              placeholder="Review comment"
              placeholderTextColor={theme.textMuted}
              accessibilityLabel="Review thread comment"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />
            <Pressable
              accessibilityRole="button"
              disabled={!anchorRef.trim() || !threadBody.trim() || createReviewThread.isPending}
              onPress={async () => {
                await createReviewThread.mutateAsync({
                  missionId,
                  workflowId: threadWfId.trim() || defaultWfId,
                  anchorKind,
                  anchorRef: anchorRef.trim(),
                  body: threadBody.trim(),
                });
                setAnchorRef('');
                setThreadBody('');
                setStatusNote('Added review thread.');
              }}
              style={[
                styles.primaryBtn,
                { backgroundColor: !anchorRef.trim() || !threadBody.trim() ? theme.border : theme.primary },
              ]}
            >
              <Text style={{ color: theme.primaryText, fontWeight: '700' }}>Add Review Thread</Text>
            </Pressable>
          </View>

          <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
            <Text style={[styles.sectionTitle, { color: theme.text }]}>Steer Active Task</Text>
            <TextInput
              value={steerWfId}
              onChangeText={setSteerWfId}
              placeholder={defaultWfId || 'Target Workflow ID'}
              placeholderTextColor={theme.textMuted}
              accessibilityLabel="Steer target workflow ID"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />
            <TextInput
              value={steerHeadSha}
              onChangeText={setSteerHeadSha}
              placeholder={defaultHeadSha || 'Expected Head SHA'}
              placeholderTextColor={theme.textMuted}
              accessibilityLabel="Steer expected head SHA"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />
            <TextInput
              value={steerInstructions}
              onChangeText={setSteerInstructions}
              placeholder="Fix instructions"
              placeholderTextColor={theme.textMuted}
              accessibilityLabel="Steer fix instructions"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />
            <Pressable
              accessibilityRole="button"
              disabled={!canSteer || !steerInstructions.trim() || steerTask.isPending}
              onPress={async () => {
                await steerTask.mutateAsync({
                  missionId,
                  workflowId: steerWfId.trim() || defaultWfId,
                  expectedHeadSha: steerHeadSha.trim() || defaultHeadSha,
                  instructions: steerInstructions.trim(),
                });
                setSteerInstructions('');
                setStatusNote('Sent steer instructions.');
              }}
              style={[
                styles.primaryBtn,
                { backgroundColor: !canSteer || !steerInstructions.trim() ? theme.border : theme.primary },
              ]}
            >
              <Text style={{ color: theme.primaryText, fontWeight: '700' }}>Send Steer Instructions</Text>
            </Pressable>
            {!canSteer && steerHint ? <Text style={[styles.meta, { color: theme.textMuted }]}>{steerHint}</Text> : null}
          </View>

          <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
            <Text style={[styles.sectionTitle, { color: theme.text }]}>Rollout Wave Controls</Text>
            <TextInput
              value={rolloutReason}
              onChangeText={setRolloutReason}
              accessibilityLabel="Rollout control reason"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />
            <View style={styles.chipRow}>
              {(['pause', 'resume', 'abort'] as const).map((action) => (
                <Pressable
                  key={action}
                  accessibilityRole="button"
                  disabled={!canControlRollout || controlRollout.isPending}
                  onPress={async () => {
                    await controlRollout.mutateAsync({
                      missionId,
                      workflowId: defaultWfId,
                      action,
                      reason: rolloutReason.trim() || 'Operator intervention',
                    });
                    setStatusNote(`Sent rollout action: ${action}.`);
                  }}
                  style={[
                    action === 'abort' ? styles.dangerBtn : styles.secondaryBtn,
                    {
                      borderColor: action === 'abort' ? theme.danger : theme.border,
                      opacity: canControlRollout ? 1 : 0.5,
                    },
                  ]}
                >
                  <Text style={{ color: action === 'abort' ? theme.danger : theme.text, fontWeight: '600', fontSize: 13 }}>
                    {action === 'abort' ? 'Abort Mission' : `${action.charAt(0).toUpperCase() + action.slice(1)} Wave`}
                  </Text>
                </Pressable>
              ))}
            </View>

            <SlideToConfirm
              label="Approve & Merge Active Run"
              confirmLabel="Merge"
              disabled={!canMerge || !defaultWfId || !defaultHeadSha}
              danger={false}
              busy={approveAndMerge.isPending}
              onConfirm={async (comment) => {
                await approveAndMerge.mutateAsync({
                  missionId,
                  workflowId: defaultWfId,
                  repoPath: defaultRepo,
                  expectedHeadSha: defaultHeadSha,
                  comment,
                });
                setStatusNote('Approve & merge submitted.');
              }}
            />
          </View>
        </View>
      ) : null}

      <SaveRuleDialog
        open={ruleOpen}
        missionId={missionId}
        workflowId={activeRun?.workflowId || ''}
        defaultRepo={defaultRepo}
        loading={proposeRule.isPending}
        onCancel={() => setRuleOpen(false)}
        onSubmit={async (input) => {
          try {
            const res = await proposeRule.mutateAsync(input);
            setRuleResult(res);
            setRuleOpen(false);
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
  heading: {
    fontSize: 20,
    fontWeight: '700',
  },
  sectionTitle: {
    fontSize: 16,
    fontWeight: '700',
  },
  meta: {
    fontSize: 12,
  },
  mono: {
    fontFamily: 'monospace',
    fontSize: 12,
  },
  card: {
    borderWidth: 1,
    borderRadius: 12,
    padding: 14,
    gap: 10,
  },
  subCard: {
    borderWidth: 1,
    borderRadius: 8,
    padding: 10,
    gap: 6,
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
  chipRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    gap: 8,
  },
  chip: {
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 10,
    paddingVertical: 6,
  },
  input: {
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 10,
    paddingVertical: 8,
    fontSize: 13,
  },
  inputInline: {
    flex: 1,
    minWidth: 180,
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 10,
    paddingVertical: 8,
    fontSize: 13,
  },
  textarea: {
    borderWidth: 1,
    borderRadius: 8,
    padding: 10,
    minHeight: 72,
    fontSize: 14,
    textAlignVertical: 'top',
  },
  primaryBtn: {
    alignSelf: 'flex-start',
    paddingHorizontal: 14,
    paddingVertical: 9,
    borderRadius: 8,
  },
  secondaryBtn: {
    alignSelf: 'flex-start',
    borderWidth: 1,
    paddingHorizontal: 12,
    paddingVertical: 7,
    borderRadius: 8,
  },
  dangerBtn: {
    alignSelf: 'flex-start',
    borderWidth: 1,
    paddingHorizontal: 12,
    paddingVertical: 7,
    borderRadius: 8,
  },
});
