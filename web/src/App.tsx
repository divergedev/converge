import { useCallback, useEffect, useRef, useState } from 'react';
import { Code, ConnectError } from '@connectrpc/connect';
import { AlertTriangle, RefreshCw, Shield } from 'lucide-react';
import {
  ListConnectedOAuthResponse,
  type AvailableOAuthConnector,
  type CallerIdentity,
  type ConnectedOAuthAccount,
  type ExplainAuthzResponse,
} from './gen/converge/v1/auth_pb.js';
import {
  RepoTaskSpec,
  WorkOrder,
  WorkOrderKind,
} from './gen/converge/v1/converge_pb.js';
import {
  ListMissionsResponse,
  ListTemplatesResponse,
  MissionTemplate,
  type ApproveAndMergeResponse,
  type EscalateRunResponse,
  type MissionDetail,
  type MissionSummary,
  type MissionTemplate as MissionTemplateType,
  type PreviewWorkOrderResponse,
  type ProposeFactoryRuleResponse,
} from './gen/converge/v1/mission_pb.js';
import type { SaveRuleInput } from './components/SaveRuleDialog.js';
import type { EscalateRunInput } from './components/EscalateRunDialog.js';
import type { AnnotateScreenshotInput } from './components/VisualComparator.js';
import type {
  ActionInboxItem,
  CatalogRepo,
  FactorySummary,
  LeaseInfo,
  RunArtifact,
  RunDetail,
  RunDiff,
  RunEvent,
  RunSummary,
  VerifyAuditChainResponse,
} from './gen/converge/v1/studio_pb.js';
import { convergeClient, isSafeHttpUrl, parseStudioError } from './api/client.js';
import { ActionInboxView } from './components/ActionInboxView.js';
import { CatalogLeasesView } from './components/CatalogLeasesView.js';
import { CellSwitcher } from './components/CellSwitcher.js';
import type { CommentOnChangeInput } from './components/DiffViewer.js';
import { LiveFloorView, type RunFilterState } from './components/LiveFloorView.js';
import {
  MissionsView,
  type CreateMissionInput,
  type SaveTemplateInput,
} from './components/MissionsView.js';
import {
  MissionWorkspace,
  type AttachSourceInput,
  type CreateReviewThreadInput,
  type SteerTaskInput,
} from './components/MissionWorkspace.js';
import {
  OperationsAuditView,
  type ExplainInput,
  type SubmitWorkOrderInput,
} from './components/OperationsAuditView.js';
import { RunWorkbench } from './components/RunWorkbench.js';

type NavTab = 'missions' | 'inbox' | 'floor' | 'catalog' | 'ops';

const TAB_TITLES: Record<NavTab, string> = {
  missions: 'Missions | Converge Studio',
  inbox: 'Action Inbox | Converge Studio',
  floor: 'Live Floor | Converge Studio',
  catalog: 'Catalog & Leases | Converge Studio',
  ops: 'Operations & Audit | Converge Studio',
};

export function App() {
  const [navTab, setNavTab] = useState<NavTab>('inbox');
  const [identity, setIdentity] = useState<CallerIdentity | undefined>();
  const [summary, setSummary] = useState<FactorySummary | undefined>();
  const [inbox, setInbox] = useState<ActionInboxItem[]>([]);
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [repos, setRepos] = useState<CatalogRepo[]>([]);
  const [leases, setLeases] = useState<LeaseInfo[]>([]);
  const [filters, setFilters] = useState<RunFilterState>({
    state: '',
    team: '',
    repoPath: '',
    dataRegion: '',
  });

  const [selectedDetail, setSelectedDetail] = useState<RunDetail | undefined>();
  const [selectedDiff, setSelectedDiff] = useState<RunDiff | undefined>();
  const [selectedArtifact, setSelectedArtifact] = useState<RunArtifact | undefined>();
  const [designSpecArtifact, setDesignSpecArtifact] = useState<RunArtifact | undefined>();
  const [artifactError, setArtifactError] = useState('');
  const [streamEvents, setStreamEvents] = useState<RunEvent[]>([]);
  const [streaming, setStreaming] = useState(false);

  const [auditResult, setAuditResult] = useState<VerifyAuditChainResponse | undefined>();
  const [explainResult, setExplainResult] = useState<ExplainAuthzResponse | undefined>();
  const [oauthAccounts, setOauthAccounts] = useState<ConnectedOAuthAccount[]>([]);
  const [availableOAuthConnectors, setAvailableOAuthConnectors] = useState<AvailableOAuthConnector[]>([]);
  const [oauthRegion, setOauthRegion] = useState<string>('');
  const [oauthStatusMessage, setOauthStatusMessage] = useState<string>('');
  const [oauthErrorMessage, setOauthErrorMessage] = useState<string>('');
  const [lastSubmittedWorkflowId, setLastSubmittedWorkflowId] = useState<string | undefined>();
  const [ruleResult, setRuleResult] = useState<ProposeFactoryRuleResponse | undefined>();
  const [escalateResult, setEscalateResult] = useState<EscalateRunResponse | undefined>();
  const [runMergeResult, setRunMergeResult] = useState<ApproveAndMergeResponse | undefined>();

  const [missions, setMissions] = useState<MissionSummary[]>([]);
  const [templates, setTemplates] = useState<MissionTemplateType[]>([]);
  const [selectedMission, setSelectedMission] = useState<MissionDetail | undefined>();
  const [missionPreview, setMissionPreview] = useState<PreviewWorkOrderResponse | undefined>();
  const [missionMergeResult, setMissionMergeResult] = useState<ApproveAndMergeResponse | undefined>();
  const [missionStreaming, setMissionStreaming] = useState(false);

  const [loading, setLoading] = useState(false);
  const [errorBanner, setErrorBanner] = useState('');
  const [liveStatus, setLiveStatus] = useState('');

  const streamAbortRef = useRef<AbortController | null>(null);
  const missionStreamAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    document.title = TAB_TITLES[navTab];
  }, [navTab]);

  useEffect(() => {
    return () => {
      streamAbortRef.current?.abort();
      missionStreamAbortRef.current?.abort();
    };
  }, []);

  const reportError = useCallback((err: unknown) => {
    const parsed = parseStudioError(err);
    const suffix = parsed.confirmationUrl ? ` Confirm at: ${parsed.confirmationUrl}` : '';
    setErrorBanner(`${parsed.message}${suffix}`);
  }, []);

  const bootstrap = useCallback(async () => {
    setLoading(true);
    setErrorBanner('');
    const optionalMissionFetch = async <T,>(fn: () => Promise<T>, fallback: T): Promise<T> => {
      try {
        return await fn();
      } catch (err) {
        if (err instanceof ConnectError && (err.code === Code.FailedPrecondition || err.code === Code.Unimplemented)) {
          return fallback;
        }
        throw err;
      }
    };
    try {
      const [idRes, sumRes, inboxRes, runsRes, catRes, leaseRes, missionsRes, tplRes] = await Promise.all([
        convergeClient.getCallerIdentity({}),
        convergeClient.getFactorySummary({}),
        convergeClient.listActionInbox({ limit: 50 }),
        convergeClient.listRuns({ pageSize: 50 }),
        convergeClient.listCatalogRepos({}),
        convergeClient.listLeases({}),
        optionalMissionFetch(() => convergeClient.listMissions({ pageSize: 50 }), new ListMissionsResponse({ missions: [] })),
        optionalMissionFetch(() => convergeClient.listTemplates({}), new ListTemplatesResponse({ templates: [] })),
      ]);
      setIdentity(idRes.identity);
      setSummary(sumRes.summary);
      setInbox(inboxRes.items);
      setRuns(runsRes.runs);
      setRepos(catRes.repos);
      setLeases(leaseRes.leases);
      setMissions(missionsRes.missions);
      setTemplates(tplRes.templates);
      const oauthRes = await optionalMissionFetch(
        () => convergeClient.listConnectedOAuth({}),
        new ListConnectedOAuthResponse({ dataRegion: idRes.identity?.cellRegion ?? '', accounts: [], availableConnectors: [] }),
      );
      setOauthAccounts(oauthRes.accounts);
      setAvailableOAuthConnectors(oauthRes.availableConnectors);
      setOauthRegion(oauthRes.dataRegion || idRes.identity?.cellRegion || '');
      setLiveStatus('Converge Studio loaded.');
    } catch (err) {
      reportError(err);
    } finally {
      setLoading(false);
    }
  }, [reportError]);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const connected = params.get('oauth_connected');
    const oauthErr = params.get('oauth_error');
    if (connected) {
      setOauthStatusMessage(`Connected delegated OAuth account for ${connected}.`);
      setOauthErrorMessage('');
      setNavTab('ops');
    } else if (oauthErr) {
      setOauthErrorMessage(`Delegated OAuth connection failed: ${oauthErr}.`);
      setOauthStatusMessage('');
      setNavTab('ops');
    }
    if (connected || oauthErr) {
      params.delete('oauth_connected');
      params.delete('oauth_error');
      const nextSearch = params.toString();
      const nextURL = `${window.location.pathname}${nextSearch ? `?${nextSearch}` : ''}${window.location.hash}`;
      window.history.replaceState(null, '', nextURL);
    }
  }, []);

  useEffect(() => {
    void bootstrap();
  }, [bootstrap]);

  const refreshConnectedOAuth = useCallback(async () => {
    try {
      const res = await convergeClient.listConnectedOAuth({});
      setOauthAccounts(res.accounts);
      setAvailableOAuthConnectors(res.availableConnectors);
      setOauthRegion(res.dataRegion || identity?.cellRegion || '');
    } catch (err) {
      if (
        err instanceof ConnectError &&
        (err.code === Code.FailedPrecondition || err.code === Code.Unimplemented || err.code === Code.NotFound)
      ) {
        return;
      }
      reportError(err);
    }
  }, [identity?.cellRegion, reportError]);

  useEffect(() => {
    if (navTab === 'ops') {
      void refreshConnectedOAuth();
    }
  }, [navTab, refreshConnectedOAuth]);

  const handleConnectOAuth = useCallback(
    async (connector: string) => {
      setLoading(true);
      setErrorBanner('');
      setOauthErrorMessage('');
      setOauthStatusMessage('');
      try {
        const res = await convergeClient.startOAuthConnect({ connector, returnPath: '/ui/' });
        if (!res.authorizationUrl || !isSafeHttpUrl(res.authorizationUrl)) {
          setOauthErrorMessage('Received unsafe OAuth authorization URL from server.');
          return;
        }
        window.location.assign(res.authorizationUrl);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleRevokeOAuth = useCallback(
    async (connector: string) => {
      setLoading(true);
      setErrorBanner('');
      try {
        await convergeClient.revokeConnectedOAuth({ connector });
        const [oauthRes, idRes] = await Promise.all([
          convergeClient.listConnectedOAuth({}),
          convergeClient.getCallerIdentity({}),
        ]);
        setOauthAccounts(oauthRes.accounts);
        setAvailableOAuthConnectors(oauthRes.availableConnectors);
        setOauthRegion(oauthRes.dataRegion || idRes.identity?.cellRegion || '');
        if (idRes.identity) {
          setIdentity(idRes.identity);
        }
        setOauthStatusMessage(`Revoked delegated OAuth connection for ${connector}.`);
        setOauthErrorMessage('');
        setLiveStatus(`Revoked delegated OAuth connection for ${connector}.`);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const refreshRuns = useCallback(
    async (f: RunFilterState) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const [sumRes, runsRes] = await Promise.all([
          convergeClient.getFactorySummary({}),
          convergeClient.listRuns({
            states: f.state ? [f.state] : [],
            team: f.team.trim(),
            repoPath: f.repoPath.trim(),
            dataRegion: f.dataRegion.trim(),
            pageSize: 50,
          }),
        ]);
        setSummary(sumRes.summary);
        setRuns(runsRes.runs);
        setLiveStatus(`Loaded ${runsRes.runs.length} workflow runs.`);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const selectRun = useCallback(
    async (workflowId: string) => {
      setLoading(true);
      setErrorBanner('');
      setArtifactError('');
      setSelectedArtifact(undefined);
      setSelectedDiff(undefined);
      streamAbortRef.current?.abort();
      setStreaming(false);
      try {
        const res = await convergeClient.getRunDetail({ workflowId });
        setSelectedDetail(res.detail);
        setStreamEvents(res.detail?.recentEvents ?? []);
        setLiveStatus(`Opened workbench for ${workflowId}.`);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const loadDiff = useCallback(
    async (workflowId: string) => {
      setErrorBanner('');
      try {
        const res = await convergeClient.getRunDiff({ workflowId, maxBytes: 131072 });
        setSelectedDiff(res.diff);
      } catch (err) {
        reportError(err);
      }
    },
    [reportError],
  );

  const loadArtifact = useCallback(async (workflowId: string, artifactId: string) => {
    setArtifactError('');
    setSelectedArtifact(undefined);
    try {
      const res = await convergeClient.getRunArtifact({ workflowId, artifactId });
      const art = res.artifact;
      if (!art || (art.contentType !== 'image/png' && art.contentType !== 'image/webp')) {
        setArtifactError(
          `Blocked non-raster artifact content type "${art?.contentType || 'unknown'}": only image/png and image/webp are allowed.`,
        );
        return;
      }
      setSelectedArtifact(art);
      setLiveStatus(`Loaded artifact ${art.name || artifactId}.`);
    } catch (err) {
      setArtifactError(parseStudioError(err).message);
    }
  }, []);

  const startStream = useCallback(
    async (workflowId: string, afterSeq: bigint) => {
      streamAbortRef.current?.abort();
      const ctrl = new AbortController();
      streamAbortRef.current = ctrl;
      setStreaming(true);
      try {
        for await (const msg of convergeClient.watchRunEvents(
          { workflowId, afterSeq },
          { signal: ctrl.signal },
        )) {
          if (msg.event) {
            const ev = msg.event;
            setStreamEvents((prev) =>
              prev.some((p) => p.seq === ev.seq) ? prev : [...prev, ev],
            );
          }
        }
      } catch (err) {
        if (!ctrl.signal.aborted) {
          reportError(err);
        }
      } finally {
        if (streamAbortRef.current === ctrl) {
          setStreaming(false);
        }
      }
    },
    [reportError],
  );

  const handleAbortTask = useCallback(
    async (workflowId: string, reason: string) => {
      setLoading(true);
      setErrorBanner('');
      try {
        await convergeClient.abortTask({ workflowId, reason });
        setLiveStatus(`Signaled abort for ${workflowId}.`);
        await refreshRuns(filters);
        await selectRun(workflowId);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [filters, refreshRuns, reportError, selectRun],
  );

  const handleRunControlTask = useCallback(
    async (input: {
      workflowId: string;
      missionId: string;
      action: 'pause' | 'resume';
      reason: string;
      instructions?: string;
      preserveCheckpoint?: boolean;
      keepWip?: boolean;
    }) => {
      setLoading(true);
      setErrorBanner('');
      try {
        await convergeClient.controlTask({
          workflowId: input.workflowId,
          missionId: input.missionId,
          action: input.action,
          reason: input.reason,
          instructions: input.instructions ?? '',
          preserveCheckpoint: Boolean(input.preserveCheckpoint),
          keepWip: Boolean(input.keepWip),
        });
        setLiveStatus(`Signaled ${input.action} for ${input.workflowId}.`);
        await refreshRuns(filters);
        await selectRun(input.workflowId);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [filters, refreshRuns, reportError, selectRun],
  );

  const handleRunSteerTask = useCallback(
    async (input: {
      workflowId: string;
      missionId: string;
      instructions: string;
      preemptCurrent: boolean;
      forkFromCell?: string;
    }) => {
      setLoading(true);
      setErrorBanner('');
      try {
        await convergeClient.steerTask({
          missionId: input.missionId,
          workflowId: input.workflowId,
          instructions: input.instructions,
          preemptCurrent: input.preemptCurrent,
          preserveCheckpoint: false,
          forkFromCell: input.forkFromCell ?? '',
        });
        setLiveStatus(
          input.forkFromCell
            ? `Queued fork-and-steer from cell ${input.forkFromCell.slice(0, 8)} for ${input.workflowId}.`
            : input.preemptCurrent
              ? `Sent interrupt steer to ${input.workflowId}.`
              : `Queued steering instructions for ${input.workflowId}.`,
        );
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleRedactContent = useCallback(
    async (targetId: string, reason: string) => {
      setLoading(true);
      setErrorBanner('');
      try {
        await convergeClient.redactMissionContent({ targetId, reason });
        setLiveStatus(`Redacted Class A operational content for ${targetId}.`);
        await refreshRuns(filters);
        await selectRun(targetId);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [filters, refreshRuns, reportError, selectRun],
  );

  const handleSetControlFlags = useCallback(
    async (paused: boolean, autoMergePaused: boolean, reason: string) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.setControlFlags({ paused, autoMergePaused, reason });
        setSummary((prev) => (prev ? Object.assign(prev.clone(), { controlFlags: res.flags }) : prev));
        setLiveStatus('Updated global control flags.');
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleResetCanary = useCallback(
    async (reason: string) => {
      setLoading(true);
      setErrorBanner('');
      try {
        await convergeClient.resetCanaryCircuit({ reason });
        setSummary((prev) => (prev ? Object.assign(prev.clone(), { canaryCircuitOpen: false }) : prev));
        setLiveStatus('Canary circuit breaker reset.');
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleVerifyAudit = useCallback(
    async (date: string, maxRecords: number) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.verifyAuditChain({ date, maxRecords });
        setAuditResult(res);
        setLiveStatus(
          res.valid
            ? `Verified WORM audit chain (${res.recordsChecked} records).`
            : `Audit chain verification failed: ${res.firstError}`,
        );
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleExplainAuthz = useCallback(
    async (input: ExplainInput) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.explainAuthz(input);
        setExplainResult(res);
        setLiveStatus(`Policy explain returned ${res.allowed ? 'ALLOWED' : 'DENIED'}.`);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleSubmitWorkOrder = useCallback(
    async (input: SubmitWorkOrderInput) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.submitWorkOrder({
          spec: {
            case: 'task',
            value: new RepoTaskSpec({
              repoPath: input.repoPath,
              effectiveTier: input.tier,
              codemodOnly: input.codemodOnly,
              command: input.command,
              order: new WorkOrder({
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
        setLastSubmittedWorkflowId(res.workflowId);
        setLiveStatus(`Submitted workflow ${res.workflowId}.`);
        await refreshRuns(filters);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [filters, refreshRuns, reportError],
  );

  const handleSearchCatalog = useCallback(
    async (query: string) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const [catRes, leaseRes] = await Promise.all([
          convergeClient.listCatalogRepos({ query }),
          convergeClient.listLeases({}),
        ]);
        setRepos(catRes.repos);
        setLeases(leaseRes.leases);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const refreshMissions = useCallback(async () => {
    setLoading(true);
    setErrorBanner('');
    try {
      const [mRes, tRes] = await Promise.all([
        convergeClient.listMissions({ pageSize: 50 }),
        convergeClient.listTemplates({}),
      ]);
      setMissions(mRes.missions);
      setTemplates(tRes.templates);
      setLiveStatus(`Loaded ${mRes.missions.length} missions.`);
    } catch (err) {
      reportError(err);
    } finally {
      setLoading(false);
    }
  }, [reportError]);

  const selectMission = useCallback(
    async (missionId: string) => {
      setLoading(true);
      setErrorBanner('');
      setMissionPreview(undefined);
      setMissionMergeResult(undefined);
      missionStreamAbortRef.current?.abort();
      setMissionStreaming(false);
      try {
        const res = await convergeClient.getMissionDetail({ missionId });
        setSelectedMission(res.detail);
        setLiveStatus(`Opened mission ${missionId}.`);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const watchMission = useCallback(
    async (missionId: string, afterSeq: bigint) => {
      missionStreamAbortRef.current?.abort();
      const ctrl = new AbortController();
      missionStreamAbortRef.current = ctrl;
      setMissionStreaming(true);
      try {
        for await (const frame of convergeClient.watchMission(
          { missionId, afterSeq },
          { signal: ctrl.signal },
        )) {
          setSelectedMission((prev) => {
            if (!prev || prev.summary?.missionId !== missionId) {
              return prev;
            }
            const next = prev.clone();
            if (frame.summary) {
              next.summary = frame.summary;
            }
            if (frame.message) {
              const incoming = frame.message;
              if (!next.messages.some((m) => m.seq === incoming.seq)) {
                next.messages = [...next.messages, incoming];
              }
            }
            return next;
          });
        }
      } catch (err) {
        if (!ctrl.signal.aborted) {
          reportError(err);
        }
      } finally {
        if (missionStreamAbortRef.current === ctrl) {
          setMissionStreaming(false);
        }
      }
    },
    [reportError],
  );

  const handleCreateMission = useCallback(
    async (input: CreateMissionInput) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.createMission({
          title: input.title,
          lane: input.lane,
          tier: input.tier,
          priority: input.priority,
          team: input.team,
          tenantId: input.tenantId,
          dataRegion: input.dataRegion,
          targetRepos: input.targetRepos,
          initialPrompt: input.initialPrompt,
          templateId: input.templateId,
        });
        if (res.detail) {
          setSelectedMission(res.detail);
          setMissionPreview(undefined);
          setMissionMergeResult(undefined);
          const created = res.detail.summary;
          if (created) {
            setMissions((prev) => [created, ...prev.filter((m) => m.missionId !== created.missionId)]);
            setLiveStatus(`Created mission ${created.title}.`);
          }
        }
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleSaveTemplate = useCallback(
    async (input: SaveTemplateInput) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.saveTemplate({
          template: new MissionTemplate({
            name: input.name,
            description: input.description,
            lane: input.lane,
            defaultTier: input.defaultTier,
            targetRepos: input.targetRepos,
            promptTemplate: input.promptTemplate,
          }),
        });
        if (res.template) {
          const saved = res.template;
          setTemplates((prev) => [...prev.filter((t) => t.id !== saved.id), saved]);
          setLiveStatus(`Saved mission template ${saved.name}.`);
        }
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleSendMissionChat = useCallback(
    async (missionId: string, bodyMarkdown: string) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.sendMissionChat({ missionId, bodyMarkdown });
        setSelectedMission((prev) => {
          if (!prev || prev.summary?.missionId !== missionId) return prev;
          const next = prev.clone();
          if (res.summary) next.summary = res.summary;
          for (const msg of [res.message, res.plannerReply]) {
            if (msg && !next.messages.some((m) => m.seq === msg.seq)) {
              next.messages = [...next.messages, msg];
            }
          }
          if (res.specVersion) {
            const sv = res.specVersion;
            next.specVersions = [
              ...next.specVersions.filter((s) => s.version !== sv.version),
              sv,
            ];
          }
          return next;
        });
        setLiveStatus('Planner response received.');
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleAnswerClarification = useCallback(
    async (missionId: string, questionId: string, selectedOptionId: string, freeTextAnswer: string) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.answerClarification({
          missionId,
          questionId,
          selectedOptionId,
          freeTextAnswer,
        });
        if (res.detail) {
          setSelectedMission(res.detail);
        }
        setLiveStatus(`Submitted answer for clarification ${questionId}.`);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleAttachMissionSource = useCallback(
    async (missionId: string, input: AttachSourceInput) => {
      if (input.classification === 'tier_3_raw_phi') {
        setErrorBanner('tier_3_raw_phi sources are strictly prohibited by Converge air-gapped ingest policy.');
        return;
      }
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.attachMissionSource({
          missionId,
          kind: input.kind,
          url: input.url,
          title: input.title,
          content: input.content,
          contentType: input.content ? 'text/plain' : '',
        });
        if (res.source) {
          const attached = res.source;
          setSelectedMission((prev) => {
            if (!prev || prev.summary?.missionId !== missionId) return prev;
            const next = prev.clone();
            next.sources = [...next.sources.filter((s) => s.id !== attached.id), attached];
            return next;
          });
          setLiveStatus(`Attached context source ${attached.title}.`);
        }
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleMarkMissionReady = useCallback(
    async (missionId: string) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.markMissionReady({ missionId });
        setSelectedMission((prev) => {
          if (!prev || prev.summary?.missionId !== missionId) return prev;
          const next = prev.clone();
          if (res.summary) next.summary = res.summary;
          if (res.frozenSpec) {
            const fs = res.frozenSpec;
            next.specVersions = [...next.specVersions.filter((s) => s.version !== fs.version), fs];
          }
          return next;
        });
        setLiveStatus('Specification frozen and submitted for plan approval.');
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleApprovePlan = useCallback(
    async (missionId: string, expectedSpecSha256: string, comment: string) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.approvePlan({ missionId, expectedSpecSha256, comment });
        setSelectedMission((prev) => {
          if (!prev || prev.summary?.missionId !== missionId) return prev;
          const next = prev.clone();
          if (res.summary) next.summary = res.summary;
          return next;
        });
        setLiveStatus(`Approved plan and started workflow ${res.workflowId || missionId}.`);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleRevisePlan = useCallback(
    async (missionId: string, feedback: string) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.revisePlan({ missionId, feedback });
        setSelectedMission((prev) => {
          if (!prev || prev.summary?.missionId !== missionId) return prev;
          const next = prev.clone();
          if (res.summary) next.summary = res.summary;
          if (res.specVersion) {
            const sv = res.specVersion;
            next.specVersions = [...next.specVersions.filter((s) => s.version !== sv.version), sv];
          }
          return next;
        });
        setLiveStatus('Specification unfrozen for revision.');
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handlePreviewWorkOrder = useCallback(
    async (missionId: string) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.previewWorkOrder({ missionId });
        setMissionPreview(res);
        setLiveStatus(`Flight check completed for spec ${res.specSha256.slice(0, 12)}.`);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleCreateReviewThread = useCallback(
    async (missionId: string, input: CreateReviewThreadInput) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.createReviewThread({
          missionId,
          workflowId: input.workflowId,
          anchorKind: input.anchorKind,
          anchorRef: input.anchorRef,
          body: input.body,
        });
        if (res.thread) {
          const th = res.thread;
          setSelectedMission((prev) => {
            if (!prev || prev.summary?.missionId !== missionId) return prev;
            const next = prev.clone();
            next.reviewThreads = [...next.reviewThreads, th];
            return next;
          });
          setLiveStatus('Added anchored review thread.');
        }
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleSteerTask = useCallback(
    async (missionId: string, input: SteerTaskInput) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.steerTask({
          missionId,
          workflowId: input.workflowId,
          expectedHeadSha: input.expectedHeadSha,
          instructions: input.instructions,
        });
        setLiveStatus(`Sent steer instructions to workflow ${res.workflowId}.`);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleControlRollout = useCallback(
    async (missionId: string, workflowId: string, action: string, reason: string) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.controlRollout({ missionId, workflowId, action, reason });
        if (res.summary) {
          const updated = res.summary;
          setSelectedMission((prev) => {
            if (!prev || prev.summary?.missionId !== missionId) return prev;
            const next = prev.clone();
            next.summary = updated;
            return next;
          });
          setMissions((prev) => prev.map((m) => (m.missionId === updated.missionId ? updated : m)));
        }
        setLiveStatus(`Rollout action "${action}" applied.`);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleApproveAndMerge = useCallback(
    async (missionId: string, workflowId: string, repoPath: string, expectedHeadSha: string) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.approveAndMerge({
          missionId,
          workflowId,
          repoPath,
          expectedHeadSha,
        });
        setMissionMergeResult(res);
        if (res.summary) {
          const updated = res.summary;
          setSelectedMission((prev) => {
            if (!prev || prev.summary?.missionId !== missionId) return prev;
            const next = prev.clone();
            next.summary = updated;
            return next;
          });
          setMissions((prev) => prev.map((m) => (m.missionId === updated.missionId ? updated : m)));
        }
        setLiveStatus(
          res.merged
            ? 'Mission approved and merged.'
            : 'Manual forge merge required for protected repository.',
        );
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const loadDesignSpec = useCallback(async (workflowId: string, artifactId: string) => {
    setArtifactError('');
    try {
      const res = await convergeClient.getRunArtifact({ workflowId, artifactId });
      const art = res.artifact;
      if (!art || (art.contentType !== 'image/png' && art.contentType !== 'image/webp')) {
        setArtifactError(
          `Blocked non-raster artifact content type "${art?.contentType || 'unknown'}": only image/png and image/webp are allowed.`,
        );
        return;
      }
      setDesignSpecArtifact(art);
      setLiveStatus(`Loaded design spec ${art.name || artifactId}.`);
    } catch (err) {
      setArtifactError(parseStudioError(err).message);
    }
  }, []);

  const handleProposeRule = useCallback(
    async (input: SaveRuleInput) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.proposeFactoryRule(input);
        setRuleResult(res);
        setLiveStatus(`Proposed governance rule ${res.rulePath}.`);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleEscalateRun = useCallback(
    async (input: EscalateRunInput) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.escalateRun(input);
        setEscalateResult(res);
        setLiveStatus(`Escalated run to ${res.appliedRung?.id || 'next'} (${res.newWorkflowId}).`);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleCommentOnChange = useCallback(
    async (input: CommentOnChangeInput) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.commentOnChange(input);
        setLiveStatus(res.message || 'Review comment saved.');
        return res;
      } catch (err) {
        reportError(err);
        return undefined;
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleRunApproveAndMerge = useCallback(
    async (input: {
      missionId: string;
      workflowId: string;
      repoPath: string;
      changeId: string;
      expectedHeadSha: string;
      comment: string;
    }) => {
      setLoading(true);
      setErrorBanner('');
      try {
        const res = await convergeClient.approveAndMerge(input);
        setRunMergeResult(res);
        if (res.merged) {
          setSelectedDetail((prev) => {
            if (!prev || prev.summary?.workflowId !== input.workflowId) return prev;
            const next = prev.clone();
            if (next.summary) {
              next.summary.state = 'MERGED';
            }
            return next;
          });
          setRuns((prev) =>
            prev.map((r) => {
              if (r.workflowId !== input.workflowId) return r;
              const next = r.clone();
              next.state = 'MERGED';
              return next;
            }),
          );
        }
        setLiveStatus(
          res.merged ? 'Run approved and merged.' : 'Manual forge merge required.',
        );
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const handleAnnotateScreenshot = useCallback(
    async (input: AnnotateScreenshotInput) => {
      setLoading(true);
      setErrorBanner('');
      try {
        if (input.missionId) {
          await convergeClient.createReviewThread({
            missionId: input.missionId,
            workflowId: input.workflowId,
            anchorKind: 'screenshot',
            anchorRef: input.anchorRef,
            body: input.body,
          });
        }
        if (input.alsoSteer && input.missionId) {
          await convergeClient.steerTask({
            missionId: input.missionId,
            workflowId: input.workflowId,
            expectedHeadSha: input.expectedHeadSha,
            instructions: `${input.anchorRef}: ${input.body}`,
          });
        }
        setLiveStatus(`Annotated screenshot at ${input.anchorRef}.`);
      } catch (err) {
        reportError(err);
      } finally {
        setLoading(false);
      }
    },
    [reportError],
  );

  const flags = summary?.controlFlags;
  const identityLabel = identity ? `${identity.email || identity.id || 'anonymous'} (${identity.globalRoles[0] || 'scoped'})` : 'Unauthenticated';
  const regionLabel = identity?.cellRegion || 'single-cell';
  const refreshUrl = identity?.sessionRefreshUrl ?? '';
  const oauthCount = oauthAccounts.length > 0 ? oauthAccounts.length : (identity?.connectedOauthConnectors?.length ?? 0);
  const showWorkbench = (navTab === 'inbox' || navTab === 'floor') && Boolean(selectedDetail);

  return (
    <div className="studio-shell">
      <a href="#main-content" className="skip-link visually-hidden">
        Skip to main content
      </a>

      <header className="studio-header">
        <div className="brand-row">
          <Shield size={22} aria-hidden="true" />
          <p className="brand-title">Converge Studio</p>
        </div>

        <div className="header-pills">
          <CellSwitcher
            currentRegion={regionLabel}
            currentDisplayName={identity?.cellDisplayName}
            cells={identity?.availableCells ?? []}
          />
          <span className="pill" data-tone={flags?.paused ? 'danger' : 'ok'}>
            Factory: {flags?.paused ? 'Paused' : 'Active'}
          </span>
          <span className="pill" data-tone={flags?.autoMergePaused ? 'warn' : 'ok'}>
            Auto-Merge: {flags?.autoMergePaused ? 'Paused' : 'Enabled'}
          </span>
          <span className="pill" data-tone={summary?.canaryCircuitOpen ? 'danger' : 'ok'}>
            Canary: {summary?.canaryCircuitOpen ? 'Tripped' : 'Healthy'}
          </span>
          <span className="pill">Leases: {leases.length}</span>
          <span id="oauth-pill" className="pill">
            OAuth: {oauthCount}
          </span>
          <span id="identity-pill" className="pill">
            {identityLabel}
          </span>
          {isSafeHttpUrl(refreshUrl) ? (
            <a id="refresh-roles-link" href={refreshUrl} className="btn">
              <RefreshCw size={14} aria-hidden="true" /> Refresh roles
            </a>
          ) : null}
        </div>
      </header>

      <nav aria-label="Primary" className="studio-nav">
        {(
          [
            ['missions', `Missions (${missions.length})`],
            ['inbox', `Action Inbox (${inbox.length})`],
            ['floor', 'Live Floor'],
            ['catalog', 'Catalog & Leases'],
            ['ops', 'Operations & Audit'],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            className="nav-btn"
            aria-current={navTab === id ? 'page' : undefined}
            onClick={() => setNavTab(id)}
          >
            {label}
          </button>
        ))}
      </nav>

      <div role="status" aria-live="polite" className="visually-hidden">
        {liveStatus}
      </div>

      <main id="main-content" tabIndex={-1} className="studio-main">
        {errorBanner ? (
          <div role="alert" className="alert-banner">
            <AlertTriangle size={18} aria-hidden="true" />
            <span>{errorBanner}</span>
          </div>
        ) : null}

        {navTab === 'missions' ? (
          <div className={selectedMission ? 'split-workbench has-selection' : 'split-workbench'}>
            <MissionsView
              missions={missions}
              templates={templates}
              capabilities={identity?.capabilities}
              defaultRegion={regionLabel}
              loading={loading}
              onRefresh={() => void refreshMissions()}
              onSelectMission={(id) => void selectMission(id)}
              onCreateMission={handleCreateMission}
              onSaveTemplate={handleSaveTemplate}
            />
            {selectedMission ? (
              <MissionWorkspace
                detail={selectedMission}
                preview={missionPreview}
                mergeResult={missionMergeResult}
                ruleResult={ruleResult}
                streaming={missionStreaming}
                capabilities={identity?.capabilities}
                loading={loading}
                onClose={() => {
                  missionStreamAbortRef.current?.abort();
                  setSelectedMission(undefined);
                }}
                onWatchMission={(id, afterSeq) => void watchMission(id, afterSeq)}
                onSendChat={handleSendMissionChat}
                onAnswerClarification={handleAnswerClarification}
                onAttachSource={handleAttachMissionSource}
                onMarkReady={handleMarkMissionReady}
                onApprovePlan={handleApprovePlan}
                onRevisePlan={handleRevisePlan}
                onPreviewWorkOrder={handlePreviewWorkOrder}
                onCreateReviewThread={handleCreateReviewThread}
                onSteerTask={handleSteerTask}
                onControlRollout={handleControlRollout}
                onApproveAndMerge={handleApproveAndMerge}
                onProposeRule={handleProposeRule}
              />
            ) : null}
          </div>
        ) : null}

        {navTab === 'inbox' ? (
          <div className={showWorkbench ? 'split-workbench has-selection' : 'split-workbench'}>
            <ActionInboxView
              items={inbox}
              loading={loading}
              onSelectRun={(wfId) => void selectRun(wfId)}
              onRefresh={() => void bootstrap()}
            />
            {showWorkbench ? (
              <RunWorkbench
                detail={selectedDetail}
                diff={selectedDiff}
                artifact={selectedArtifact}
                designSpecArtifact={designSpecArtifact}
                artifactError={artifactError}
                events={streamEvents}
                streaming={streaming}
                auditResult={auditResult}
                ruleResult={ruleResult}
                escalateResult={escalateResult}
                mergeResult={runMergeResult}
                capabilities={identity?.capabilities}
                loading={loading}
                onClose={() => {
                  streamAbortRef.current?.abort();
                  setSelectedDetail(undefined);
                  setDesignSpecArtifact(undefined);
                  setRunMergeResult(undefined);
                }}
                onLoadDiff={(wfId) => void loadDiff(wfId)}
                onLoadArtifact={(wfId, artId) => void loadArtifact(wfId, artId)}
                onLoadDesignSpec={(wfId, artId) => void loadDesignSpec(wfId, artId)}
                onStartStream={(wfId, afterSeq) => void startStream(wfId, afterSeq)}
                onVerifyAudit={() => void handleVerifyAudit('', 100)}
                onAbortTask={handleAbortTask}
                onRedactContent={handleRedactContent}
                onProposeRule={handleProposeRule}
                onEscalateRun={handleEscalateRun}
                onAnnotateScreenshot={handleAnnotateScreenshot}
                onCommentOnChange={handleCommentOnChange}
                onApproveAndMerge={handleRunApproveAndMerge}
                onControlTask={handleRunControlTask}
                onSteerTask={handleRunSteerTask}
                onPromoteCell={async (input) => {
                  setLoading(true);
                  setErrorBanner('');
                  try {
                    await convergeClient.promoteCell({
                      workflowId: input.workflowId,
                      missionId: input.missionId,
                      cellId: input.cellId,
                      expectedHeadSha: input.expectedHeadSha,
                    });
                    setLiveStatus(`Promoted cell ${input.cellId.slice(0, 8)} for ${input.workflowId}.`);
                  } catch (err) {
                    reportError(err);
                  } finally {
                    setLoading(false);
                  }
                }}
              />
            ) : null}
          </div>
        ) : null}

        {navTab === 'floor' ? (
          <div className={showWorkbench ? 'split-workbench has-selection' : 'split-workbench'}>
            <LiveFloorView
              summary={summary}
              runs={runs}
              selectedWorkflowId={selectedDetail?.summary?.workflowId ?? ''}
              filters={filters}
              loading={loading}
              onFiltersChange={setFilters}
              onApplyFilters={() => void refreshRuns(filters)}
              onSelectRun={(wfId) => void selectRun(wfId)}
            />
            {showWorkbench ? (
              <RunWorkbench
                detail={selectedDetail}
                diff={selectedDiff}
                artifact={selectedArtifact}
                designSpecArtifact={designSpecArtifact}
                artifactError={artifactError}
                events={streamEvents}
                streaming={streaming}
                auditResult={auditResult}
                ruleResult={ruleResult}
                escalateResult={escalateResult}
                mergeResult={runMergeResult}
                capabilities={identity?.capabilities}
                loading={loading}
                onClose={() => {
                  streamAbortRef.current?.abort();
                  setSelectedDetail(undefined);
                  setDesignSpecArtifact(undefined);
                  setRunMergeResult(undefined);
                }}
                onLoadDiff={(wfId) => void loadDiff(wfId)}
                onLoadArtifact={(wfId, artId) => void loadArtifact(wfId, artId)}
                onLoadDesignSpec={(wfId, artId) => void loadDesignSpec(wfId, artId)}
                onStartStream={(wfId, afterSeq) => void startStream(wfId, afterSeq)}
                onVerifyAudit={() => void handleVerifyAudit('', 100)}
                onAbortTask={handleAbortTask}
                onRedactContent={handleRedactContent}
                onProposeRule={handleProposeRule}
                onEscalateRun={handleEscalateRun}
                onAnnotateScreenshot={handleAnnotateScreenshot}
                onCommentOnChange={handleCommentOnChange}
                onApproveAndMerge={handleRunApproveAndMerge}
                onControlTask={handleRunControlTask}
                onSteerTask={handleRunSteerTask}
                onPromoteCell={async (input) => {
                  setLoading(true);
                  setErrorBanner('');
                  try {
                    await convergeClient.promoteCell({
                      workflowId: input.workflowId,
                      missionId: input.missionId,
                      cellId: input.cellId,
                      expectedHeadSha: input.expectedHeadSha,
                    });
                    setLiveStatus(`Promoted cell ${input.cellId.slice(0, 8)} for ${input.workflowId}.`);
                  } catch (err) {
                    reportError(err);
                  } finally {
                    setLoading(false);
                  }
                }}
              />
            ) : null}
          </div>
        ) : null}

        {navTab === 'catalog' ? (
          <CatalogLeasesView
            repos={repos}
            leases={leases}
            loading={loading}
            onSearchCatalog={(q) => void handleSearchCatalog(q)}
          />
        ) : null}

        {navTab === 'ops' ? (
          <OperationsAuditView
            paused={Boolean(flags?.paused)}
            autoMergePaused={Boolean(flags?.autoMergePaused)}
            canaryCircuitOpen={Boolean(summary?.canaryCircuitOpen)}
            capabilities={identity?.capabilities}
            auditResult={auditResult}
            explainResult={explainResult}
            oauthAccounts={oauthAccounts}
            availableOAuthConnectors={availableOAuthConnectors}
            oauthRegion={oauthRegion || regionLabel}
            oauthStatusMessage={oauthStatusMessage}
            oauthErrorMessage={oauthErrorMessage}
            lastSubmittedWorkflowId={lastSubmittedWorkflowId}
            loading={loading}
            onSetControlFlags={handleSetControlFlags}
            onResetCanary={handleResetCanary}
            onVerifyAudit={handleVerifyAudit}
            onExplainAuthz={handleExplainAuthz}
            onSubmitWorkOrder={handleSubmitWorkOrder}
            onRefreshOAuth={refreshConnectedOAuth}
            onConnectOAuth={handleConnectOAuth}
            onRevokeOAuth={handleRevokeOAuth}
          />
        ) : null}
      </main>
    </div>
  );
}
