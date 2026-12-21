import React, { useEffect, useRef, useState } from 'react';
import { Platform, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import { useRouter } from 'expo-router';
import { openAuthUrl } from '@/src/utils/open-auth-url';
import {
  formatTimestamp,
  generateWorkOrderRunId,
  useCallerIdentity,
  useConnectedOAuth,
  useControlFlags,
  useExplainAuthz,
  useFactorySummary,
  useResetCanaryCircuit,
  useRevokeConnectedOAuth,
  useSetControlFlags,
  useStartOAuthConnect,
  useSubmitWorkOrder,
  useVerifyAuditChain,
} from '@/src/api/queries';
import { SlideToConfirm } from '@/src/components/SlideToConfirm';
import { AutonomyTier, Priority } from '@/src/gen/converge/v1/converge_pb';
import { useTheme } from '@/src/theme/tokens';

const TIERS = [
  { value: AutonomyTier.AUTONOMY_TIER_0_AUTOMATED, label: 'Tier 0' },
  { value: AutonomyTier.AUTONOMY_TIER_1_SCOPED, label: 'Tier 1' },
  { value: AutonomyTier.AUTONOMY_TIER_2_MULTI_REPO, label: 'Tier 2' },
  { value: AutonomyTier.AUTONOMY_TIER_3_HIGH_ASSURANCE, label: 'Tier 3' },
] as const;

const PRIORITIES = [
  { value: Priority.P0_SECURITY, label: 'P0 Security' },
  { value: Priority.P1_FLEET, label: 'P1 Fleet' },
  { value: Priority.P2_PRODUCT, label: 'P2 Product' },
] as const;

function oauthStatusMeta(raw: string): { status: string; label: string; tone: 'ok' | 'warn' | 'err' } {
  switch (raw) {
    case 'connected':
      return { status: 'connected', label: 'Connected', tone: 'ok' };
    case 'refreshable':
      return { status: 'refreshable', label: 'Connected (auto-refresh)', tone: 'ok' };
    case 'expiring_soon':
      return { status: 'expiring_soon', label: 'Expiring soon', tone: 'warn' };
    case 'needs_reconnect':
      return { status: 'needs_reconnect', label: 'Needs reconnect', tone: 'err' };
    default:
      return { status: 'not_connected', label: 'Not connected', tone: 'warn' };
  }
}

function isSafeHttpUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export default function OpsScreen() {
  const theme = useTheme();
  const router = useRouter();
  const { data: identity } = useCallerIdentity();
  const { data: flags } = useControlFlags();
  const { data: summary } = useFactorySummary();
  const {
    data: oauthData,
    isLoading: oauthLoading,
    isError: oauthError,
    error: oauthErr,
    refetch: refetchOAuth,
  } = useConnectedOAuth();

  const setFlags = useSetControlFlags();
  const resetCanary = useResetCanaryCircuit();
  const verifyAudit = useVerifyAuditChain();
  const explainAuthz = useExplainAuthz();
  const startOAuthConnect = useStartOAuthConnect();
  const revokeOAuth = useRevokeConnectedOAuth();
  const submitWorkOrder = useSubmitWorkOrder();

  const [oauthStatusMessage, setOauthStatusMessage] = useState('');
  const [oauthErrorMessage, setOauthErrorMessage] = useState('');

  useEffect(() => {
    if (Platform.OS !== 'web' || typeof window === 'undefined') {
      return;
    }
    const params = new URLSearchParams(window.location.search);
    const connected = params.get('oauth_connected');
    const oauthErrParam = params.get('oauth_error');
    if (connected) {
      setOauthStatusMessage(`Connected delegated OAuth account for ${connected}.`);
      setOauthErrorMessage('');
    } else if (oauthErrParam) {
      setOauthErrorMessage(`Delegated OAuth connection failed: ${oauthErrParam}.`);
      setOauthStatusMessage('');
    }
    if (connected || oauthErrParam) {
      params.delete('oauth_connected');
      params.delete('oauth_error');
      const nextSearch = params.toString();
      const nextURL = `${window.location.pathname}${nextSearch ? `?${nextSearch}` : ''}${window.location.hash}`;
      window.history.replaceState(null, '', nextURL);
    }
  }, []);

  const [auditDate, setAuditDate] = useState(new Date().toISOString().slice(0, 10));
  const [auditMax, setAuditMax] = useState('100');
  const [auditResult, setAuditResult] = useState<string | null>(null);

  const [expAction, setExpAction] = useState('flags:write');
  const [expResource, setExpResource] = useState('');
  const [expTeam, setExpTeam] = useState('');
  const [expTenant, setExpTenant] = useState('');
  const [expRegion, setExpRegion] = useState('');
  const [expRepo, setExpRepo] = useState('');
  const [expResult, setExpResult] = useState<string | null>(null);

  const [woRepo, setWoRepo] = useState('');
  const [woTeam, setWoTeam] = useState('');
  const [woTenant, setWoTenant] = useState('');
  const [woRegion, setWoRegion] = useState('');
  const [woTier, setWoTier] = useState<AutonomyTier>(AutonomyTier.AUTONOMY_TIER_1_SCOPED);
  const [woPriority, setWoPriority] = useState<Priority>(Priority.P1_FLEET);
  const [woIntent, setWoIntent] = useState('');
  const [woSource, setWoSource] = useState('');
  const [woCommand, setWoCommand] = useState('');
  const [woCodemodOnly, setWoCodemodOnly] = useState(false);
  const [woAutoMerge, setWoAutoMerge] = useState(false);
  const [lastWorkflowId, setLastWorkflowId] = useState('');
  const [woError, setWoError] = useState('');
  const workOrderAttemptRef = useRef<{ payloadKey: string; runId: string }>({
    payloadKey: '',
    runId: generateWorkOrderRunId(),
  });

  const capabilities = identity?.capabilities;
  const canWriteFlags = Boolean(capabilities?.canWriteFlags);
  const canResetCanary = Boolean(capabilities?.canResetCanary);
  const canVerifyAudit = Boolean(capabilities?.canVerifyAudit);
  const canSubmit = Boolean(capabilities?.canSubmitTask);

  const flagsHint = capabilities?.elevationHints?.['flags:write'] ?? '';
  const canaryHint = capabilities?.elevationHints?.['canary:reset'] ?? '';
  const auditHint = capabilities?.elevationHints?.['audit:verify'] ?? '';
  const submitHint = capabilities?.elevationHints?.['task:submit'] ?? '';

  const canConnectOAuth = Boolean(capabilities?.interactiveWebSession || capabilities?.interactiveMobileSession);
  const oauthAccounts = oauthData?.accounts ?? [];
  const availableOAuthConnectors = oauthData?.availableConnectors ?? [];

  const handleConnectOAuth = async (connector: string) => {
    setOauthErrorMessage('');
    setOauthStatusMessage('');
    try {
      const res = await startOAuthConnect.mutateAsync({ connector, returnPath: '/ui/ops' });
      if (!res.authorizationUrl || !isSafeHttpUrl(res.authorizationUrl)) {
        setOauthErrorMessage('Received unsafe OAuth authorization URL from server.');
        return;
      }
      await openAuthUrl(res.authorizationUrl);
      if (Platform.OS !== 'web') {
        void refetchOAuth();
      }
    } catch (err) {
      setOauthErrorMessage(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <ScrollView contentContainerStyle={styles.container}>
      <Text accessibilityRole="header" style={[styles.heading, { color: theme.text }]}>
        Operations & Audit
      </Text>

      <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
        <Text style={[styles.sectionTitle, { color: theme.text }]}>Emergency Kill Switches</Text>
        <Text style={{ color: theme.textMuted, fontSize: 13 }}>
          Factory: {flags?.paused ? 'PAUSED' : 'ACTIVE'} · Auto-Merge:{' '}
          {flags?.autoMergePaused ? 'PAUSED' : 'ACTIVE'} · Canary Breaker:{' '}
          {summary?.canaryCircuitOpen ? 'OPEN' : 'CLOSED'}
        </Text>

        <SlideToConfirm
          label={flags?.paused ? 'Resume Factory' : 'Pause Factory'}
          confirmLabel={flags?.paused ? 'Resume' : 'Pause'}
          requireReason
          disabled={!canWriteFlags}
          danger={!flags?.paused}
          busy={setFlags.isPending}
          onConfirm={async (reason) => {
            await setFlags.mutateAsync({
              paused: !flags?.paused,
              autoMergePaused: Boolean(flags?.autoMergePaused),
              reason,
            });
          }}
        />
        {!canWriteFlags && flagsHint ? <Text style={[styles.meta, { color: theme.textMuted }]}>{flagsHint}</Text> : null}

        <SlideToConfirm
          label={flags?.autoMergePaused ? 'Resume Auto-Merge' : 'Pause Auto-Merge'}
          confirmLabel={flags?.autoMergePaused ? 'Resume' : 'Pause'}
          requireReason
          disabled={!canWriteFlags}
          danger={!flags?.autoMergePaused}
          busy={setFlags.isPending}
          onConfirm={async (reason) => {
            await setFlags.mutateAsync({
              paused: Boolean(flags?.paused),
              autoMergePaused: !flags?.autoMergePaused,
              reason,
            });
          }}
        />

        <SlideToConfirm
          label="Reset Canary Circuit"
          confirmLabel="Reset"
          requireReason
          disabled={!canResetCanary}
          danger
          busy={resetCanary.isPending}
          onConfirm={async (reason) => {
            await resetCanary.mutateAsync(reason);
          }}
        />
        {!canResetCanary && canaryHint ? <Text style={[styles.meta, { color: theme.textMuted }]}>{canaryHint}</Text> : null}
      </View>

      <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
        <Text style={[styles.sectionTitle, { color: theme.text }]}>Verify WORM Audit Chain</Text>
        <View style={styles.fieldRow}>
          <TextInput
            value={auditDate}
            onChangeText={setAuditDate}
            placeholder="YYYY-MM-DD"
            placeholderTextColor={theme.textMuted}
            accessibilityLabel="Audit date"
            style={[styles.inputInline, { borderColor: theme.border, color: theme.text }]}
          />
          <TextInput
            value={auditMax}
            onChangeText={setAuditMax}
            keyboardType="numeric"
            placeholder="Max records"
            placeholderTextColor={theme.textMuted}
            accessibilityLabel="Audit max records"
            style={[styles.inputSmall, { borderColor: theme.border, color: theme.text }]}
          />
        </View>
        <Pressable
          accessibilityRole="button"
          disabled={!canVerifyAudit || verifyAudit.isPending}
          onPress={async () => {
            const parsedMax = Number.parseInt(auditMax, 10);
            const res = await verifyAudit.mutateAsync({
              date: auditDate.trim(),
              maxRecords: Number.isFinite(parsedMax) && parsedMax > 0 ? parsedMax : 100,
            });
            setAuditResult(
              `${res.valid ? 'VALID' : 'INVALID'} · checked=${res.recordsChecked}${res.firstError ? ` · error=${res.firstError}` : ''}`,
            );
          }}
          style={[
            styles.btn,
            { backgroundColor: !canVerifyAudit ? theme.border : theme.primary },
          ]}
        >
          <Text style={{ color: theme.primaryText, fontWeight: '700' }}>
            {verifyAudit.isPending ? 'Verifying...' : 'Verify Audit Chain'}
          </Text>
        </Pressable>
        {!canVerifyAudit && auditHint ? <Text style={[styles.meta, { color: theme.textMuted }]}>{auditHint}</Text> : null}
        {auditResult ? <Text style={{ color: theme.text, fontSize: 13 }}>{auditResult}</Text> : null}
      </View>

      <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
        <Text style={[styles.sectionTitle, { color: theme.text }]}>Explain Authorization</Text>
        <TextInput
          value={expAction}
          onChangeText={setExpAction}
          placeholder="Action (e.g., flags:write)"
          placeholderTextColor={theme.textMuted}
          autoCapitalize="none"
          accessibilityLabel="Action to explain"
          style={[styles.input, { borderColor: theme.border, color: theme.text }]}
        />
        <View style={styles.fieldRow}>
          <TextInput
            value={expResource}
            onChangeText={setExpResource}
            placeholder="Resource ID (optional)"
            placeholderTextColor={theme.textMuted}
            autoCapitalize="none"
            accessibilityLabel="Explain resource ID"
            style={[styles.inputInline, { borderColor: theme.border, color: theme.text }]}
          />
          <TextInput
            value={expTeam}
            onChangeText={setExpTeam}
            placeholder="Team (optional)"
            placeholderTextColor={theme.textMuted}
            autoCapitalize="none"
            accessibilityLabel="Explain team"
            style={[styles.inputInline, { borderColor: theme.border, color: theme.text }]}
          />
        </View>
        <View style={styles.fieldRow}>
          <TextInput
            value={expTenant}
            onChangeText={setExpTenant}
            placeholder="Tenant ID (optional)"
            placeholderTextColor={theme.textMuted}
            autoCapitalize="none"
            accessibilityLabel="Explain tenant ID"
            style={[styles.inputInline, { borderColor: theme.border, color: theme.text }]}
          />
          <TextInput
            value={expRegion}
            onChangeText={setExpRegion}
            placeholder="Data Region (optional)"
            placeholderTextColor={theme.textMuted}
            autoCapitalize="none"
            accessibilityLabel="Explain data region"
            style={[styles.inputInline, { borderColor: theme.border, color: theme.text }]}
          />
        </View>
        <TextInput
          value={expRepo}
          onChangeText={setExpRepo}
          placeholder="Repository Path (optional)"
          placeholderTextColor={theme.textMuted}
          autoCapitalize="none"
          accessibilityLabel="Explain repository path"
          style={[styles.input, { borderColor: theme.border, color: theme.text }]}
        />
        <Pressable
          accessibilityRole="button"
          disabled={!expAction.trim() || explainAuthz.isPending}
          onPress={async () => {
            const res = await explainAuthz.mutateAsync({
              action: expAction.trim(),
              resourceId: expResource.trim(),
              team: expTeam.trim(),
              tenantId: expTenant.trim(),
              dataRegion: expRegion.trim(),
              repoPath: expRepo.trim(),
            });
            setExpResult(`${res.allowed ? 'ALLOWED' : 'DENIED'} (${res.code}) — ${res.reason}`);
          }}
          style={[styles.btn, { backgroundColor: theme.primary }]}
        >
          <Text style={{ color: theme.primaryText, fontWeight: '700' }}>Explain Policy</Text>
        </Pressable>
        {expResult ? <Text style={{ color: theme.text, fontSize: 13 }}>{expResult}</Text> : null}
      </View>

      <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
        <Text style={[styles.sectionTitle, { color: theme.text }]}>Submit Work Order</Text>
        <TextInput
          value={woRepo}
          onChangeText={setWoRepo}
          placeholder="Repository path"
          placeholderTextColor={theme.textMuted}
          autoCapitalize="none"
          accessibilityLabel="Work order repository path"
          style={[styles.input, { borderColor: theme.border, color: theme.text }]}
        />
        <View style={styles.fieldRow}>
          <TextInput
            value={woTeam}
            onChangeText={setWoTeam}
            placeholder="Team"
            placeholderTextColor={theme.textMuted}
            autoCapitalize="none"
            accessibilityLabel="Work order team"
            style={[styles.inputInline, { borderColor: theme.border, color: theme.text }]}
          />
          <TextInput
            value={woTenant}
            onChangeText={setWoTenant}
            placeholder="Tenant ID (optional)"
            placeholderTextColor={theme.textMuted}
            autoCapitalize="none"
            accessibilityLabel="Work order tenant ID"
            style={[styles.inputInline, { borderColor: theme.border, color: theme.text }]}
          />
          <TextInput
            value={woRegion}
            onChangeText={setWoRegion}
            placeholder="Data region"
            placeholderTextColor={theme.textMuted}
            autoCapitalize="none"
            accessibilityLabel="Work order data region"
            style={[styles.inputInline, { borderColor: theme.border, color: theme.text }]}
          />
        </View>
        <View style={styles.chipRow}>
          {TIERS.map((t) => {
            const active = woTier === t.value;
            return (
              <Pressable
                key={t.value}
                accessibilityRole="button"
                accessibilityState={{ selected: active }}
                onPress={() => setWoTier(t.value)}
                style={[
                  styles.chip,
                  {
                    borderColor: active ? theme.primary : theme.border,
                    backgroundColor: active ? theme.primary : theme.surfaceAlt,
                  },
                ]}
              >
                <Text style={{ color: active ? theme.primaryText : theme.text, fontSize: 12, fontWeight: '600' }}>
                  {t.label}
                </Text>
              </Pressable>
            );
          })}
        </View>
        <View style={styles.chipRow}>
          {PRIORITIES.map((p) => {
            const active = woPriority === p.value;
            return (
              <Pressable
                key={p.value}
                accessibilityRole="button"
                accessibilityState={{ selected: active }}
                onPress={() => setWoPriority(p.value)}
                style={[
                  styles.chip,
                  {
                    borderColor: active ? theme.primary : theme.border,
                    backgroundColor: active ? theme.primary : theme.surfaceAlt,
                  },
                ]}
              >
                <Text style={{ color: active ? theme.primaryText : theme.text, fontSize: 12, fontWeight: '600' }}>
                  {p.label}
                </Text>
              </Pressable>
            );
          })}
        </View>
        <TextInput
          value={woSource}
          onChangeText={setWoSource}
          placeholder="Source reference (optional)"
          placeholderTextColor={theme.textMuted}
          accessibilityLabel="Work order source reference"
          style={[styles.input, { borderColor: theme.border, color: theme.text }]}
        />
        <TextInput
          value={woCommand}
          onChangeText={setWoCommand}
          placeholder="Command override (optional)"
          placeholderTextColor={theme.textMuted}
          autoCapitalize="none"
          accessibilityLabel="Work order command override"
          style={[styles.input, { borderColor: theme.border, color: theme.text }]}
        />
        <TextInput
          value={woIntent}
          onChangeText={setWoIntent}
          placeholder="Intent summary"
          placeholderTextColor={theme.textMuted}
          multiline
          accessibilityLabel="Work order intent summary"
          style={[styles.textarea, { borderColor: theme.border, color: theme.text }]}
        />
        <View style={styles.chipRow}>
          <Pressable
            accessibilityRole="checkbox"
            accessibilityState={{ checked: woCodemodOnly }}
            aria-checked={woCodemodOnly}
            onPress={() => setWoCodemodOnly((v) => !v)}
            style={styles.checkboxRow}
          >
            <View
              style={[
                styles.checkboxBox,
                {
                  borderColor: woCodemodOnly ? theme.primary : theme.border,
                  backgroundColor: woCodemodOnly ? theme.primary : theme.surface,
                },
              ]}
            >
              {woCodemodOnly ? <Text style={{ color: theme.primaryText, fontSize: 11, fontWeight: '700' }}>✓</Text> : null}
            </View>
            <Text style={{ color: theme.text, fontSize: 13 }}>Codemod Only</Text>
          </Pressable>

          <Pressable
            accessibilityRole="checkbox"
            accessibilityState={{ checked: woAutoMerge }}
            aria-checked={woAutoMerge}
            onPress={() => setWoAutoMerge((v) => !v)}
            style={styles.checkboxRow}
          >
            <View
              style={[
                styles.checkboxBox,
                {
                  borderColor: woAutoMerge ? theme.primary : theme.border,
                  backgroundColor: woAutoMerge ? theme.primary : theme.surface,
                },
              ]}
            >
              {woAutoMerge ? <Text style={{ color: theme.primaryText, fontSize: 11, fontWeight: '700' }}>✓</Text> : null}
            </View>
            <Text style={{ color: theme.text, fontSize: 13 }}>Allow Auto-Merge</Text>
          </Pressable>
        </View>
        <Pressable
          accessibilityRole="button"
          disabled={!canSubmit || !woRepo.trim() || !woTeam.trim() || !woIntent.trim() || submitWorkOrder.isPending}
          onPress={async () => {
            setWoError('');
            const payload = {
              repoPath: woRepo.trim(),
              team: woTeam.trim(),
              tenantId: woTenant.trim(),
              dataRegion: woRegion.trim(),
              tier: woTier,
              priority: woPriority,
              intentSummary: woIntent.trim(),
              sourceRef: woSource.trim(),
              command: woCommand.trim(),
              codemodOnly: woCodemodOnly,
              allowAutoMerge: woAutoMerge,
            };
            const payloadKey = JSON.stringify(payload);
            if (
              workOrderAttemptRef.current.payloadKey &&
              workOrderAttemptRef.current.payloadKey !== payloadKey
            ) {
              workOrderAttemptRef.current = { payloadKey, runId: generateWorkOrderRunId() };
            } else {
              workOrderAttemptRef.current.payloadKey = payloadKey;
            }
            try {
              const res = await submitWorkOrder.mutateAsync({
                runId: workOrderAttemptRef.current.runId,
                ...payload,
              });
              setLastWorkflowId(res.workflowId);
              workOrderAttemptRef.current = { payloadKey: '', runId: generateWorkOrderRunId() };
            } catch (err) {
              setWoError(err instanceof Error ? err.message : String(err));
            }
          }}
          style={[
            styles.btn,
            { backgroundColor: !canSubmit || !woRepo.trim() || !woTeam.trim() || !woIntent.trim() ? theme.border : theme.primary },
          ]}
        >
          <Text style={{ color: theme.primaryText, fontWeight: '700' }}>
            {submitWorkOrder.isPending ? 'Submitting...' : 'Submit Work Order'}
          </Text>
        </Pressable>
        {woError ? (
          <Text accessibilityRole="alert" style={{ color: theme.dangerText, fontSize: 12 }}>
            {woError}
          </Text>
        ) : null}
        {!canSubmit && submitHint ? <Text style={[styles.meta, { color: theme.textMuted }]}>{submitHint}</Text> : null}
        {lastWorkflowId ? (
          <Pressable
            accessibilityRole="button"
            onPress={() => router.push(`/runs/${encodeURIComponent(lastWorkflowId)}` as never)}
          >
            <Text style={{ color: theme.primary, fontWeight: '700', fontSize: 13 }}>
              Dispatched workflow: {lastWorkflowId} →
            </Text>
          </Pressable>
        ) : null}
      </View>

      <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
        <View style={styles.headerRow}>
          <Text style={[styles.sectionTitle, { color: theme.text }]}>
            Connected OAuth Accounts{oauthData?.dataRegion ? ` (${oauthData.dataRegion})` : ''}
          </Text>
          <Pressable
            accessibilityRole="button"
            onPress={() => void refetchOAuth()}
            style={[styles.secondaryBtn, { borderColor: theme.border }]}
          >
            <Text style={{ color: theme.text, fontWeight: '600', fontSize: 12 }}>Refresh OAuth</Text>
          </Pressable>
        </View>
        {oauthStatusMessage ? (
          <View
            accessibilityRole="alert"
            style={[styles.oauthCard, { borderColor: theme.ok, backgroundColor: theme.okBg }]}
          >
            <Text style={{ color: theme.okText, fontSize: 13 }}>{oauthStatusMessage}</Text>
          </View>
        ) : null}
        {oauthErrorMessage ? (
          <View
            accessibilityRole="alert"
            style={[styles.oauthCard, { borderColor: theme.danger, backgroundColor: theme.dangerBg }]}
          >
            <Text style={{ color: theme.dangerText, fontSize: 13 }}>{oauthErrorMessage}</Text>
          </View>
        ) : null}
        {oauthLoading ? (
          <Text style={{ color: theme.textMuted, fontSize: 13 }}>Loading connected OAuth accounts...</Text>
        ) : oauthError ? (
          <View
            accessibilityRole="alert"
            style={[
              styles.oauthCard,
              { borderColor: theme.danger, backgroundColor: theme.dangerBg },
            ]}
          >
            <Text style={{ color: theme.dangerText, fontSize: 13 }}>
              Failed to load connected OAuth accounts:{' '}
              {oauthErr instanceof Error ? oauthErr.message : String(oauthErr)}
            </Text>
          </View>
        ) : (
          <>
            {availableOAuthConnectors.length > 0 ? (
              <View style={{ gap: 8 }}>
                <Text style={{ color: theme.text, fontWeight: '700', fontSize: 13 }}>
                  Available OAuth Connectors
                </Text>
                {availableOAuthConnectors.map((item) => {
                  const health = oauthStatusMeta(item.status || (item.connected ? 'connected' : 'not_connected'));
                  const needsPrimary = health.status === 'not_connected' || health.status === 'needs_reconnect';
                  const actionVerb = health.status === 'not_connected' ? 'Connect' : 'Reconnect';
                  const pillColors =
                    health.tone === 'ok'
                      ? { bg: theme.okBg, fg: theme.okText }
                      : health.tone === 'err'
                        ? { bg: theme.dangerBg, fg: theme.dangerText }
                        : { bg: theme.warnBg, fg: theme.warnText };
                  const disabled = !canConnectOAuth || startOAuthConnect.isPending;
                  return (
                    <View
                      key={item.connector}
                      style={[styles.oauthCard, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}
                    >
                      <View style={styles.headerRow}>
                        <Text style={{ color: theme.text, fontWeight: '700', fontSize: 13 }}>
                          {item.displayName || item.connector}
                        </Text>
                        <View style={[styles.statusPill, { backgroundColor: pillColors.bg }]}>
                          <Text style={{ color: pillColors.fg, fontSize: 11, fontWeight: '700' }}>
                            {health.label}
                          </Text>
                        </View>
                      </View>
                      <Text style={[styles.meta, { color: theme.textMuted }]}>
                        {item.connector}
                        {item.kind ? ` · ${item.kind}` : ''}
                        {item.scopes.length ? ` · Scopes: ${item.scopes.join(', ')}` : ''}
                      </Text>
                      <Pressable
                        accessibilityRole="button"
                        disabled={disabled}
                        onPress={() => void handleConnectOAuth(item.connector)}
                        style={
                          needsPrimary
                            ? [styles.btn, { backgroundColor: disabled ? theme.border : theme.primary }]
                            : [styles.secondaryBtn, { borderColor: theme.border, opacity: disabled ? 0.6 : 1 }]
                        }
                      >
                        <Text
                          style={{
                            color: needsPrimary ? theme.primaryText : theme.text,
                            fontWeight: '700',
                            fontSize: 12,
                          }}
                        >
                          {actionVerb} {item.displayName || item.connector}
                        </Text>
                      </Pressable>
                    </View>
                  );
                })}
              </View>
            ) : null}

            {oauthAccounts.length === 0 ? (
              <Text style={{ color: theme.textMuted, fontSize: 13 }}>
                No delegated OAuth connectors active in this cell.
              </Text>
            ) : (
              oauthAccounts.map((acct) => {
                const health = oauthStatusMeta(acct.status || 'connected');
                const pillColors =
                  health.tone === 'ok'
                    ? { bg: theme.okBg, fg: theme.okText }
                    : health.tone === 'err'
                      ? { bg: theme.dangerBg, fg: theme.dangerText }
                      : { bg: theme.warnBg, fg: theme.warnText };
                return (
                  <View
                    key={`${acct.connector}-${acct.dataRegion}`}
                    style={[styles.oauthCard, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}
                  >
                    <View style={styles.headerRow}>
                      <Text style={{ color: theme.text, fontWeight: '700', fontSize: 13 }}>
                        {acct.connector} ({acct.dataRegion || oauthData?.dataRegion || 'default'})
                      </Text>
                      <View style={[styles.statusPill, { backgroundColor: pillColors.bg }]}>
                        <Text style={{ color: pillColors.fg, fontSize: 11, fontWeight: '700' }}>
                          {health.label}
                        </Text>
                      </View>
                    </View>
                    <Text style={[styles.meta, { color: theme.textMuted }]}>
                      {acct.hasRefreshToken ? 'Auto-refresh' : 'Manual'} · Scopes: {acct.scopes.join(', ') || '—'} ·
                      Updated: {formatTimestamp(acct.updatedAt)} · Expires:{' '}
                      {acct.expiresAt ? formatTimestamp(acct.expiresAt) : 'None'}
                    </Text>
                    <SlideToConfirm
                      label={`Revoke ${acct.connector}`}
                      confirmLabel="Revoke"
                      danger
                      busy={revokeOAuth.isPending}
                      onConfirm={async () => {
                        await revokeOAuth.mutateAsync(acct.connector);
                        setOauthStatusMessage(`Revoked delegated OAuth connection for ${acct.connector}.`);
                        setOauthErrorMessage('');
                      }}
                    />
                  </View>
                );
              })
            )}
          </>
        )}
      </View>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: {
    padding: 16,
    gap: 14,
    maxWidth: 920,
    width: '100%',
    alignSelf: 'center',
  },
  headerRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: 8,
  },
  fieldRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    gap: 8,
  },
  chipRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    gap: 8,
    alignItems: 'center',
  },
  chip: {
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 10,
    paddingVertical: 6,
  },
  heading: {
    fontSize: 22,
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
  oauthCard: {
    borderWidth: 1,
    borderRadius: 8,
    padding: 10,
    gap: 6,
  },
  statusPill: {
    borderRadius: 999,
    paddingHorizontal: 8,
    paddingVertical: 3,
  },
  input: {
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 9,
    fontSize: 14,
  },
  inputInline: {
    flex: 1,
    minWidth: 160,
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 9,
    fontSize: 14,
  },
  inputSmall: {
    width: 110,
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 9,
    fontSize: 14,
  },
  textarea: {
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 9,
    minHeight: 72,
    fontSize: 14,
    textAlignVertical: 'top',
  },
  checkboxRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
  },
  checkboxBox: {
    width: 18,
    height: 18,
    borderWidth: 1,
    borderRadius: 4,
    alignItems: 'center',
    justifyContent: 'center',
  },
  btn: {
    alignSelf: 'flex-start',
    paddingHorizontal: 16,
    paddingVertical: 10,
    borderRadius: 8,
  },
  secondaryBtn: {
    alignSelf: 'flex-start',
    borderWidth: 1,
    paddingHorizontal: 12,
    paddingVertical: 6,
    borderRadius: 8,
  },
});
