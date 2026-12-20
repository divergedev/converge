import React, { useState } from 'react';
import { Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import {
  useCallerIdentity,
  useControlFlags,
  useExplainAuthz,
  useFactorySummary,
  useResetCanaryCircuit,
  useSetControlFlags,
  useVerifyAuditChain,
} from '@/src/api/queries';
import { SlideToConfirm } from '@/src/components/SlideToConfirm';
import { useTheme } from '@/src/theme/tokens';

export default function OpsScreen() {
  const theme = useTheme();
  const { data: identity } = useCallerIdentity();
  const { data: flags } = useControlFlags();
  const { data: summary } = useFactorySummary();

  const setFlags = useSetControlFlags();
  const resetCanary = useResetCanaryCircuit();
  const verifyAudit = useVerifyAuditChain();
  const explainAuthz = useExplainAuthz();

  const [auditDate, setAuditDate] = useState(new Date().toISOString().slice(0, 10));
  const [expAction, setExpAction] = useState('flags:write');
  const [expResult, setExpResult] = useState<string | null>(null);
  const [auditResult, setAuditResult] = useState<string | null>(null);

  const canWriteFlags = Boolean(identity?.capabilities?.canWriteFlags);
  const canResetCanary = Boolean(identity?.capabilities?.canResetCanary);
  const canVerifyAudit = Boolean(identity?.capabilities?.canVerifyAudit);

  return (
    <ScrollView contentContainerStyle={styles.container}>
      <Text accessibilityRole="header" style={[styles.heading, { color: theme.text }]}>
        Operations & Controls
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
      </View>

      <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
        <Text style={[styles.sectionTitle, { color: theme.text }]}>Verify WORM Audit Chain</Text>
        <TextInput
          value={auditDate}
          onChangeText={setAuditDate}
          placeholder="YYYY-MM-DD"
          placeholderTextColor={theme.textMuted}
          accessibilityLabel="Audit date"
          style={[styles.input, { borderColor: theme.border, color: theme.text }]}
        />
        <Pressable
          accessibilityRole="button"
          disabled={!canVerifyAudit || verifyAudit.isPending}
          onPress={async () => {
            const res = await verifyAudit.mutateAsync({ date: auditDate.trim() });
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
        <Pressable
          accessibilityRole="button"
          disabled={!expAction.trim() || explainAuthz.isPending}
          onPress={async () => {
            const res = await explainAuthz.mutateAsync({ action: expAction.trim() });
            setExpResult(`${res.allowed ? 'ALLOWED' : 'DENIED'} (${res.code}) — ${res.reason}`);
          }}
          style={[styles.btn, { backgroundColor: theme.primary }]}
        >
          <Text style={{ color: theme.primaryText, fontWeight: '700' }}>Explain Policy</Text>
        </Pressable>
        {expResult ? <Text style={{ color: theme.text, fontSize: 13 }}>{expResult}</Text> : null}
      </View>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: {
    padding: 16,
    gap: 14,
    maxWidth: 820,
    width: '100%',
    alignSelf: 'center',
  },
  heading: {
    fontSize: 22,
    fontWeight: '700',
  },
  sectionTitle: {
    fontSize: 16,
    fontWeight: '700',
  },
  card: {
    borderWidth: 1,
    borderRadius: 12,
    padding: 14,
    gap: 10,
  },
  input: {
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 10,
    fontSize: 14,
  },
  btn: {
    alignSelf: 'flex-start',
    paddingHorizontal: 16,
    paddingVertical: 10,
    borderRadius: 8,
  },
});
