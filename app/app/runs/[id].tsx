import React, { useState } from 'react';
import {
  ActivityIndicator,
  Linking,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
} from 'react-native';
import { useLocalSearchParams } from 'expo-router';
import { isSafeHttpUrl } from '@/src/api/errors';
import {
  useAbortTask,
  useCallerIdentity,
  useRunDetail,
  useRunDiff,
  useRunEventStream,
} from '@/src/api/queries';
import { SlideToConfirm } from '@/src/components/SlideToConfirm';
import { useTheme } from '@/src/theme/tokens';

export default function RunWorkbenchScreen() {
  const theme = useTheme();
  const { id } = useLocalSearchParams<{ id: string }>();
  const workflowId = decodeURIComponent(id ?? '');

  const [loadFullDiff, setLoadFullDiff] = useState(false);
  const { data: identity } = useCallerIdentity();
  const { data: detail, isLoading } = useRunDetail(workflowId);
  const { data: diff } = useRunDiff(workflowId, loadFullDiff);
  const { events, connected } = useRunEventStream(workflowId);
  const abortTask = useAbortTask();

  if (isLoading && !detail) {
    return (
      <View style={styles.center}>
        <ActivityIndicator color={theme.primary} />
      </View>
    );
  }

  const run = detail?.summary;
  const changeUrl = run?.changeUrl ?? '';

  return (
    <ScrollView contentContainerStyle={styles.container}>
      <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
        <Text style={[styles.heading, { color: theme.text }]}>{workflowId}</Text>
        <Text style={{ color: theme.textMuted, fontSize: 13 }}>
          State: {run?.state || 'UNKNOWN'} · Repo: {run?.repoPath || '—'} · Stream:{' '}
          {connected ? 'Live' : 'Idle'}
        </Text>

        {changeUrl && isSafeHttpUrl(changeUrl) ? (
          <Pressable
            accessibilityRole="link"
            onPress={() => void Linking.openURL(changeUrl)}
            style={[styles.secondaryBtn, { borderColor: theme.primary }]}
          >
            <Text style={{ color: theme.primary, fontWeight: '600', fontSize: 13 }}>
              Open Change Request
            </Text>
          </Pressable>
        ) : null}

        <SlideToConfirm
          label="Abort Run"
          confirmLabel="Abort"
          requireReason
          disabled={!identity?.capabilities?.canAbortTask}
          danger
          busy={abortTask.isPending}
          onConfirm={async (reason) => {
            await abortTask.mutateAsync({ workflowId, reason });
          }}
        />
      </View>

      <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
        <View style={styles.row}>
          <Text style={[styles.sectionTitle, { color: theme.text }]}>
            Diff ({diff?.totalFiles ?? diff?.files.length ?? 0} files)
          </Text>
          {diff?.truncated && !loadFullDiff ? (
            <Pressable
              accessibilityRole="button"
              onPress={() => setLoadFullDiff(true)}
              style={[styles.secondaryBtn, { borderColor: theme.border }]}
            >
              <Text style={{ color: theme.primary, fontSize: 12, fontWeight: '600' }}>
                Load full diff
              </Text>
            </Pressable>
          ) : null}
        </View>
        {(diff?.files ?? []).map((f) => (
          <View
            key={f.path}
            style={[styles.diffFile, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}
          >
            <Text style={{ color: theme.text, fontWeight: '700', fontSize: 12 }}>
              {f.path} (+{f.additions} / -{f.deletions})
            </Text>
            {f.patch ? (
              <Text style={[styles.mono, { color: theme.text }]}>{f.patch}</Text>
            ) : null}
          </View>
        ))}
      </View>

      <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
        <Text style={[styles.sectionTitle, { color: theme.text }]}>
          Live Events ({events.length})
        </Text>
        {events.length === 0 ? (
          <Text style={{ color: theme.textMuted, fontSize: 13 }}>Waiting for events...</Text>
        ) : (
          events.slice(-25).map((ev) => (
            <Text key={`${ev.seq}`} style={[styles.mono, { color: theme.textMuted }]}>
              #{String(ev.seq)} {ev.eventType}
            </Text>
          ))
        )}
      </View>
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
    maxWidth: 960,
    width: '100%',
    alignSelf: 'center',
  },
  row: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: 8,
  },
  heading: {
    fontSize: 18,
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
  diffFile: {
    borderWidth: 1,
    borderRadius: 8,
    padding: 10,
    gap: 6,
  },
  mono: {
    fontFamily: 'monospace',
    fontSize: 12,
  },
  secondaryBtn: {
    alignSelf: 'flex-start',
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 6,
  },
});
