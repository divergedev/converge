import React, { useMemo } from 'react';
import {
  ActivityIndicator,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { useLocalSearchParams } from 'expo-router';
import {
  useAnswerClarification,
  useApprovePlan,
  useCallerIdentity,
  useMarkMissionReady,
  useMissionDetail,
  useMissionStream,
  useSendMissionChat,
} from '@/src/api/queries';
import { SlideToConfirm } from '@/src/components/SlideToConfirm';
import { MissionState } from '@/src/gen/converge/v1/mission_pb';
import { useUIStore } from '@/src/stores/ui-store';
import { useTheme } from '@/src/theme/tokens';

export default function MissionWorkspaceScreen() {
  const theme = useTheme();
  const { id } = useLocalSearchParams<{ id: string }>();
  const missionId = decodeURIComponent(id ?? '');

  const { data: identity } = useCallerIdentity();
  const { data: detail, isLoading } = useMissionDetail(missionId);
  const { liveMessages, liveSummary, connected } = useMissionStream(missionId);

  const draft = useUIStore((s) => s.missionDrafts[missionId] ?? '');
  const setDraft = useUIStore((s) => s.setMissionDraft);
  const clearDraft = useUIStore((s) => s.clearMissionDraft);

  const sendChat = useSendMissionChat();
  const answerClarification = useAnswerClarification();
  const markReady = useMarkMissionReady();
  const approvePlan = useApprovePlan();

  const summary = liveSummary ?? detail?.summary ?? null;
  const messages = useMemo(() => {
    const base = detail?.messages ?? [];
    const seen = new Set(base.map((m) => m.seq));
    return [...base, ...liveMessages.filter((m) => !seen.has(m.seq))];
  }, [detail?.messages, liveMessages]);

  const clarifications = useMemo(
    () => messages.flatMap((m) => m.clarifications),
    [messages],
  );

  if (isLoading && !detail) {
    return (
      <View style={styles.center}>
        <ActivityIndicator color={theme.primary} />
      </View>
    );
  }

  return (
    <ScrollView contentContainerStyle={styles.container}>
      <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
        <Text style={[styles.heading, { color: theme.text }]}>{summary?.title || missionId}</Text>
        <Text style={{ color: theme.textMuted, fontSize: 13 }}>
          State: {summary ? MissionState[summary.state] ?? 'UNKNOWN' : 'UNKNOWN'} · Stream: {connected ? 'Live' : 'Idle'}
        </Text>

        {summary?.state === MissionState.CLARIFYING ? (
          <Pressable
            accessibilityRole="button"
            disabled={markReady.isPending}
            onPress={() => void markReady.mutateAsync(missionId)}
            style={[styles.primaryBtn, { backgroundColor: theme.primary }]}
          >
            <Text style={{ color: theme.primaryText, fontWeight: '700' }}>Mark Ready for Build</Text>
          </Pressable>
        ) : null}

        {summary?.state === MissionState.PLAN_REVIEW ? (
          <SlideToConfirm
            label="Approve Plan & Execute"
            confirmLabel="Approve"
            disabled={!identity?.capabilities?.canApprovePlan}
            danger={false}
            busy={approvePlan.isPending}
            onConfirm={async (comment) => {
              await approvePlan.mutateAsync({
                missionId,
                expectedSpecSha256: summary.activeSpecSha256 ?? '',
                comment,
              });
            }}
          />
        ) : null}
      </View>

      {clarifications.length > 0 ? (
        <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
          <Text style={[styles.sectionTitle, { color: theme.text }]}>Clarifications</Text>
          {clarifications.map((q) => (
            <View key={q.id} style={{ gap: 6 }}>
              <Text style={{ color: theme.text, fontWeight: '600', fontSize: 14 }}>{q.prompt}</Text>
              <View style={styles.optionRow}>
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
                    style={[styles.optionBtn, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}
                  >
                    <Text style={{ color: theme.text, fontSize: 13 }}>{opt.label}</Text>
                  </Pressable>
                ))}
              </View>
            </View>
          ))}
        </View>
      ) : null}

      <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
        <Text style={[styles.sectionTitle, { color: theme.text }]}>Conversation</Text>
        {messages.map((m) => (
          <View
            key={`${m.seq}`}
            style={[styles.msg, { backgroundColor: theme.surfaceAlt, borderColor: theme.border }]}
          >
            <Text style={{ color: theme.textMuted, fontSize: 11, fontWeight: '700' }}>
              {m.role || m.actor}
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
          style={[styles.input, { borderColor: theme.border, color: theme.text }]}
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
            {sendChat.isPending ? 'Sending...' : 'Send'}
          </Text>
        </Pressable>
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
  heading: {
    fontSize: 20,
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
  optionRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    gap: 8,
  },
  optionBtn: {
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 10,
    paddingVertical: 6,
  },
  msg: {
    borderWidth: 1,
    borderRadius: 8,
    padding: 10,
    gap: 4,
  },
  input: {
    borderWidth: 1,
    borderRadius: 8,
    padding: 10,
    minHeight: 72,
    fontSize: 14,
  },
  primaryBtn: {
    alignSelf: 'flex-start',
    paddingHorizontal: 16,
    paddingVertical: 10,
    borderRadius: 8,
  },
});
