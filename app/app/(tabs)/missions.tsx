import React, { useState } from 'react';
import {
  ActivityIndicator,
  Modal,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { useRouter } from 'expo-router';
import {
  formatTimestamp,
  useCreateMission,
  useMissions,
  useSaveTemplate,
  useTemplates,
} from '@/src/api/queries';
import { AutonomyTier } from '@/src/gen/converge/v1/converge_pb';
import { MissionLane, MissionState, type MissionTemplate } from '@/src/gen/converge/v1/mission_pb';
import { useUIStore } from '@/src/stores/ui-store';
import { useTheme } from '@/src/theme/tokens';

export default function MissionsScreen() {
  const theme = useTheme();
  const router = useRouter();
  const search = useUIStore((s) => s.missionSearch);
  const setSearch = useUIStore((s) => s.setMissionSearch);
  const { data: missions = [], isLoading, refetch } = useMissions(50);
  const { data: templates = [] } = useTemplates();
  const createMission = useCreateMission();
  const saveTemplate = useSaveTemplate();

  const [showCreate, setShowCreate] = useState(false);
  const [showTemplate, setShowTemplate] = useState(false);
  const [showTemplatesList, setShowTemplatesList] = useState(true);

  const [templateId, setTemplateId] = useState('');
  const [title, setTitle] = useState('');
  const [prompt, setPrompt] = useState('');
  const [repos, setRepos] = useState('');
  const [lane, setLane] = useState<MissionLane>(MissionLane.SPEC);

  const [tplName, setTplName] = useState('');
  const [tplDesc, setTplDesc] = useState('');
  const [tplRepos, setTplRepos] = useState('');
  const [tplPrompt, setTplPrompt] = useState('');

  const filtered = missions.filter((m) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return m.title.toLowerCase().includes(q) || m.missionId.toLowerCase().includes(q);
  });

  const applyTemplate = (tpl: MissionTemplate) => {
    setTemplateId(tpl.id);
    setTitle(tpl.name);
    setPrompt(tpl.promptTemplate);
    setRepos(tpl.targetRepos.join(', '));
    if (tpl.lane !== MissionLane.UNSPECIFIED) {
      setLane(tpl.lane);
    }
    setShowCreate(true);
  };

  const handleCreate = async () => {
    const targetRepos = repos
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const res = await createMission.mutateAsync({
      title: title.trim(),
      initialPrompt: prompt.trim(),
      targetRepos,
      lane,
      templateId,
    });
    setShowCreate(false);
    setTemplateId('');
    setTitle('');
    setPrompt('');
    setRepos('');
    setLane(MissionLane.SPEC);
    const newId = res.detail?.summary?.missionId;
    if (newId) {
      router.push(`/missions/${encodeURIComponent(newId)}` as never);
    }
  };

  const handleSaveTemplate = async () => {
    const targetRepos = tplRepos
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    await saveTemplate.mutateAsync({
      name: tplName.trim(),
      description: tplDesc.trim(),
      lane: MissionLane.SPEC,
      defaultTier: AutonomyTier.AUTONOMY_TIER_1_SCOPED,
      targetRepos,
      promptTemplate: tplPrompt.trim(),
    });
    setShowTemplate(false);
    setTplName('');
    setTplDesc('');
    setTplRepos('');
    setTplPrompt('');
  };

  return (
    <ScrollView contentContainerStyle={styles.container}>
      <View style={styles.topRow}>
        <Text accessibilityRole="header" style={[styles.heading, { color: theme.text }]}>
          Missions
        </Text>
        <View style={styles.btnRow}>
          <Pressable
            accessibilityRole="button"
            accessibilityLabel="Refresh missions"
            onPress={() => void refetch()}
            style={[styles.secondaryBtn, { borderColor: theme.border, backgroundColor: theme.surface }]}
          >
            <Text style={{ color: theme.text, fontWeight: '600', fontSize: 13 }}>Refresh</Text>
          </Pressable>
          <Pressable
            accessibilityRole="button"
            accessibilityLabel="Save as Template"
            onPress={() => setShowTemplate(true)}
            style={[styles.secondaryBtn, { borderColor: theme.border, backgroundColor: theme.surface }]}
          >
            <Text style={{ color: theme.text, fontWeight: '600', fontSize: 13 }}>Save as Template</Text>
          </Pressable>
          <Pressable
            accessibilityRole="button"
            accessibilityLabel="New mission"
            onPress={() => setShowCreate(true)}
            style={[styles.primaryBtn, { backgroundColor: theme.primary }]}
          >
            <Text style={{ color: theme.primaryText, fontWeight: '700', fontSize: 13 }}>New Mission</Text>
          </Pressable>
        </View>
      </View>

      <View style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}>
        <Pressable
          accessibilityRole="button"
          accessibilityState={{ expanded: showTemplatesList }}
          onPress={() => setShowTemplatesList((prev) => !prev)}
          style={styles.cardHeader}
        >
          <Text style={[styles.sectionTitle, { color: theme.text }]}>
            {showTemplatesList ? '▾' : '▸'} Templates ({templates.length})
          </Text>
        </Pressable>
        {showTemplatesList ? (
          templates.length === 0 ? (
            <Text style={{ color: theme.textMuted, fontSize: 13 }}>No templates saved yet.</Text>
          ) : (
            <View style={styles.tplRow}>
              {templates.map((tpl) => (
                <Pressable
                  key={tpl.id}
                  accessibilityRole="button"
                  onPress={() => applyTemplate(tpl)}
                  style={[styles.tplCard, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}
                >
                  <Text style={{ color: theme.primary, fontWeight: '700', fontSize: 13 }}>{tpl.name}</Text>
                  {tpl.description ? (
                    <Text style={{ color: theme.textMuted, fontSize: 12 }}>{tpl.description}</Text>
                  ) : null}
                </Pressable>
              ))}
            </View>
          )
        ) : null}
      </View>

      <TextInput
        value={search}
        onChangeText={setSearch}
        placeholder="Filter missions by title or ID"
        placeholderTextColor={theme.textMuted}
        accessibilityLabel="Filter missions"
        style={[
          styles.input,
          { backgroundColor: theme.surface, borderColor: theme.border, color: theme.text },
        ]}
      />

      {isLoading ? (
        <ActivityIndicator color={theme.primary} style={{ marginTop: 24 }} />
      ) : filtered.length === 0 ? (
        <Text style={{ color: theme.textMuted, fontSize: 14 }}>No missions found.</Text>
      ) : (
        filtered.map((m) => (
          <Pressable
            key={m.missionId}
            accessibilityRole="button"
            onPress={() => router.push(`/missions/${encodeURIComponent(m.missionId)}` as never)}
            style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}
          >
            <View style={styles.cardHeader}>
              <Text style={[styles.cardTitle, { color: theme.text }]}>{m.title}</Text>
              <View style={[styles.pill, { backgroundColor: theme.surfaceAlt }]}>
                <Text style={{ color: theme.text, fontSize: 11, fontWeight: '700' }}>
                  {MissionState[m.state] ?? 'UNKNOWN'}
                </Text>
              </View>
            </View>
            <Text style={{ color: theme.textMuted, fontSize: 12 }}>
              {m.missionId} · Updated {formatTimestamp(m.updatedAt)}
            </Text>
          </Pressable>
        ))
      )}

      <Modal
        visible={showCreate}
        animationType={Platform.OS === 'web' ? 'none' : 'fade'}
        transparent
        accessibilityLabel="New Mission"
        onRequestClose={() => setShowCreate(false)}
      >
        <View style={styles.modalBackdrop}>
          <View
            accessibilityRole="alert"
            style={[styles.modalCard, { backgroundColor: theme.surface, borderColor: theme.border }]}
          >
            <Text style={[styles.heading, { color: theme.text }]}>Create Mission</Text>
            <TextInput
              value={title}
              onChangeText={setTitle}
              placeholder="Mission title"
              placeholderTextColor={theme.textMuted}
              accessibilityLabel="Mission title"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />
            <TextInput
              value={repos}
              onChangeText={setRepos}
              placeholder="Target repos (comma-separated)"
              placeholderTextColor={theme.textMuted}
              autoCapitalize="none"
              accessibilityLabel="Target repos"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />
            <TextInput
              value={prompt}
              onChangeText={setPrompt}
              placeholder="Initial problem statement"
              placeholderTextColor={theme.textMuted}
              multiline
              accessibilityLabel="Initial problem statement"
              style={[styles.input, { borderColor: theme.border, color: theme.text, minHeight: 84 }]}
            />
            <View style={styles.btnRow}>
              <Pressable
                accessibilityRole="button"
                onPress={() => {
                  setShowCreate(false);
                  setTemplateId('');
                  setLane(MissionLane.SPEC);
                }}
                style={[styles.secondaryBtn, { borderColor: theme.border }]}
              >
                <Text style={{ color: theme.text }}>Cancel</Text>
              </Pressable>
              <Pressable
                accessibilityRole="button"
                disabled={!title.trim() || createMission.isPending}
                onPress={() => void handleCreate()}
                style={[
                  styles.primaryBtn,
                  { backgroundColor: !title.trim() ? theme.border : theme.primary },
                ]}
              >
                <Text style={{ color: theme.primaryText, fontWeight: '700' }}>
                  {createMission.isPending ? 'Creating...' : 'Create'}
                </Text>
              </Pressable>
            </View>
          </View>
        </View>
      </Modal>

      <Modal
        visible={showTemplate}
        animationType={Platform.OS === 'web' ? 'none' : 'fade'}
        transparent
        accessibilityLabel="Save as Template"
        onRequestClose={() => setShowTemplate(false)}
      >
        <View style={styles.modalBackdrop}>
          <View
            accessibilityRole="alert"
            style={[styles.modalCard, { backgroundColor: theme.surface, borderColor: theme.border }]}
          >
            <Text style={[styles.heading, { color: theme.text }]}>Save Mission Template</Text>
            <TextInput
              value={tplName}
              onChangeText={setTplName}
              placeholder="Template name"
              placeholderTextColor={theme.textMuted}
              accessibilityLabel="Template name"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />
            <TextInput
              value={tplDesc}
              onChangeText={setTplDesc}
              placeholder="Short description"
              placeholderTextColor={theme.textMuted}
              accessibilityLabel="Template description"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />
            <TextInput
              value={tplRepos}
              onChangeText={setTplRepos}
              placeholder="Default repos (comma-separated)"
              placeholderTextColor={theme.textMuted}
              autoCapitalize="none"
              accessibilityLabel="Template default repos"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />
            <TextInput
              value={tplPrompt}
              onChangeText={setTplPrompt}
              placeholder="Prompt template"
              placeholderTextColor={theme.textMuted}
              multiline
              accessibilityLabel="Template prompt"
              style={[styles.input, { borderColor: theme.border, color: theme.text, minHeight: 84 }]}
            />
            <View style={styles.btnRow}>
              <Pressable
                accessibilityRole="button"
                onPress={() => setShowTemplate(false)}
                style={[styles.secondaryBtn, { borderColor: theme.border }]}
              >
                <Text style={{ color: theme.text }}>Cancel</Text>
              </Pressable>
              <Pressable
                accessibilityRole="button"
                disabled={!tplName.trim() || saveTemplate.isPending}
                onPress={() => void handleSaveTemplate()}
                style={[
                  styles.primaryBtn,
                  { backgroundColor: !tplName.trim() ? theme.border : theme.primary },
                ]}
              >
                <Text style={{ color: theme.primaryText, fontWeight: '700' }}>
                  {saveTemplate.isPending ? 'Saving...' : 'Save Template'}
                </Text>
              </Pressable>
            </View>
          </View>
        </View>
      </Modal>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: {
    padding: 16,
    gap: 12,
    maxWidth: 1080,
    width: '100%',
    alignSelf: 'center',
  },
  topRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 12,
  },
  btnRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    alignItems: 'center',
    gap: 8,
  },
  heading: {
    fontSize: 22,
    fontWeight: '700',
  },
  sectionTitle: {
    fontSize: 15,
    fontWeight: '700',
  },
  input: {
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 10,
    fontSize: 14,
  },
  card: {
    borderWidth: 1,
    borderRadius: 12,
    padding: 14,
    gap: 8,
  },
  cardHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: 8,
  },
  cardTitle: {
    fontSize: 15,
    fontWeight: '700',
    flex: 1,
  },
  tplRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    gap: 8,
  },
  tplCard: {
    borderWidth: 1,
    borderRadius: 8,
    padding: 10,
    minWidth: 180,
    gap: 2,
  },
  pill: {
    paddingHorizontal: 8,
    paddingVertical: 3,
    borderRadius: 999,
  },
  primaryBtn: {
    paddingHorizontal: 14,
    paddingVertical: 8,
    borderRadius: 8,
  },
  secondaryBtn: {
    paddingHorizontal: 14,
    paddingVertical: 8,
    borderRadius: 8,
    borderWidth: 1,
  },
  modalBackdrop: {
    flex: 1,
    backgroundColor: 'rgba(0,0,0,0.55)',
    justifyContent: 'center',
    padding: 20,
  },
  modalCard: {
    borderWidth: 1,
    borderRadius: 14,
    padding: 18,
    gap: 10,
    maxWidth: 480,
    width: '100%',
    alignSelf: 'center',
  },
});
