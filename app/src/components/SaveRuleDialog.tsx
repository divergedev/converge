import React, { useEffect, useState } from 'react';
import { Modal, Platform, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import { useTheme } from '@/src/theme/tokens';

export interface SaveRuleInput {
  missionId: string;
  workflowId: string;
  title: string;
  category: string;
  targetRepo: string;
  ruleMarkdown: string;
  rationale: string;
}

export interface SaveRuleDialogProps {
  open: boolean;
  missionId?: string;
  workflowId?: string;
  defaultRepo?: string;
  loading: boolean;
  onSubmit: (input: SaveRuleInput) => Promise<void>;
  onCancel: () => void;
}

const CATEGORIES = ['convention', 'security', 'testing', 'residency'] as const;

export function SaveRuleDialog({
  open,
  missionId = '',
  workflowId = '',
  defaultRepo = '',
  loading,
  onSubmit,
  onCancel,
}: SaveRuleDialogProps) {
  const theme = useTheme();
  const [title, setTitle] = useState('');
  const [category, setCategory] = useState('convention');
  const [targetRepo, setTargetRepo] = useState(defaultRepo);
  const [ruleMarkdown, setRuleMarkdown] = useState('');
  const [rationale, setRationale] = useState('');

  useEffect(() => {
    setTargetRepo(defaultRepo);
  }, [defaultRepo]);

  const handleSubmit = async () => {
    if (!title.trim() || !ruleMarkdown.trim()) {
      return;
    }
    await onSubmit({
      missionId,
      workflowId,
      title: title.trim(),
      category,
      targetRepo: targetRepo.trim(),
      ruleMarkdown: ruleMarkdown.trim(),
      rationale: rationale.trim(),
    });
    setTitle('');
    setRuleMarkdown('');
    setRationale('');
  };

  return (
    <Modal
      visible={open}
      transparent
      animationType={Platform.OS === 'web' ? 'none' : 'fade'}
      accessibilityLabel="Save as Factory Rule"
      onRequestClose={onCancel}
    >
      <View style={styles.backdrop}>
        <Pressable
          accessibilityRole="button"
          style={StyleSheet.absoluteFill}
          accessibilityLabel="Dismiss dialog"
          onPress={onCancel}
        />
        <View
          accessibilityRole="alert"
          style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}
        >
          <ScrollView contentContainerStyle={styles.body}>
            <Text style={[styles.title, { color: theme.text }]}>Save as Factory Rule</Text>
            <Text style={[styles.hint, { color: theme.textMuted }]}>
              Propose a durable repository governance rule change request (DLP-scanned before VCS creation).
            </Text>

            <Text style={[styles.label, { color: theme.text }]}>Rule Title</Text>
            <TextInput
              value={title}
              onChangeText={setTitle}
              accessibilityLabel="Rule title"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />

            <Text style={[styles.label, { color: theme.text }]}>Category</Text>
            <View style={styles.chipRow}>
              {CATEGORIES.map((c) => {
                const active = category === c;
                return (
                  <Pressable
                    key={c}
                    accessibilityRole="button"
                    accessibilityState={{ selected: active }}
                    onPress={() => setCategory(c)}
                    style={[
                      styles.chip,
                      {
                        borderColor: active ? theme.primary : theme.border,
                        backgroundColor: active ? theme.primary : theme.surfaceAlt,
                      },
                    ]}
                  >
                    <Text style={{ color: active ? theme.primaryText : theme.text, fontSize: 12, fontWeight: '600' }}>
                      {c}
                    </Text>
                  </Pressable>
                );
              })}
            </View>

            <Text style={[styles.label, { color: theme.text }]}>Target Repository</Text>
            <TextInput
              value={targetRepo}
              onChangeText={setTargetRepo}
              placeholder="github.com/org/api"
              placeholderTextColor={theme.textMuted}
              autoCapitalize="none"
              accessibilityLabel="Target repository"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />

            <Text style={[styles.label, { color: theme.text }]}>Rationale</Text>
            <TextInput
              value={rationale}
              onChangeText={setRationale}
              accessibilityLabel="Rule rationale"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />

            <Text style={[styles.label, { color: theme.text }]}>Rule Markdown</Text>
            <TextInput
              value={ruleMarkdown}
              onChangeText={setRuleMarkdown}
              multiline
              accessibilityLabel="Rule markdown"
              style={[styles.textarea, { borderColor: theme.border, color: theme.text }]}
            />

            <View style={styles.actions}>
              <Pressable
                accessibilityRole="button"
                onPress={onCancel}
                style={[styles.secondaryBtn, { borderColor: theme.border }]}
              >
                <Text style={{ color: theme.text, fontWeight: '600' }}>Cancel</Text>
              </Pressable>
              <Pressable
                accessibilityRole="button"
                disabled={loading || !title.trim() || !ruleMarkdown.trim()}
                onPress={() => void handleSubmit()}
                style={[
                  styles.primaryBtn,
                  { backgroundColor: loading || !title.trim() || !ruleMarkdown.trim() ? theme.border : theme.primary },
                ]}
              >
                <Text style={{ color: theme.primaryText, fontWeight: '700' }}>Propose Rule MR</Text>
              </Pressable>
            </View>
          </ScrollView>
        </View>
      </View>
    </Modal>
  );
}

const styles = StyleSheet.create({
  backdrop: {
    flex: 1,
    backgroundColor: 'rgba(0,0,0,0.55)',
    justifyContent: 'center',
    alignItems: 'center',
    padding: 20,
  },
  card: {
    width: '100%',
    maxWidth: 480,
    maxHeight: '90%',
    borderRadius: 14,
    borderWidth: 1,
    padding: 18,
  },
  body: {
    gap: 10,
  },
  title: {
    fontSize: 18,
    fontWeight: '700',
  },
  hint: {
    fontSize: 13,
    lineHeight: 18,
  },
  label: {
    fontSize: 13,
    fontWeight: '600',
    marginTop: 4,
  },
  chipRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    gap: 6,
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
  textarea: {
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 10,
    paddingVertical: 8,
    minHeight: 88,
    fontSize: 13,
    textAlignVertical: 'top',
  },
  actions: {
    flexDirection: 'row',
    justifyContent: 'flex-end',
    gap: 8,
    marginTop: 8,
  },
  primaryBtn: {
    borderRadius: 8,
    paddingHorizontal: 14,
    paddingVertical: 10,
  },
  secondaryBtn: {
    borderRadius: 8,
    borderWidth: 1,
    paddingHorizontal: 14,
    paddingVertical: 10,
  },
});
