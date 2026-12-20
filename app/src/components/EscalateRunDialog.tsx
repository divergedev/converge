import React, { useState } from 'react';
import { Modal, Platform, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import { useTheme } from '@/src/theme/tokens';

export interface EscalateRunInput {
  workflowId: string;
  targetRungId: string;
  budgetTopUpCentsUsd: number;
  reason: string;
}

export interface EscalateRunDialogProps {
  open: boolean;
  workflowId: string;
  loading: boolean;
  onSubmit: (input: EscalateRunInput) => Promise<void>;
  onCancel: () => void;
}

const DEFAULT_RUNGS = [
  { id: '', label: 'Auto (Next Higher Rung)' },
  { id: 'flash', label: 'flash — Fast Tier' },
  { id: 'pro', label: 'pro — Reasoning Tier' },
  { id: 'claude', label: 'claude — Frontier' },
] as const;

export function EscalateRunDialog({
  open,
  workflowId,
  loading,
  onSubmit,
  onCancel,
}: EscalateRunDialogProps) {
  const theme = useTheme();
  const [targetRungId, setTargetRungId] = useState('');
  const [budgetTopUp, setBudgetTopUp] = useState('250');
  const [reason, setReason] = useState('');

  const handleSubmit = async () => {
    if (!reason.trim()) {
      return;
    }
    const parsedTopUp = Number.parseInt(budgetTopUp, 10);
    await onSubmit({
      workflowId,
      targetRungId,
      budgetTopUpCentsUsd: Number.isFinite(parsedTopUp) && parsedTopUp > 0 ? parsedTopUp : 0,
      reason: reason.trim(),
    });
    setReason('');
  };

  return (
    <Modal
      visible={open}
      transparent
      animationType={Platform.OS === 'web' ? 'none' : 'fade'}
      accessibilityLabel="Escalate Model / Driver"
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
            <Text style={[styles.title, { color: theme.text }]}>Escalate Model / Driver</Text>
            <Text style={[styles.hint, { color: theme.textMuted }]}>
              Single-track forward-only escalation for {workflowId} across codemod → flash → pro → claude.
            </Text>

            <Text style={[styles.label, { color: theme.text }]}>Target Escalation Rung</Text>
            <View style={styles.chipRow}>
              {DEFAULT_RUNGS.map((r) => {
                const active = targetRungId === r.id;
                return (
                  <Pressable
                    key={r.id || 'auto'}
                    accessibilityRole="button"
                    accessibilityState={{ selected: active }}
                    onPress={() => setTargetRungId(r.id)}
                    style={[
                      styles.chip,
                      {
                        borderColor: active ? theme.primary : theme.border,
                        backgroundColor: active ? theme.primary : theme.surfaceAlt,
                      },
                    ]}
                  >
                    <Text style={{ color: active ? theme.primaryText : theme.text, fontSize: 12, fontWeight: '600' }}>
                      {r.label}
                    </Text>
                  </Pressable>
                );
              })}
            </View>

            <Text style={[styles.label, { color: theme.text }]}>Budget Top-Up (cents USD)</Text>
            <TextInput
              value={budgetTopUp}
              onChangeText={setBudgetTopUp}
              keyboardType="numeric"
              accessibilityLabel="Budget top-up cents USD"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
            />

            <Text style={[styles.label, { color: theme.text }]}>Escalation Reason</Text>
            <TextInput
              value={reason}
              onChangeText={setReason}
              placeholder="Explain why higher rung is needed"
              placeholderTextColor={theme.textMuted}
              accessibilityLabel="Escalation reason"
              style={[styles.input, { borderColor: theme.border, color: theme.text }]}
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
                disabled={loading || !reason.trim()}
                onPress={() => void handleSubmit()}
                style={[
                  styles.primaryBtn,
                  { backgroundColor: loading || !reason.trim() ? theme.border : theme.primary },
                ]}
              >
                <Text style={{ color: theme.primaryText, fontWeight: '700' }}>Launch Escalated Run</Text>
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
