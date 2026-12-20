import React from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import type { ParsedConvergeError } from '@/src/api/errors';
import { useTheme } from '@/src/theme/tokens';

export interface ConnectionBannerProps {
  error: ParsedConvergeError | null;
  onAction?: () => void;
  onDismiss?: () => void;
}

export function ConnectionBanner({ error, onAction, onDismiss }: ConnectionBannerProps) {
  const theme = useTheme();
  if (!error) {
    return null;
  }

  const isWarn =
    error.kind === 'FRESH_AUTH_REQUIRED' ||
    error.kind === 'PASSKEY_REQUIRED' ||
    error.kind === 'RATE_LIMITED' ||
    error.kind === 'UNAUTHENTICATED';
  const bg = isWarn ? theme.warnBg : theme.dangerBg;
  const fg = isWarn ? theme.warnText : theme.dangerText;
  const border = isWarn ? theme.warn : theme.danger;

  let actionLabel: string | null = null;
  if (error.requiresPasskey) {
    actionLabel = 'Verify Passkey';
  } else if (error.requiresStepUp) {
    actionLabel = 'Re-authenticate';
  } else if (error.retryable) {
    actionLabel = 'Retry';
  }

  return (
    <View
      accessibilityRole="alert"
      style={[styles.banner, { backgroundColor: bg, borderColor: border }]}
    >
      <View style={styles.copy}>
        <Text style={[styles.code, { color: fg }]}>{error.kind}</Text>
        <Text style={[styles.message, { color: fg }]}>{error.message}</Text>
      </View>
      <View style={styles.actions}>
        {actionLabel && onAction ? (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={actionLabel}
            onPress={onAction}
            style={[styles.btn, { borderColor: border, backgroundColor: theme.surface }]}
          >
            <Text style={[styles.btnText, { color: theme.text }]}>{actionLabel}</Text>
          </Pressable>
        ) : null}
        {onDismiss ? (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel="Dismiss alert"
            onPress={onDismiss}
            style={styles.dismiss}
          >
            <Text style={[styles.btnText, { color: fg }]}>Dismiss</Text>
          </Pressable>
        ) : null}
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  banner: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 10,
    paddingHorizontal: 14,
    paddingVertical: 10,
    borderWidth: 1,
    borderRadius: 10,
    marginBottom: 12,
  },
  copy: {
    flex: 1,
    minWidth: 200,
    gap: 2,
  },
  code: {
    fontSize: 12,
    fontWeight: '700',
    letterSpacing: 0.4,
  },
  message: {
    fontSize: 13,
  },
  actions: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
  },
  btn: {
    paddingHorizontal: 12,
    paddingVertical: 6,
    borderRadius: 8,
    borderWidth: 1,
  },
  btnText: {
    fontSize: 12,
    fontWeight: '600',
  },
  dismiss: {
    paddingHorizontal: 8,
    paddingVertical: 6,
  },
});
