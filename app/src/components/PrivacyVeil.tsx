import React from 'react';
import { Platform, Pressable, StyleSheet, Text, View } from 'react-native';
import { useTheme } from '@/src/theme/tokens';

export interface PrivacyVeilProps {
  visible: boolean;
  locked: boolean;
  onUnlock: () => void | Promise<void>;
}

export function PrivacyVeil({ visible, locked, onUnlock }: PrivacyVeilProps) {
  const theme = useTheme();
  if (!visible && !locked) {
    return null;
  }

  return (
    <View
      accessibilityRole="alert"
      accessibilityLabel="Converge session protected"
      style={[styles.overlay, { backgroundColor: theme.bg }]}
    >
      <Text style={[styles.title, { color: theme.text }]}>Converge</Text>
      <Text style={[styles.subtitle, { color: theme.textMuted }]}>
        {locked ? 'Session locked after inactivity.' : 'Content hidden while app is inactive.'}
      </Text>
      {locked && Platform.OS !== 'web' ? (
        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Unlock with biometrics"
          onPress={() => void onUnlock()}
          style={[styles.btn, { backgroundColor: theme.primary }]}
        >
          <Text style={[styles.btnText, { color: theme.primaryText }]}>Unlock Session</Text>
        </Pressable>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create({
  overlay: {
    ...StyleSheet.absoluteFill,
    zIndex: 9999,
    alignItems: 'center',
    justifyContent: 'center',
    padding: 24,
    gap: 12,
  },
  title: {
    fontSize: 28,
    fontWeight: '700',
  },
  subtitle: {
    fontSize: 15,
    textAlign: 'center',
  },
  btn: {
    marginTop: 8,
    paddingHorizontal: 24,
    paddingVertical: 12,
    borderRadius: 10,
  },
  btnText: {
    fontSize: 15,
    fontWeight: '700',
  },
});
