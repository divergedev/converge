import React, { useRef, useState } from 'react';
import {
  PanResponder,
  Platform,
  Pressable,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { useTheme } from '@/src/theme/tokens';

export interface SlideToConfirmProps {
  label: string;
  confirmLabel?: string;
  requireReason?: boolean;
  reasonPlaceholder?: string;
  disabled?: boolean;
  danger?: boolean;
  busy?: boolean;
  onConfirm: (reason: string) => void | Promise<void>;
}

const THUMB_SIZE = 44;

async function triggerHaptic(): Promise<void> {
  if (Platform.OS === 'web') {
    return;
  }
  try {
    const Haptics = await import('expo-haptics');
    await Haptics.notificationAsync(Haptics.NotificationFeedbackType.Warning);
  } catch {
    // Ignore when haptics are unavailable (e.g., Simulator or Jest).
  }
}

export function SlideToConfirm({
  label,
  confirmLabel = 'Confirm',
  requireReason = false,
  reasonPlaceholder = 'Reason (required for audit log)',
  disabled = false,
  danger = true,
  busy = false,
  onConfirm,
}: SlideToConfirmProps) {
  const theme = useTheme();
  const [reason, setReason] = useState('');
  const [trackWidth, setTrackWidth] = useState(260);
  const [offsetX, setOffsetX] = useState(0);
  const maxSlide = Math.max(trackWidth - THUMB_SIZE - 8, 1);

  const reasonMissing = requireReason && reason.trim().length === 0;
  const isBlocked = disabled || busy || reasonMissing;

  const fireConfirm = () => {
    if (isBlocked) {
      return;
    }
    void triggerHaptic();
    const submitted = reason.trim();
    setOffsetX(0);
    void onConfirm(submitted);
  };

  const latestRef = useRef({ isBlocked, maxSlide, fireConfirm });
  latestRef.current = { isBlocked, maxSlide, fireConfirm };

  const panResponder = useRef(
    PanResponder.create({
      onStartShouldSetPanResponder: () => !latestRef.current.isBlocked,
      onMoveShouldSetPanResponder: (_, gs) => !latestRef.current.isBlocked && Math.abs(gs.dx) > 4,
      onPanResponderMove: (_, gs) => {
        const cur = latestRef.current;
        if (cur.isBlocked) {
          return;
        }
        setOffsetX(Math.max(0, Math.min(gs.dx, cur.maxSlide)));
      },
      onPanResponderRelease: (_, gs) => {
        const cur = latestRef.current;
        if (!cur.isBlocked && gs.dx >= cur.maxSlide * 0.8) {
          cur.fireConfirm();
        } else {
          setOffsetX(0);
        }
      },
      onPanResponderTerminate: () => setOffsetX(0),
    }),
  ).current;

  const accent = danger ? theme.danger : theme.primary;
  const bg = danger ? theme.dangerBg : theme.surfaceAlt;
  const fg = danger ? theme.dangerText : theme.text;

  return (
    <View style={styles.wrap}>
      {requireReason ? (
        <TextInput
          value={reason}
          onChangeText={setReason}
          placeholder={reasonPlaceholder}
          placeholderTextColor={theme.textMuted}
          editable={!disabled && !busy}
          accessibilityLabel={reasonPlaceholder}
          style={[
            styles.input,
            {
              backgroundColor: theme.surface,
              borderColor: theme.border,
              color: theme.text,
            },
          ]}
        />
      ) : null}

      <View
        onLayout={(e) => setTrackWidth(e.nativeEvent.layout.width)}
        style={[
          styles.track,
          {
            backgroundColor: bg,
            borderColor: isBlocked ? theme.border : accent,
            opacity: isBlocked ? 0.55 : 1,
          },
        ]}
      >
        {Platform.OS === 'web' ? (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={`${confirmLabel}: ${label}`}
            accessibilityState={{ disabled: isBlocked, busy }}
            disabled={isBlocked}
            onPress={fireConfirm}
            style={[styles.webBtn, { backgroundColor: isBlocked ? theme.border : accent }]}
          >
            <Text style={[styles.webBtnText, { color: isBlocked ? theme.textMuted : '#ffffff' }]}>
              {busy ? 'Working...' : `${confirmLabel}: ${label}`}
            </Text>
          </Pressable>
        ) : (
          <>
            <Text style={[styles.trackLabel, { color: fg }]} numberOfLines={1}>
              {busy ? 'Working...' : `Slide to ${label}`}
            </Text>
            <View
              {...panResponder.panHandlers}
              style={[
                styles.thumb,
                {
                  backgroundColor: accent,
                  transform: [{ translateX: offsetX }],
                },
              ]}
            >
              <Text style={styles.thumbGlyph}>{'>>'}</Text>
            </View>
            <Pressable
              accessibilityRole="button"
              accessibilityLabel={`${confirmLabel}: ${label}`}
              accessibilityState={{ disabled: isBlocked, busy }}
              disabled={isBlocked}
              onPress={fireConfirm}
              style={styles.a11yAction}
            >
              <Text style={styles.a11yHidden}>{confirmLabel}</Text>
            </Pressable>
          </>
        )}
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  wrap: {
    gap: 8,
  },
  input: {
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 10,
    fontSize: 14,
  },
  track: {
    height: 52,
    borderRadius: 999,
    borderWidth: 1,
    justifyContent: 'center',
    paddingHorizontal: 4,
    overflow: 'hidden',
  },
  trackLabel: {
    textAlign: 'center',
    fontSize: 13,
    fontWeight: '600',
    paddingLeft: 48,
    paddingRight: 16,
  },
  thumb: {
    position: 'absolute',
    left: 4,
    width: THUMB_SIZE,
    height: THUMB_SIZE,
    borderRadius: THUMB_SIZE / 2,
    alignItems: 'center',
    justifyContent: 'center',
  },
  thumbGlyph: {
    color: '#ffffff',
    fontWeight: '800',
    fontSize: 14,
  },
  webBtn: {
    height: 44,
    borderRadius: 999,
    alignItems: 'center',
    justifyContent: 'center',
    paddingHorizontal: 18,
  },
  webBtnText: {
    fontSize: 14,
    fontWeight: '700',
  },
  a11yAction: {
    position: 'absolute',
    right: 8,
    paddingHorizontal: 6,
    paddingVertical: 4,
  },
  a11yHidden: {
    fontSize: 11,
    opacity: 0.01,
  },
});
