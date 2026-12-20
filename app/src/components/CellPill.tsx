import React from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import { regionBadgeColors, useTheme } from '@/src/theme/tokens';
import type { CellConfig } from '@/src/types/cell';

export interface CellPillProps {
  cell: CellConfig | null;
  onPress: () => void;
}

export function CellPill({ cell, onPress }: CellPillProps) {
  const theme = useTheme();
  const region = cell?.cellRegion ?? 'unpaired';
  const label = cell ? `${region.toUpperCase()} · ${cell.displayName}` : 'Pair Cell';
  const colors = regionBadgeColors(region, theme.isDark);

  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={`Active cell ${label}. Switch or pair cell.`}
      onPress={onPress}
      style={({ pressed }) => [
        styles.pill,
        {
          backgroundColor: colors.bg,
          borderColor: theme.border,
          opacity: pressed ? 0.8 : 1,
        },
      ]}
    >
      <View style={[styles.dot, { backgroundColor: colors.fg }]} />
      <Text style={[styles.text, { color: colors.fg }]} numberOfLines={1}>
        {label}
      </Text>
    </Pressable>
  );
}

const styles = StyleSheet.create({
  pill: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderRadius: 999,
    borderWidth: 1,
    maxWidth: 260,
  },
  dot: {
    width: 8,
    height: 8,
    borderRadius: 4,
  },
  text: {
    fontSize: 12,
    fontWeight: '600',
  },
});
