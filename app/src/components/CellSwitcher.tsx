import React, { useEffect, useId, useRef, useState } from 'react';
import { Linking, Platform, Pressable, StyleSheet, Text, View } from 'react-native';
import { isSafeHttpUrl } from '@/src/api/errors';
import { CellPill } from '@/src/components/CellPill';
import type { StudioCellInfo } from '@/src/gen/converge/v1/auth_pb';
import { regionBadgeColors, useTheme } from '@/src/theme/tokens';
import type { CellConfig } from '@/src/types/cell';

export interface CellSwitcherProps {
  currentRegion: string;
  currentDisplayName?: string;
  cells: StudioCellInfo[];
  activeCell: CellConfig | null;
  onPressPair: () => void;
}

export function filterValidStudioCells(cells: StudioCellInfo[]): StudioCellInfo[] {
  return cells.filter(
    (c) => c.current || (Boolean(c.studioUrl) && isSafeHttpUrl(c.studioUrl)),
  );
}

export function CellSwitcher({
  currentRegion,
  currentDisplayName,
  cells,
  activeCell,
  onPressPair,
}: CellSwitcherProps) {
  const theme = useTheme();
  const [open, setOpen] = useState(false);
  const menuId = useId();
  const wrapperRef = useRef<View | null>(null);
  const triggerRef = useRef<View | null>(null);

  const validCells = filterValidStudioCells(cells);
  const displayLabel = currentDisplayName || currentRegion || activeCell?.displayName || 'single-cell';
  const regionForColor = currentRegion || activeCell?.cellRegion || 'us';
  const colors = regionBadgeColors(regionForColor, theme.isDark);

  useEffect(() => {
    if (!open || Platform.OS !== 'web' || typeof document === 'undefined') {
      return;
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpen(false);
        const trig = triggerRef.current as unknown as HTMLElement | null;
        trig?.focus?.();
      }
    };
    const onMouseDown = (e: MouseEvent) => {
      const node = wrapperRef.current as unknown as HTMLElement | null;
      if (node && typeof node.contains === 'function' && !node.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener('keydown', onKeyDown);
    document.addEventListener('mousedown', onMouseDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      document.removeEventListener('mousedown', onMouseDown);
    };
  }, [open]);

  // On native, delegate to paired-cell pill -> /pair screen.
  if (Platform.OS !== 'web') {
    return <CellPill cell={activeCell} onPress={onPressPair} />;
  }

  // On web single-cell, render a clean region badge (never "UNPAIRED" on same-origin session).
  if (validCells.length <= 1) {
    return (
      <View
        accessibilityLabel={`Region: ${displayLabel}`}
        style={[
          styles.pill,
          { backgroundColor: colors.bg, borderColor: theme.border },
        ]}
      >
        <View style={[styles.dot, { backgroundColor: colors.fg }]} />
        <Text style={[styles.text, { color: colors.fg }]} numberOfLines={1}>
          Region: {displayLabel}
        </Text>
      </View>
    );
  }

  const webTriggerProps = {
    'aria-haspopup': 'menu' as const,
    'aria-expanded': open,
    'aria-controls': open ? menuId : undefined,
  };

  return (
    <View ref={wrapperRef} style={styles.wrapper}>
      <Pressable
        ref={triggerRef}
        accessibilityRole="button"
        accessibilityLabel={`Region: ${displayLabel}. Switch cell.`}
        onPress={() => setOpen((prev) => !prev)}
        style={({ pressed }) => [
          styles.pill,
          {
            backgroundColor: colors.bg,
            borderColor: theme.border,
            opacity: pressed ? 0.85 : 1,
          },
        ]}
        {...(Platform.OS === 'web' ? (webTriggerProps as object) : {})}
      >
        <View style={[styles.dot, { backgroundColor: colors.fg }]} />
        <Text style={[styles.text, { color: colors.fg }]} numberOfLines={1}>
          Region: {displayLabel} {open ? '▴' : '▾'}
        </Text>
      </Pressable>

      {open ? (
        <View
          nativeID={menuId}
          accessibilityRole="menu"
          style={[
            styles.menu,
            { backgroundColor: theme.surface, borderColor: theme.border },
          ]}
        >
          {validCells.map((cell) => {
            const label = cell.displayName || cell.region;
            if (cell.current) {
              return (
                <Pressable
                  key={`cell-${cell.region}`}
                  accessibilityRole="menuitem"
                  accessibilityState={{ selected: true }}
                  onPress={() => setOpen(false)}
                  style={[styles.menuItem, { backgroundColor: theme.surfaceAlt }]}
                >
                  <Text style={[styles.menuText, { color: theme.text, fontWeight: '700' }]}>
                    ✓ {label} (current)
                  </Text>
                </Pressable>
              );
            }
            return (
              <Pressable
                key={`cell-${cell.region}`}
                accessibilityRole="menuitem"
                onPress={() => {
                  setOpen(false);
                  if (isSafeHttpUrl(cell.studioUrl)) {
                    void Linking.openURL(cell.studioUrl);
                  }
                }}
                style={({ pressed }) => [
                  styles.menuItem,
                  pressed ? { backgroundColor: theme.surfaceAlt } : undefined,
                ]}
              >
                <Text style={[styles.menuText, { color: theme.primary }]}>
                  {label} ↗
                </Text>
              </Pressable>
            );
          })}
        </View>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create({
  wrapper: {
    position: 'relative',
    zIndex: 40,
  },
  pill: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderRadius: 999,
    borderWidth: 1,
    maxWidth: 280,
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
  menu: {
    position: 'absolute',
    top: '100%',
    left: 0,
    marginTop: 6,
    minWidth: 220,
    borderWidth: 1,
    borderRadius: 10,
    paddingVertical: 4,
    shadowColor: '#000000',
    shadowOpacity: 0.16,
    shadowRadius: 12,
    shadowOffset: { width: 0, height: 6 },
    elevation: 6,
    zIndex: 50,
  },
  menuItem: {
    paddingHorizontal: 12,
    paddingVertical: 9,
  },
  menuText: {
    fontSize: 13,
  },
});
