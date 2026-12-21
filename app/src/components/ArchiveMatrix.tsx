import React from 'react';
import { Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import type { AttemptCellSummary } from '@/src/gen/converge/v1/converge_pb';
import { useTheme } from '@/src/theme/tokens';

export interface ArchiveMatrixProps {
  cells: AttemptCellSummary[];
  canPromote: boolean;
  canSteer: boolean;
  loading?: boolean;
  onPromoteCell?: (cellId: string) => void;
  onForkFromCell?: (cellId: string) => void;
}

export function ArchiveMatrix({
  cells,
  canPromote,
  canSteer,
  loading = false,
  onPromoteCell,
  onForkFromCell,
}: ArchiveMatrixProps) {
  const theme = useTheme();
  if (cells.length === 0) {
    return null;
  }

  const aliasesByCanonical = new Map<string, string[]>();
  const canonical: AttemptCellSummary[] = [];
  for (const c of cells) {
    if (c.aliasOf) {
      const list = aliasesByCanonical.get(c.aliasOf) ?? [];
      list.push(c.strategy || c.cellId.slice(0, 8));
      aliasesByCanonical.set(c.aliasOf, list);
    } else {
      canonical.push(c);
    }
  }

  return (
    <View style={[styles.card, { borderColor: theme.border, backgroundColor: theme.surface }]}>
      <Text style={[styles.heading, { color: theme.text }]}>
        Attempt Archive ({canonical.length})
      </Text>
      <ScrollView horizontal showsHorizontalScrollIndicator>
        <View style={styles.row}>
          {canonical.map((c) => {
            const aliases = aliasesByCanonical.get(c.cellId) ?? [];
            const promotable =
              canPromote &&
              Boolean(onPromoteCell) &&
              (c.status === 'CANDIDATE' || c.status === 'VERIFIED');
            const forkable = canSteer && Boolean(onForkFromCell) && c.status !== 'STALE_BASE';
            return (
              <View
                key={c.cellId}
                style={[styles.cell, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}
              >
                <Text style={[styles.strategy, { color: theme.text }]}>
                  {c.strategy || 'minimal_fix'} · {c.modelRung || 'default'}#g{c.dispatchSeq || 1}
                </Text>
                <Text style={[styles.meta, { color: theme.textMuted }]}>
                  {c.status} · {c.diffLines} lines · {c.spendCents}¢
                </Text>
                {aliases.length > 0 ? (
                  <Text style={[styles.meta, { color: theme.textMuted }]}>
                    alias: {aliases.join(', ')}
                  </Text>
                ) : null}
                <View style={styles.actions}>
                  {promotable ? (
                    <Pressable
                      disabled={loading}
                      onPress={() => onPromoteCell?.(c.cellId)}
                      style={[styles.btn, { borderColor: theme.primary }]}
                    >
                      <Text style={{ color: theme.primary, fontSize: 12, fontWeight: '600' }}>
                        Promote
                      </Text>
                    </Pressable>
                  ) : null}
                  {forkable ? (
                    <Pressable
                      disabled={loading}
                      onPress={() => onForkFromCell?.(c.cellId)}
                      style={[styles.btn, { borderColor: theme.border }]}
                    >
                      <Text style={{ color: theme.text, fontSize: 12, fontWeight: '600' }}>
                        Fork
                      </Text>
                    </Pressable>
                  ) : null}
                </View>
              </View>
            );
          })}
        </View>
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  card: { borderWidth: 1, borderRadius: 12, padding: 12, gap: 8 },
  heading: { fontSize: 14, fontWeight: '700' },
  row: { flexDirection: 'row', gap: 8 },
  cell: { borderWidth: 1, borderRadius: 8, padding: 10, gap: 4, minWidth: 190 },
  strategy: { fontSize: 12, fontWeight: '700' },
  meta: { fontSize: 11 },
  actions: { flexDirection: 'row', gap: 6, marginTop: 4 },
  btn: { borderWidth: 1, borderRadius: 6, paddingHorizontal: 8, paddingVertical: 4 },
});
