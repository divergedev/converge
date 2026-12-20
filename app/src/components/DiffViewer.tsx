import React, { useState } from 'react';
import { Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import type { CommentOnChangeResponse, RunDiff } from '@/src/gen/converge/v1/studio_pb';
import { useTheme, type ThemeTokens } from '@/src/theme/tokens';

export type DiffLineKind = 'add' | 'del' | 'hunk' | 'meta' | 'ctx';

export interface CommentOnChangeInput {
  workflowId: string;
  filePath: string;
  line: number;
  body: string;
  expectedHeadSha: string;
  requestChanges: boolean;
}

export interface DiffViewerProps {
  workflowId: string;
  diff: RunDiff;
  canComment: boolean;
  commentHint?: string;
  loading: boolean;
  onLoadFullDiff?: () => void;
  onCommentOnChange?: (input: CommentOnChangeInput) => Promise<CommentOnChangeResponse | undefined>;
}

export function classifyDiffLine(line: string): DiffLineKind {
  if (line.startsWith('@@')) {
    return 'hunk';
  }
  if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('diff ') || line.startsWith('index ')) {
    return 'meta';
  }
  if (line.startsWith('+')) {
    return 'add';
  }
  if (line.startsWith('-')) {
    return 'del';
  }
  return 'ctx';
}

function lineColors(kind: DiffLineKind, theme: ThemeTokens): { bg: string; fg: string } {
  switch (kind) {
    case 'add':
      return { bg: theme.okBg, fg: theme.okText };
    case 'del':
      return { bg: theme.dangerBg, fg: theme.dangerText };
    case 'hunk':
      return theme.isDark
        ? { bg: '#172554', fg: '#bfdbfe' }
        : { bg: '#dbeafe', fg: '#1e3a8a' };
    case 'meta':
      return theme.isDark
        ? { bg: '#1e293b', fg: '#cbd5e1' }
        : { bg: '#f1f5f9', fg: '#334155' };
    default:
      return { bg: 'transparent', fg: theme.text };
  }
}

export function DiffViewer({
  workflowId,
  diff,
  canComment,
  commentHint,
  loading,
  onLoadFullDiff,
  onCommentOnChange,
}: DiffViewerProps) {
  const theme = useTheme();
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [openFilePath, setOpenFilePath] = useState('');
  const [lineInput, setLineInput] = useState('');
  const [bodyInput, setBodyInput] = useState('');
  const [requestChanges, setRequestChanges] = useState(false);
  const [bodyError, setBodyError] = useState('');
  const [statusByFile, setStatusByFile] = useState<Record<string, string>>({});

  const toggleFile = (path: string) => {
    setCollapsed((prev) => ({ ...prev, [path]: !prev[path] }));
  };

  const openComposer = (path: string) => {
    if (openFilePath === path) {
      setOpenFilePath('');
      return;
    }
    setOpenFilePath(path);
    setLineInput('');
    setBodyInput('');
    setRequestChanges(false);
    setBodyError('');
  };

  const handleSubmit = async (filePath: string) => {
    const trimmed = bodyInput.trim();
    if (!trimmed) {
      setBodyError('Enter a review comment before submitting.');
      return;
    }
    setBodyError('');
    if (!onCommentOnChange) {
      return;
    }
    const parsedLine = Number.parseInt(lineInput, 10);
    const res = await onCommentOnChange({
      workflowId,
      filePath,
      line: Number.isFinite(parsedLine) && parsedLine > 0 ? parsedLine : 0,
      body: trimmed,
      expectedHeadSha: diff.headSha || '',
      requestChanges,
    });
    if (res) {
      setStatusByFile((prev) => ({
        ...prev,
        [filePath]: res.message || (res.postedToVcs ? 'Comment posted to VCS.' : 'Comment recorded in Studio.'),
      }));
      setOpenFilePath('');
      setBodyInput('');
      setLineInput('');
      setRequestChanges(false);
      setBodyError('');
    }
  };

  return (
    <View style={styles.root}>
      <View style={styles.headerRow}>
        <Text style={[styles.meta, { color: theme.textMuted }]}>
          Base: {diff.baseSha || '—'} → Head: {diff.headSha || '—'} ({diff.totalFiles} files)
        </Text>
        {diff.truncated && onLoadFullDiff ? (
          <Pressable
            accessibilityRole="button"
            onPress={onLoadFullDiff}
            style={[styles.secondaryBtn, { borderColor: theme.primary }]}
          >
            <Text style={{ color: theme.primary, fontSize: 12, fontWeight: '600' }}>
              Load full diff
            </Text>
          </Pressable>
        ) : null}
      </View>

      {diff.files.map((f) => {
        const isCollapsed = Boolean(collapsed[f.path]);
        const lines = f.patch ? f.patch.split('\n') : [];
        const isComposerOpen = openFilePath === f.path;
        const fileStatus = statusByFile[f.path];

        return (
          <View
            key={f.path}
            style={[styles.fileCard, { borderColor: theme.border, backgroundColor: theme.surface }]}
          >
            <Pressable
              accessibilityRole="button"
              accessibilityState={{ expanded: !isCollapsed }}
              accessibilityLabel={`Toggle diff for ${f.path}`}
              onPress={() => toggleFile(f.path)}
              style={[styles.fileHeader, { backgroundColor: theme.surfaceAlt, borderBottomColor: theme.border }]}
            >
              <Text style={[styles.filePath, { color: theme.text }]} numberOfLines={1}>
                {isCollapsed ? '▸' : '▾'} {f.path}
              </Text>
              <View style={styles.statsRow}>
                <View style={[styles.pill, { backgroundColor: theme.surface, borderColor: theme.border }]}>
                  <Text style={[styles.pillText, { color: theme.textMuted }]}>{f.status || 'modified'}</Text>
                </View>
                <View style={[styles.pill, { backgroundColor: theme.okBg, borderColor: theme.ok }]}>
                  <Text style={[styles.pillText, { color: theme.okText }]}>+{f.additions}</Text>
                </View>
                <View style={[styles.pill, { backgroundColor: theme.dangerBg, borderColor: theme.danger }]}>
                  <Text style={[styles.pillText, { color: theme.dangerText }]}>-{f.deletions}</Text>
                </View>
              </View>
            </Pressable>

            {!isCollapsed ? (
              <View style={styles.fileBody}>
                {f.patch ? (
                  <ScrollView horizontal showsHorizontalScrollIndicator>
                    <View accessibilityLabel={`Patch for ${f.path}`} style={styles.patchBlock}>
                      {lines.map((line, idx) => {
                        const kind = classifyDiffLine(line);
                        const c = lineColors(kind, theme);
                        return (
                          <Text
                            key={`${f.path}-${idx}`}
                            style={[styles.diffLine, { backgroundColor: c.bg, color: c.fg }]}
                          >
                            {line || ' '}
                          </Text>
                        );
                      })}
                    </View>
                  </ScrollView>
                ) : (
                  <Text style={[styles.meta, { color: theme.textMuted }]}>(no diff snippet)</Text>
                )}

                {f.truncated ? (
                  <Text style={[styles.meta, { color: theme.warnText }]}>
                    Patch output was truncated at server bounds.
                  </Text>
                ) : null}

                {onCommentOnChange ? (
                  <View style={styles.commentControls}>
                    <Pressable
                      accessibilityRole="button"
                      accessibilityState={{ disabled: !canComment || loading, expanded: isComposerOpen }}
                      disabled={!canComment || loading}
                      onPress={() => openComposer(f.path)}
                      style={[
                        styles.secondaryBtn,
                        {
                          borderColor: !canComment ? theme.border : theme.primary,
                          opacity: !canComment || loading ? 0.5 : 1,
                        },
                      ]}
                    >
                      <Text style={{ color: !canComment ? theme.textMuted : theme.primary, fontSize: 12, fontWeight: '600' }}>
                        Comment on file
                      </Text>
                    </Pressable>
                    {!canComment && commentHint ? (
                      <Text style={[styles.meta, { color: theme.textMuted }]}>{commentHint}</Text>
                    ) : null}
                    {fileStatus ? (
                      <Text accessibilityLiveRegion="polite" style={[styles.meta, { color: theme.okText }]}>
                        {fileStatus}
                      </Text>
                    ) : null}
                  </View>
                ) : null}

                {isComposerOpen && onCommentOnChange ? (
                  <View style={[styles.composer, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}>
                    <Text style={[styles.composerHeading, { color: theme.text }]}>
                      Review comment on {f.path}
                    </Text>

                    <TextInput
                      value={lineInput}
                      onChangeText={setLineInput}
                      keyboardType="numeric"
                      placeholder="Line number (optional)"
                      placeholderTextColor={theme.textMuted}
                      accessibilityLabel={`Line number for comment on ${f.path}`}
                      style={[styles.input, { borderColor: theme.border, backgroundColor: theme.surface, color: theme.text }]}
                    />

                    <TextInput
                      value={bodyInput}
                      onChangeText={(text) => {
                        setBodyInput(text);
                        if (bodyError && text.trim()) {
                          setBodyError('');
                        }
                      }}
                      multiline
                      placeholder="Review comment..."
                      placeholderTextColor={theme.textMuted}
                      accessibilityLabel={`Review comment for ${f.path}`}
                      style={[
                        styles.textarea,
                        {
                          borderColor: bodyError ? theme.danger : theme.border,
                          backgroundColor: theme.surface,
                          color: theme.text,
                        },
                      ]}
                    />

                    {bodyError ? (
                      <Text accessibilityRole="alert" style={{ color: theme.danger, fontSize: 12 }}>
                        {bodyError}
                      </Text>
                    ) : null}

                    <Pressable
                      accessibilityRole="checkbox"
                      accessibilityState={{ checked: requestChanges }}
                      aria-checked={requestChanges}
                      onPress={() => setRequestChanges((prev) => !prev)}
                      style={styles.checkboxRow}
                    >
                      <View
                        style={[
                          styles.checkboxBox,
                          {
                            borderColor: requestChanges ? theme.primary : theme.border,
                            backgroundColor: requestChanges ? theme.primary : theme.surface,
                          },
                        ]}
                      >
                        {requestChanges ? (
                          <Text style={{ color: theme.primaryText, fontSize: 11, fontWeight: '700' }}>✓</Text>
                        ) : null}
                      </View>
                      <Text style={{ color: theme.text, fontSize: 13 }}>Request changes</Text>
                    </Pressable>

                    <View style={styles.actionRow}>
                      <Pressable
                        accessibilityRole="button"
                        disabled={loading}
                        onPress={() => void handleSubmit(f.path)}
                        style={[styles.primaryBtn, { backgroundColor: theme.primary, opacity: loading ? 0.6 : 1 }]}
                      >
                        <Text style={{ color: theme.primaryText, fontWeight: '700', fontSize: 13 }}>
                          Post comment
                        </Text>
                      </Pressable>
                      <Pressable
                        accessibilityRole="button"
                        onPress={() => setOpenFilePath('')}
                        style={[styles.secondaryBtn, { borderColor: theme.border }]}
                      >
                        <Text style={{ color: theme.text, fontWeight: '600', fontSize: 13 }}>Cancel</Text>
                      </Pressable>
                    </View>
                  </View>
                ) : null}
              </View>
            ) : null}
          </View>
        );
      })}
    </View>
  );
}

const styles = StyleSheet.create({
  root: {
    gap: 10,
  },
  headerRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: 8,
  },
  meta: {
    fontSize: 12,
  },
  fileCard: {
    borderWidth: 1,
    borderRadius: 10,
    overflow: 'hidden',
  },
  fileHeader: {
    paddingHorizontal: 12,
    paddingVertical: 10,
    borderBottomWidth: 1,
    flexDirection: 'row',
    flexWrap: 'wrap',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: 8,
  },
  filePath: {
    fontSize: 13,
    fontWeight: '700',
    flexShrink: 1,
  },
  statsRow: {
    flexDirection: 'row',
    gap: 6,
  },
  pill: {
    borderWidth: 1,
    borderRadius: 999,
    paddingHorizontal: 7,
    paddingVertical: 2,
  },
  pillText: {
    fontSize: 11,
    fontWeight: '700',
  },
  fileBody: {
    padding: 10,
    gap: 8,
  },
  patchBlock: {
    minWidth: '100%',
  },
  diffLine: {
    fontFamily: 'monospace',
    fontSize: 12,
    lineHeight: 18,
    paddingHorizontal: 6,
  },
  commentControls: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    alignItems: 'center',
    gap: 8,
  },
  composer: {
    borderWidth: 1,
    borderRadius: 8,
    padding: 10,
    gap: 8,
  },
  composerHeading: {
    fontSize: 13,
    fontWeight: '700',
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
    minHeight: 72,
    fontSize: 13,
    textAlignVertical: 'top',
  },
  checkboxRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
  },
  checkboxBox: {
    width: 18,
    height: 18,
    borderWidth: 1,
    borderRadius: 4,
    alignItems: 'center',
    justifyContent: 'center',
  },
  actionRow: {
    flexDirection: 'row',
    gap: 8,
    flexWrap: 'wrap',
  },
  primaryBtn: {
    borderRadius: 8,
    paddingHorizontal: 14,
    paddingVertical: 8,
  },
  secondaryBtn: {
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 6,
    alignSelf: 'flex-start',
  },
});
