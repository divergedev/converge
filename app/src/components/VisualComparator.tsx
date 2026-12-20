import React, { useState } from 'react';
import {
  Image,
  Linking,
  Pressable,
  StyleSheet,
  Text,
  TextInput,
  View,
  type GestureResponderEvent,
  type LayoutChangeEvent,
} from 'react-native';
import { bytesToBase64, isSafeHttpUrl } from '@/src/api/errors';
import type { RunArtifact } from '@/src/gen/converge/v1/studio_pb';
import { useTheme } from '@/src/theme/tokens';
import {
  clampPercent,
  computeContainedImageRect,
  formatAnchorRef,
  mapTapToContainedImagePercent,
} from '@/src/utils/coordinates';

export { clampPercent, formatAnchorRef, mapTapToContainedImagePercent };

export interface AnnotateScreenshotInput {
  missionId: string;
  workflowId: string;
  anchorRef: string;
  body: string;
  alsoSteer: boolean;
  expectedHeadSha: string;
}

export interface VisualComparatorProps {
  workflowId: string;
  missionId?: string;
  previewUrl?: string;
  expectedHeadSha?: string;
  designSpecArtifact?: RunArtifact;
  previewArtifact?: RunArtifact;
  canSteerTask?: boolean;
  loading: boolean;
  onAnnotateScreenshot?: (input: AnnotateScreenshotInput) => Promise<void>;
}

export function isRasterArtifact(art?: RunArtifact): art is RunArtifact {
  return Boolean(art && (art.contentType === 'image/png' || art.contentType === 'image/webp'));
}

export function VisualComparator({
  workflowId,
  missionId = '',
  previewUrl = '',
  expectedHeadSha = '',
  designSpecArtifact,
  previewArtifact,
  canSteerTask = false,
  loading,
  onAnnotateScreenshot,
}: VisualComparatorProps) {
  const theme = useTheme();
  const [compareMode, setCompareMode] = useState<'side-by-side' | 'split'>('side-by-side');
  const [splitPct, setSplitPct] = useState(50);
  const [pinX, setPinX] = useState(50);
  const [pinY, setPinY] = useState(50);
  const [pinPlaced, setPinPlaced] = useState(false);
  const [noteBody, setNoteBody] = useState('');
  const [alsoSteer, setAlsoSteer] = useState(false);
  const [stageSize, setStageSize] = useState({ width: 0, height: 0 });
  const [previewNatural, setPreviewNatural] = useState({ width: 0, height: 0 });
  const [splitFrameWidth, setSplitFrameWidth] = useState(0);

  const hasDesign = isRasterArtifact(designSpecArtifact);
  const hasPreview = isRasterArtifact(previewArtifact);
  const previewSrc = hasPreview
    ? `data:${previewArtifact.contentType};base64,${bytesToBase64(previewArtifact.data)}`
    : '';
  const designSrc = hasDesign
    ? `data:${designSpecArtifact.contentType};base64,${bytesToBase64(designSpecArtifact.data)}`
    : '';

  const anchorRef = formatAnchorRef(previewArtifact?.artifactId, pinX, pinY);

  const handleStageLayout = (e: LayoutChangeEvent) => {
    const { width, height } = e.nativeEvent.layout;
    setStageSize({ width, height });
  };

  const handleStagePress = (e: GestureResponderEvent) => {
    if (stageSize.width <= 0 || stageSize.height <= 0) {
      return;
    }
    const { x, y } = mapTapToContainedImagePercent(
      e.nativeEvent.locationX,
      e.nativeEvent.locationY,
      stageSize.width,
      stageSize.height,
      previewNatural.width,
      previewNatural.height,
    );
    setPinX(x);
    setPinY(y);
    setPinPlaced(true);
  };

  const containedRect = computeContainedImageRect(
    stageSize.width,
    stageSize.height,
    previewNatural.width,
    previewNatural.height,
  );
  const pinStyle =
    containedRect.width > 0 && containedRect.height > 0
      ? {
          left: containedRect.left + (pinX / 100) * containedRect.width,
          top: containedRect.top + (pinY / 100) * containedRect.height,
        }
      : {
          left: `${pinX}%` as const,
          top: `${pinY}%` as const,
        };

  const handleSubmit = async () => {
    const trimmed = noteBody.trim();
    if (!onAnnotateScreenshot || !trimmed) {
      return;
    }
    await onAnnotateScreenshot({
      missionId,
      workflowId,
      anchorRef,
      body: trimmed,
      alsoSteer: alsoSteer && canSteerTask,
      expectedHeadSha,
    });
    setNoteBody('');
  };

  return (
    <View
      accessibilityLabel="Visual comparator and screenshot annotation"
      style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}
    >
      <View style={styles.headerRow}>
        <Text style={[styles.sectionHeading, { color: theme.text }]}>Visual Comparator</Text>
        <View style={styles.actionRow}>
          <Pressable
            accessibilityRole="button"
            accessibilityState={{ selected: compareMode === 'side-by-side' }}
            onPress={() => setCompareMode('side-by-side')}
            style={[
              styles.modeBtn,
              {
                borderColor: compareMode === 'side-by-side' ? theme.primary : theme.border,
                backgroundColor: compareMode === 'side-by-side' ? theme.primary : theme.surfaceAlt,
              },
            ]}
          >
            <Text
              style={{
                color: compareMode === 'side-by-side' ? theme.primaryText : theme.text,
                fontSize: 12,
                fontWeight: '600',
              }}
            >
              Side-by-Side
            </Text>
          </Pressable>
          <Pressable
            accessibilityRole="button"
            accessibilityState={{ selected: compareMode === 'split' }}
            onPress={() => setCompareMode('split')}
            style={[
              styles.modeBtn,
              {
                borderColor: compareMode === 'split' ? theme.primary : theme.border,
                backgroundColor: compareMode === 'split' ? theme.primary : theme.surfaceAlt,
              },
            ]}
          >
            <Text
              style={{
                color: compareMode === 'split' ? theme.primaryText : theme.text,
                fontSize: 12,
                fontWeight: '600',
              }}
            >
              Split
            </Text>
          </Pressable>
          {isSafeHttpUrl(previewUrl) ? (
            <Pressable
              accessibilityRole="link"
              onPress={() => void Linking.openURL(previewUrl)}
              style={[styles.modeBtn, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}
            >
              <Text style={{ color: theme.primary, fontSize: 12, fontWeight: '600' }}>
                Open Live Preview ↗
              </Text>
            </Pressable>
          ) : null}
        </View>
      </View>

      {compareMode === 'split' && hasDesign && hasPreview ? (
        <View style={{ gap: 8 }}>
          <View style={styles.splitControls}>
            <Text style={[styles.meta, { color: theme.textMuted }]}>Split Position ({splitPct}%)</Text>
            <View style={styles.actionRow}>
              <Pressable
                accessibilityRole="button"
                accessibilityLabel="Decrease split position by 10 percent"
                onPress={() => setSplitPct((p) => clampPercent(p - 10, 10, 90))}
                style={[styles.stepBtn, { borderColor: theme.border }]}
              >
                <Text style={{ color: theme.text, fontWeight: '700' }}>-10%</Text>
              </Pressable>
              <TextInput
                value={String(splitPct)}
                keyboardType="numeric"
                accessibilityLabel="Split position percentage"
                onChangeText={(t) => setSplitPct(clampPercent(Number.parseInt(t, 10), 10, 90))}
                style={[styles.numInput, { borderColor: theme.border, color: theme.text }]}
              />
              <Pressable
                accessibilityRole="button"
                accessibilityLabel="Increase split position by 10 percent"
                onPress={() => setSplitPct((p) => clampPercent(p + 10, 10, 90))}
                style={[styles.stepBtn, { borderColor: theme.border }]}
              >
                <Text style={{ color: theme.text, fontWeight: '700' }}>+10%</Text>
              </Pressable>
            </View>
          </View>
          <View
            onLayout={(e) => setSplitFrameWidth(e.nativeEvent.layout.width)}
            style={[styles.splitFrame, { borderColor: theme.border }]}
          >
            <Image
              source={{ uri: previewSrc }}
              resizeMode="contain"
              accessibilityLabel={`${previewArtifact.name || previewArtifact.artifactId} preview render for ${workflowId}`}
              style={styles.splitImage}
            />
            <View style={[styles.splitOverlay, { width: `${splitPct}%`, borderRightColor: theme.primary }]}>
              <Image
                source={{ uri: designSrc }}
                resizeMode="contain"
                accessibilityLabel={`${designSpecArtifact.name || designSpecArtifact.artifactId} pinned design spec`}
                style={[styles.splitImage, splitFrameWidth > 0 ? { width: splitFrameWidth } : undefined]}
              />
            </View>
          </View>
        </View>
      ) : (
        <View style={styles.grid}>
          <View style={[styles.pane, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}>
            <Text style={[styles.paneTitle, { color: theme.text }]}>Design Spec</Text>
            {hasDesign ? (
              <View style={{ gap: 6 }}>
                <Image
                  source={{ uri: designSrc }}
                  resizeMode="contain"
                  accessibilityLabel={`${designSpecArtifact.name || designSpecArtifact.artifactId} pinned design spec`}
                  style={styles.artifactImg}
                />
                <Text style={[styles.meta, { color: theme.textMuted }]}>
                  {designSpecArtifact.name} ({designSpecArtifact.contentType})
                </Text>
              </View>
            ) : (
              <Text style={[styles.meta, { color: theme.textMuted }]}>
                No Design Spec raster pinned yet. Load a PNG or WebP Design Spec to compare visually.
              </Text>
            )}
          </View>

          <View style={[styles.pane, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}>
            <Text style={[styles.paneTitle, { color: theme.text }]}>Preview Capture</Text>
            {hasPreview ? (
              <View style={{ gap: 6 }}>
                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel="Tap preview screenshot to place coordinate pin"
                  onLayout={handleStageLayout}
                  onPress={handleStagePress}
                  style={styles.stage}
                >
                  <Image
                    source={{ uri: previewSrc }}
                    resizeMode="contain"
                    onLoad={(e) => {
                      const src = e.nativeEvent.source;
                      if (src?.width > 0 && src?.height > 0) {
                        setPreviewNatural({ width: src.width, height: src.height });
                      }
                    }}
                    accessibilityLabel={`${previewArtifact.name || previewArtifact.artifactId} screenshot for run ${workflowId}`}
                    style={styles.artifactImg}
                  />
                  {pinPlaced ? (
                    <View
                      style={[
                        styles.pin,
                        pinStyle,
                        {
                          backgroundColor: theme.danger,
                          borderColor: '#ffffff',
                        },
                      ]}
                    />
                  ) : null}
                </Pressable>
                <Text style={[styles.meta, { color: theme.textMuted }]}>
                  {previewArtifact.name} ({previewArtifact.contentType}, SHA-256: {previewArtifact.sha256 || 'n/a'})
                </Text>
              </View>
            ) : (
              <Text style={[styles.meta, { color: theme.textMuted }]}>
                Load a PNG or WebP artifact above to inspect and annotate coordinates.
              </Text>
            )}
          </View>
        </View>
      )}

      {onAnnotateScreenshot ? (
        <View style={[styles.formCard, { borderColor: theme.border, backgroundColor: theme.surfaceAlt }]}>
          <Text style={[styles.paneTitle, { color: theme.text }]}>Click-to-Annotate Steering</Text>
          <Text style={[styles.meta, { color: theme.textMuted }]}>
            Tap the preview image or enter percentage coordinates to anchor feedback at {anchorRef}.
          </Text>

          <View style={styles.coordRow}>
            <View style={styles.coordField}>
              <Text style={[styles.meta, { color: theme.text }]}>Pin X (%)</Text>
              <TextInput
                value={String(pinX)}
                keyboardType="numeric"
                accessibilityLabel="Pin X percent"
                onChangeText={(t) => {
                  setPinX(clampPercent(Number.parseInt(t, 10) || 0));
                  setPinPlaced(true);
                }}
                style={[styles.numInput, { borderColor: theme.border, backgroundColor: theme.surface, color: theme.text }]}
              />
            </View>
            <View style={styles.coordField}>
              <Text style={[styles.meta, { color: theme.text }]}>Pin Y (%)</Text>
              <TextInput
                value={String(pinY)}
                keyboardType="numeric"
                accessibilityLabel="Pin Y percent"
                onChangeText={(t) => {
                  setPinY(clampPercent(Number.parseInt(t, 10) || 0));
                  setPinPlaced(true);
                }}
                style={[styles.numInput, { borderColor: theme.border, backgroundColor: theme.surface, color: theme.text }]}
              />
            </View>
            <Pressable
              accessibilityRole="button"
              onPress={() => setPinPlaced(true)}
              style={[styles.modeBtn, { borderColor: theme.border, backgroundColor: theme.surface }]}
            >
              <Text style={{ color: theme.text, fontWeight: '600', fontSize: 12 }}>Place Pin</Text>
            </Pressable>
          </View>

          <TextInput
            value={noteBody}
            onChangeText={setNoteBody}
            placeholder="Align primary button spacing to match design spec..."
            placeholderTextColor={theme.textMuted}
            accessibilityLabel="Screenshot Annotation / Fix Note"
            style={[styles.input, { borderColor: theme.border, backgroundColor: theme.surface, color: theme.text }]}
          />

          <View style={styles.actionRow}>
            <Pressable
              accessibilityRole="checkbox"
              accessibilityState={{ checked: alsoSteer, disabled: !canSteerTask }}
              aria-checked={alsoSteer}
              disabled={!canSteerTask}
              onPress={() => setAlsoSteer((prev) => !prev)}
              style={[styles.checkboxRow, { opacity: canSteerTask ? 1 : 0.5 }]}
            >
              <View
                style={[
                  styles.checkboxBox,
                  {
                    borderColor: alsoSteer ? theme.primary : theme.border,
                    backgroundColor: alsoSteer ? theme.primary : theme.surface,
                  },
                ]}
              >
                {alsoSteer ? (
                  <Text style={{ color: theme.primaryText, fontSize: 11, fontWeight: '700' }}>✓</Text>
                ) : null}
              </View>
              <Text style={{ color: theme.text, fontSize: 13 }}>Also steer active task</Text>
            </Pressable>

            <Pressable
              accessibilityRole="button"
              disabled={loading || !noteBody.trim()}
              onPress={() => void handleSubmit()}
              style={[
                styles.primaryBtn,
                { backgroundColor: loading || !noteBody.trim() ? theme.border : theme.primary },
              ]}
            >
              <Text style={{ color: theme.primaryText, fontWeight: '700', fontSize: 13 }}>
                Annotate Screenshot
              </Text>
            </Pressable>
          </View>
        </View>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create({
  card: {
    borderWidth: 1,
    borderRadius: 12,
    padding: 12,
    gap: 10,
  },
  headerRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: 8,
  },
  sectionHeading: {
    fontSize: 15,
    fontWeight: '700',
  },
  actionRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    alignItems: 'center',
    gap: 8,
  },
  modeBtn: {
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 10,
    paddingVertical: 6,
  },
  stepBtn: {
    borderWidth: 1,
    borderRadius: 6,
    paddingHorizontal: 8,
    paddingVertical: 4,
  },
  meta: {
    fontSize: 12,
  },
  grid: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    gap: 10,
  },
  pane: {
    flex: 1,
    minWidth: 240,
    borderWidth: 1,
    borderRadius: 10,
    padding: 10,
    gap: 8,
  },
  paneTitle: {
    fontSize: 13,
    fontWeight: '700',
  },
  stage: {
    position: 'relative',
    width: '100%',
    minHeight: 160,
    justifyContent: 'center',
  },
  artifactImg: {
    width: '100%',
    height: 220,
  },
  pin: {
    position: 'absolute',
    width: 14,
    height: 14,
    marginLeft: -7,
    marginTop: -7,
    borderRadius: 7,
    borderWidth: 2,
  },
  splitControls: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 8,
  },
  splitFrame: {
    position: 'relative',
    width: '100%',
    height: 240,
    borderWidth: 1,
    borderRadius: 10,
    overflow: 'hidden',
  },
  splitImage: {
    width: '100%',
    height: 240,
  },
  splitOverlay: {
    position: 'absolute',
    left: 0,
    top: 0,
    bottom: 0,
    overflow: 'hidden',
    borderRightWidth: 2,
  },
  formCard: {
    borderWidth: 1,
    borderRadius: 10,
    padding: 10,
    gap: 8,
  },
  coordRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    alignItems: 'flex-end',
    gap: 10,
  },
  coordField: {
    gap: 4,
  },
  numInput: {
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 10,
    paddingVertical: 6,
    width: 72,
    fontSize: 13,
  },
  input: {
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 10,
    paddingVertical: 8,
    fontSize: 13,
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
  primaryBtn: {
    borderRadius: 8,
    paddingHorizontal: 14,
    paddingVertical: 8,
  },
});
