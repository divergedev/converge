import React, { useEffect, useMemo, useState } from 'react';
import { Modal, Platform, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { encode } from 'uqr';
import { useTheme } from '@/src/theme/tokens';

export interface PairingJsonPayload {
  apiUrl: string;
  region?: string;
  displayName?: string;
}

export interface QrPairModalProps {
  open: boolean;
  onClose: () => void;
  defaultRegion?: string;
  defaultDisplayName?: string;
}

/**
 * Builds strictly zero-secret pairing JSON accepted by parsePairingInput.
 * Never includes tokens, cookies, client secrets, or session identifiers.
 */
export function buildPairingPayloadJson(input: PairingJsonPayload): string {
  const payload: PairingJsonPayload = {
    apiUrl: input.apiUrl.trim(),
  };
  if (input.region?.trim()) {
    payload.region = input.region.trim().toLowerCase();
  }
  if (input.displayName?.trim()) {
    payload.displayName = input.displayName.trim();
  }
  return JSON.stringify(payload);
}

/**
 * Converts a boolean QR matrix into a single SVG path string using integer coordinates.
 * Renders cleanly with presentation attributes only (zero inline style="..." for style-src 'self').
 */
export function qrMatrixToSvgPath(data: boolean[][]): { size: number; path: string } {
  const size = data.length;
  const cmds: string[] = [];
  for (let y = 0; y < size; y++) {
    const row = data[y];
    for (let x = 0; x < row.length; x++) {
      if (row[x]) {
        cmds.push(`M${x} ${y}h1v1h-1z`);
      }
    }
  }
  return { size, path: cmds.join('') };
}

export function QrCodeGraphic({ value, dimension = 220 }: { value: string; dimension?: number }) {
  const { size, path } = useMemo(() => {
    const matrix = encode(value, { ecc: 'M', border: 2 });
    return qrMatrixToSvgPath(matrix.data);
  }, [value]);

  if (Platform.OS === 'web') {
    return React.createElement(
      'svg',
      {
        xmlns: 'http://www.w3.org/2000/svg',
        viewBox: `0 0 ${size} ${size}`,
        width: dimension,
        height: dimension,
        role: 'img',
        'aria-label': 'Cell pairing QR code',
      },
      React.createElement('rect', {
        x: 0,
        y: 0,
        width: size,
        height: size,
        fill: '#ffffff',
      }),
      React.createElement('path', {
        d: path,
        fill: '#0f172a',
      }),
    );
  }

  return (
    <View
      accessibilityRole="image"
      accessibilityLabel="Cell pairing QR code"
      style={[styles.fallbackQr, { width: dimension, height: dimension }]}
    >
      <Text style={styles.fallbackQrText}>QR ({size}x{size})</Text>
    </View>
  );
}

export function QrPairModal({
  open,
  onClose,
  defaultRegion = 'us',
  defaultDisplayName = '',
}: QrPairModalProps) {
  const theme = useTheme();
  const origin =
    typeof window !== 'undefined' && window.location?.origin
      ? window.location.origin
      : 'https://converge.local';

  const [payloadJson, setPayloadJson] = useState(() =>
    buildPairingPayloadJson({
      apiUrl: origin,
      region: defaultRegion,
      displayName: defaultDisplayName,
    }),
  );
  const [sourceNote, setSourceNote] = useState('Using current origin metadata.');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!open) {
      return;
    }
    setCopied(false);
    const fallback = buildPairingPayloadJson({
      apiUrl: origin,
      region: defaultRegion,
      displayName: defaultDisplayName,
    });
    setPayloadJson(fallback);
    setSourceNote('Using current origin metadata.');

    const ctrl = new AbortController();
    const loadConfig = async () => {
      try {
        const res = await fetch(`${origin}/auth/config`, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          credentials: 'omit',
          signal: ctrl.signal,
        });
        if (!res.ok) {
          return;
        }
        const doc = (await res.json()) as {
          apiBaseUrl?: string;
          cellRegion?: string;
          displayName?: string;
        };
        const apiUrl = doc.apiBaseUrl?.trim() || origin;
        const region = doc.cellRegion?.trim() || defaultRegion;
        const displayName = doc.displayName?.trim() || defaultDisplayName;
        setPayloadJson(buildPairingPayloadJson({ apiUrl, region, displayName }));
        setSourceNote('Loaded zero-secret pairing config from /auth/config.');
      } catch {
        // Keep same-origin fallback silently when aborted or unavailable.
      }
    };
    void loadConfig();
    return () => ctrl.abort();
  }, [open, origin, defaultRegion, defaultDisplayName]);

  useEffect(() => {
    if (!open || Platform.OS !== 'web' || typeof document === 'undefined') {
      return;
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  const handleCopy = async () => {
    if (Platform.OS === 'web' && typeof navigator !== 'undefined' && navigator.clipboard) {
      try {
        await navigator.clipboard.writeText(payloadJson);
        setCopied(true);
      } catch {
        setCopied(false);
      }
    }
  };

  return (
    <Modal
      visible={open}
      transparent
      animationType={Platform.OS === 'web' ? 'none' : 'fade'}
      accessibilityLabel="Connect Phone"
      onRequestClose={onClose}
    >
      <View style={styles.backdrop}>
        <Pressable
          accessibilityRole="button"
          style={StyleSheet.absoluteFill}
          accessibilityLabel="Dismiss modal"
          onPress={onClose}
        />
        <View
          accessibilityRole="alert"
          style={[styles.card, { backgroundColor: theme.surface, borderColor: theme.border }]}
        >
          <View style={styles.header}>
            <Text style={[styles.title, { color: theme.text }]}>Connect Phone</Text>
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Close Connect Phone dialog"
              onPress={onClose}
              style={[styles.secondaryBtn, { borderColor: theme.border }]}
            >
              <Text style={{ color: theme.text, fontWeight: '600', fontSize: 13 }}>Close</Text>
            </Pressable>
          </View>

          <ScrollView contentContainerStyle={styles.body}>
            <Text style={[styles.hint, { color: theme.textMuted }]}>
              Scan this zero-secret QR code in the Converge mobile app to pair this cell. No tokens or cookies are embedded.
            </Text>

            <View style={[styles.qrFrame, { borderColor: theme.border }]}>
              <QrCodeGraphic value={payloadJson} dimension={216} />
            </View>

            <Text style={[styles.meta, { color: theme.textMuted }]}>{sourceNote}</Text>

            <View style={[styles.codeBox, { backgroundColor: theme.surfaceAlt, borderColor: theme.border }]}>
              <Text selectable style={[styles.codeText, { color: theme.text }]}>
                {payloadJson}
              </Text>
            </View>

            {Platform.OS === 'web' ? (
              <Pressable
                accessibilityRole="button"
                onPress={() => void handleCopy()}
                style={[styles.primaryBtn, { backgroundColor: theme.primary }]}
              >
                <Text style={{ color: theme.primaryText, fontWeight: '700', fontSize: 13 }}>
                  {copied ? 'Copied Pairing JSON' : 'Copy Pairing JSON'}
                </Text>
              </Pressable>
            ) : null}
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
    maxWidth: 440,
    maxHeight: '90%',
    borderRadius: 14,
    borderWidth: 1,
    padding: 18,
    gap: 12,
  },
  header: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: 12,
  },
  title: {
    fontSize: 18,
    fontWeight: '700',
  },
  body: {
    alignItems: 'center',
    gap: 12,
  },
  hint: {
    fontSize: 13,
    lineHeight: 19,
    textAlign: 'center',
  },
  meta: {
    fontSize: 12,
  },
  qrFrame: {
    padding: 10,
    borderRadius: 12,
    borderWidth: 1,
    backgroundColor: '#ffffff',
  },
  fallbackQr: {
    alignItems: 'center',
    justifyContent: 'center',
    backgroundColor: '#ffffff',
  },
  fallbackQrText: {
    color: '#0f172a',
    fontWeight: '700',
  },
  codeBox: {
    width: '100%',
    borderRadius: 8,
    borderWidth: 1,
    padding: 10,
  },
  codeText: {
    fontFamily: 'monospace',
    fontSize: 11,
  },
  primaryBtn: {
    borderRadius: 8,
    paddingHorizontal: 16,
    paddingVertical: 10,
  },
  secondaryBtn: {
    borderRadius: 8,
    borderWidth: 1,
    paddingHorizontal: 12,
    paddingVertical: 6,
  },
});
