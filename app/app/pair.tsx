import React, { useRef, useState } from 'react';
import {
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { useRouter } from 'expo-router';
import { useQueryClient } from '@tanstack/react-query';
import { authAdapter } from '@/src/api/auth';
import { discoverCellConfig, isLoopbackHost, parsePairingInput } from '@/src/api/pairing';
import { QrScannerPanel } from '@/src/components/QrScannerPanel';
import { unregisterPushDeviceForCell } from '@/src/notifications/use-push-notifications';
import { useSessionStore } from '@/src/stores/session-store';
import { regionBadgeColors, useTheme } from '@/src/theme/tokens';
import type { CellConfig } from '@/src/types/cell';

export default function PairScreen() {
  const theme = useTheme();
  const router = useRouter();
  const qc = useQueryClient();

  const pairedCells = useSessionStore((s) => s.pairedCells);
  const activeCellUrl = useSessionStore((s) => s.activeCellUrl);
  const addOrUpdateCell = useSessionStore((s) => s.addOrUpdateCell);
  const switchCell = useSessionStore((s) => s.switchCell);
  const removeCell = useSessionStore((s) => s.removeCell);

  const [input, setInput] = useState('');
  const [devToken, setDevToken] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [pendingCell, setPendingCell] = useState<CellConfig | null>(null);
  const inFlightRef = useRef(false);

  const handleDiscover = async (raw: string) => {
    if (inFlightRef.current) {
      return;
    }
    inFlightRef.current = true;
    setError(null);
    setPendingCell(null);
    setBusy(true);
    try {
      const payload = parsePairingInput(raw, { isDev: __DEV__ });
      const cell = await discoverCellConfig(payload, globalThis.fetch, { isDev: __DEV__ });
      const normRegion = cell.cellRegion.trim().toLowerCase();
      const conflict = useSessionStore
        .getState()
        .pairedCells.find(
          (c) => c.apiBaseUrl !== cell.apiBaseUrl && c.cellRegion.trim().toLowerCase() === normRegion,
        );
      if (conflict) {
        throw new Error(
          `Region "${normRegion}" is already paired to ${conflict.apiBaseUrl}. Remove that cell before pairing a different origin for the same region.`,
        );
      }
      if (__DEV__ && devToken.trim() && isLoopbackHost(new URL(cell.apiBaseUrl).hostname)) {
        cell.devBypassToken = devToken.trim();
      }
      setPendingCell(cell);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      inFlightRef.current = false;
      setBusy(false);
    }
  };

  const handleConfirmTrust = async () => {
    if (!pendingCell || inFlightRef.current) {
      return;
    }
    inFlightRef.current = true;
    setError(null);
    setBusy(true);
    const startEpoch = useSessionStore.getState().sessionEpoch;
    try {
      if (Platform.OS !== 'web' && !pendingCell.devBypassToken) {
        await authAdapter.signIn(pendingCell);
      }
      if (useSessionStore.getState().sessionEpoch !== startEpoch) {
        setPendingCell(null);
        return;
      }
      addOrUpdateCell(pendingCell, qc, true);
      setPendingCell(null);
      router.replace('/(tabs)/inbox');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      inFlightRef.current = false;
      setBusy(false);
    }
  };

  return (
    <ScrollView style={{ backgroundColor: theme.bg }} contentContainerStyle={styles.container}>
      <Text style={[styles.heading, { color: theme.text }]}>Connect a Converge Cell</Text>
      <Text style={[styles.hint, { color: theme.textMuted }]}>
        Paste the zero-secret pairing JSON or cell API URL from Studio. Authentication uses OIDC PKCE with
        Universal Links / App Links.
      </Text>

      {Platform.OS !== 'web' ? (
        scanning ? (
          <QrScannerPanel
            onCancel={() => setScanning(false)}
            onScanned={(data) => {
              setScanning(false);
              setInput(data);
              void handleDiscover(data);
            }}
          />
        ) : (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel="Scan QR code to pair cell"
            disabled={busy}
            onPress={() => setScanning(true)}
            style={[
              styles.secondaryBtn,
              { borderColor: busy ? theme.border : theme.primary, alignSelf: 'flex-start', opacity: busy ? 0.5 : 1 },
            ]}
          >
            <Text style={{ color: busy ? theme.textMuted : theme.primary, fontWeight: '700', fontSize: 13 }}>
              Scan QR Code
            </Text>
          </Pressable>
        )
      ) : null}

      <TextInput
        value={input}
        onChangeText={setInput}
        placeholder='{"apiUrl":"https://api.example.com","region":"us"}'
        placeholderTextColor={theme.textMuted}
        autoCapitalize="none"
        autoCorrect={false}
        multiline
        accessibilityLabel="Pairing JSON or API URL"
        style={[
          styles.input,
          { backgroundColor: theme.surface, borderColor: theme.border, color: theme.text },
        ]}
      />

      {__DEV__ ? (
        <TextInput
          value={devToken}
          onChangeText={setDevToken}
          placeholder="Optional __DEV__ loopback bearer token (ignored in release builds)"
          placeholderTextColor={theme.textMuted}
          autoCapitalize="none"
          autoCorrect={false}
          secureTextEntry
          accessibilityLabel="Dev loopback bearer token"
          style={[
            styles.inputSingle,
            { backgroundColor: theme.surface, borderColor: theme.border, color: theme.text },
          ]}
        />
      ) : null}

      {error ? (
        <View
          accessibilityRole="alert"
          style={[styles.errBox, { backgroundColor: theme.dangerBg, borderColor: theme.danger }]}
        >
          <Text style={{ color: theme.dangerText, fontSize: 13 }}>{error}</Text>
        </View>
      ) : null}

      <Pressable
        accessibilityRole="button"
        accessibilityLabel="Discover and connect cell"
        disabled={busy || !input.trim()}
        onPress={() => void handleDiscover(input)}
        style={[
          styles.primaryBtn,
          { backgroundColor: busy || !input.trim() ? theme.border : theme.primary },
        ]}
      >
        <Text style={[styles.primaryBtnText, { color: theme.primaryText }]}>
          {busy && !pendingCell ? 'Discovering...' : 'Discover & Connect'}
        </Text>
      </Pressable>

      {pendingCell ? (
        <View
          accessibilityRole="alert"
          style={[
            styles.confirmCard,
            { backgroundColor: theme.surface, borderColor: theme.warn },
          ]}
        >
          <Text style={[styles.sectionTitle, { color: theme.text, marginTop: 0 }]}>
            Confirm Cell Trust
          </Text>
          <Text style={[styles.hint, { color: theme.warnText }]}>
            Verify the API endpoint and identity provider issuer before signing in.
          </Text>
          <View style={styles.confirmMeta}>
            <Text style={[styles.cellName, { color: theme.text }]}>{pendingCell.displayName}</Text>
            <Text style={[styles.cellUrl, { color: theme.textMuted }]}>
              Region: {pendingCell.cellRegion.toUpperCase()}
            </Text>
            <Text style={[styles.cellUrl, { color: theme.text }]}>
              API Endpoint: {pendingCell.apiBaseUrl}
            </Text>
            <Text style={[styles.cellUrl, { color: theme.text }]}>
              OIDC Issuer: {pendingCell.issuer}
            </Text>
            <Text style={[styles.cellUrl, { color: theme.textMuted }]}>
              Redirect URI: {pendingCell.redirectUri}
            </Text>
          </View>
          <View style={styles.cellActions}>
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Trust & Sign In"
              disabled={busy}
              onPress={() => void handleConfirmTrust()}
              style={[
                styles.primaryBtn,
                { flex: 1, backgroundColor: busy ? theme.border : theme.primary },
              ]}
            >
              <Text style={[styles.primaryBtnText, { color: theme.primaryText }]}>
                {busy ? 'Signing In...' : 'Trust & Sign In'}
              </Text>
            </Pressable>
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Cancel cell pairing"
              disabled={busy}
              onPress={() => setPendingCell(null)}
              style={[styles.secondaryBtn, { borderColor: theme.border, paddingVertical: 12 }]}
            >
              <Text style={{ color: theme.text, fontWeight: '600' }}>Cancel</Text>
            </Pressable>
          </View>
        </View>
      ) : null}

      <Text style={[styles.sectionTitle, { color: theme.text }]}>Paired Cells</Text>
      {pairedCells.length === 0 ? (
        <Text style={[styles.hint, { color: theme.textMuted }]}>
          {Platform.OS === 'web'
            ? 'Using same-origin web session cookie by default.'
            : 'No cells paired yet.'}
        </Text>
      ) : (
        pairedCells.map((cell) => {
          const isActive = cell.apiBaseUrl === activeCellUrl;
          const badge = regionBadgeColors(cell.cellRegion, theme.isDark);
          return (
            <View
              key={cell.apiBaseUrl}
              style={[
                styles.cellCard,
                {
                  backgroundColor: theme.surface,
                  borderColor: isActive ? theme.primary : theme.border,
                },
              ]}
            >
              <View style={styles.cellInfo}>
                <View style={[styles.badge, { backgroundColor: badge.bg }]}>
                  <Text style={[styles.badgeText, { color: badge.fg }]}>
                    {cell.cellRegion.toUpperCase()}
                  </Text>
                </View>
                <Text style={[styles.cellName, { color: theme.text }]}>{cell.displayName}</Text>
                <Text style={[styles.cellUrl, { color: theme.textMuted }]}>{cell.apiBaseUrl}</Text>
              </View>
              <View style={styles.cellActions}>
                {!isActive ? (
                  <Pressable
                    accessibilityRole="button"
                    accessibilityLabel={`Switch to ${cell.displayName}`}
                    disabled={busy}
                    onPress={() => {
                      switchCell(cell.apiBaseUrl, qc);
                      router.replace('/(tabs)/inbox');
                    }}
                    style={[styles.secondaryBtn, { borderColor: busy ? theme.border : theme.primary, opacity: busy ? 0.5 : 1 }]}
                  >
                    <Text style={{ color: theme.primary, fontWeight: '600' }}>Switch</Text>
                  </Pressable>
                ) : (
                  <Text style={{ color: theme.ok, fontWeight: '700', fontSize: 12 }}>Active</Text>
                )}
                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel={`Remove ${cell.displayName}`}
                  onPress={async () => {
                    await unregisterPushDeviceForCell(cell).catch(() => {});
                    await authAdapter.signOut(cell);
                    removeCell(cell.apiBaseUrl, qc);
                  }}
                  style={[styles.secondaryBtn, { borderColor: theme.danger }]}
                >
                  <Text style={{ color: theme.danger, fontWeight: '600' }}>Remove</Text>
                </Pressable>
              </View>
            </View>
          );
        })
      )}
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: {
    padding: 20,
    gap: 14,
    maxWidth: 720,
    width: '100%',
    alignSelf: 'center',
  },
  heading: {
    fontSize: 22,
    fontWeight: '700',
  },
  hint: {
    fontSize: 14,
    lineHeight: 20,
  },
  input: {
    borderWidth: 1,
    borderRadius: 10,
    padding: 12,
    minHeight: 92,
    fontSize: 14,
    textAlignVertical: 'top',
  },
  inputSingle: {
    borderWidth: 1,
    borderRadius: 10,
    padding: 12,
    fontSize: 14,
  },
  errBox: {
    borderWidth: 1,
    borderRadius: 8,
    padding: 10,
  },
  primaryBtn: {
    borderRadius: 10,
    paddingVertical: 12,
    alignItems: 'center',
  },
  primaryBtnText: {
    fontSize: 15,
    fontWeight: '700',
  },
  sectionTitle: {
    fontSize: 16,
    fontWeight: '700',
    marginTop: 8,
  },
  cellCard: {
    borderWidth: 1,
    borderRadius: 12,
    padding: 14,
    flexDirection: 'row',
    flexWrap: 'wrap',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: 10,
  },
  cellInfo: {
    flex: 1,
    minWidth: 180,
    gap: 4,
  },
  badge: {
    alignSelf: 'flex-start',
    paddingHorizontal: 8,
    paddingVertical: 2,
    borderRadius: 999,
  },
  badgeText: {
    fontSize: 11,
    fontWeight: '700',
  },
  cellName: {
    fontSize: 15,
    fontWeight: '700',
  },
  cellUrl: {
    fontSize: 12,
  },
  cellActions: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
  },
  secondaryBtn: {
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 10,
    paddingVertical: 6,
  },
  confirmCard: {
    borderWidth: 1,
    borderRadius: 12,
    padding: 14,
    gap: 10,
  },
  confirmMeta: {
    gap: 4,
  },
});
