import React, { useRef } from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import { CameraView, useCameraPermissions } from 'expo-camera';
import { useTheme } from '@/src/theme/tokens';

export interface QrScannerPanelProps {
  onScanned: (data: string) => void;
  onCancel: () => void;
}

export function QrScannerPanel({ onScanned, onCancel }: QrScannerPanelProps) {
  const theme = useTheme();
  const [permission, requestPermission] = useCameraPermissions();
  const scannedRef = useRef(false);

  if (!permission) {
    return (
      <View style={[styles.box, { backgroundColor: theme.surface, borderColor: theme.border }]}>
        <Text style={{ color: theme.textMuted, fontSize: 13 }}>Checking camera permission...</Text>
      </View>
    );
  }

  if (!permission.granted) {
    return (
      <View style={[styles.box, { backgroundColor: theme.surface, borderColor: theme.border }]}>
        <Text style={{ color: theme.text, fontSize: 14, fontWeight: '600' }}>
          Camera access is required to scan a Converge pairing QR code.
        </Text>
        <View style={styles.row}>
          <Pressable
            accessibilityRole="button"
            onPress={() => void requestPermission()}
            style={[styles.primaryBtn, { backgroundColor: theme.primary }]}
          >
            <Text style={{ color: theme.primaryText, fontWeight: '700' }}>Grant Camera Access</Text>
          </Pressable>
          <Pressable
            accessibilityRole="button"
            onPress={onCancel}
            style={[styles.secondaryBtn, { borderColor: theme.border }]}
          >
            <Text style={{ color: theme.text }}>Cancel</Text>
          </Pressable>
        </View>
      </View>
    );
  }

  return (
    <View style={[styles.scannerWrap, { borderColor: theme.border }]}>
      <CameraView
        style={styles.camera}
        facing="back"
        barcodeScannerSettings={{ barcodeTypes: ['qr'] }}
        onBarcodeScanned={(event) => {
          if (scannedRef.current || !event.data) {
            return;
          }
          scannedRef.current = true;
          onScanned(event.data);
        }}
      />
      <View style={[styles.overlay, { backgroundColor: theme.surface }]}>
        <Text style={{ color: theme.textMuted, fontSize: 13 }}>
          Point camera at the QR code in Studio &ldquo;Connect Phone&rdquo;.
        </Text>
        <Pressable
          accessibilityRole="button"
          onPress={onCancel}
          style={[styles.secondaryBtn, { borderColor: theme.border }]}
        >
          <Text style={{ color: theme.text, fontWeight: '600' }}>Cancel Scan</Text>
        </Pressable>
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  box: {
    borderWidth: 1,
    borderRadius: 12,
    padding: 16,
    gap: 12,
  },
  row: {
    flexDirection: 'row',
    gap: 10,
  },
  scannerWrap: {
    borderWidth: 1,
    borderRadius: 12,
    overflow: 'hidden',
  },
  camera: {
    width: '100%',
    height: 280,
  },
  overlay: {
    padding: 12,
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: 10,
  },
  primaryBtn: {
    borderRadius: 8,
    paddingHorizontal: 14,
    paddingVertical: 10,
  },
  secondaryBtn: {
    borderRadius: 8,
    borderWidth: 1,
    paddingHorizontal: 14,
    paddingVertical: 8,
  },
});
