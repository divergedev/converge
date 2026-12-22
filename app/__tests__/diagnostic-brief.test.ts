import { resolveDiagnosticBriefInput } from '@/src/utils/diagnostic-brief';

describe('resolveDiagnosticBriefInput', () => {
  it('appends the export endpoint to the enclave URL pathname and strips query/fragment', () => {
    const res = resolveDiagnosticBriefInput(
      'diag-brief-01',
      'https://diag-enclave.regional.example.internal/sub/?foo=1#bar',
    );
    expect(res).toEqual({
      ok: true,
      url: 'https://diag-enclave.regional.example.internal/sub/v1/briefs/diag-brief-01/export',
      defaultTitle: 'Diagnostic Brief diag-brief-01',
    });
  });

  it('derives a safe title from a full export URL without leaking query parameters', () => {
    const res = resolveDiagnosticBriefInput(
      'https://diag-enclave.regional.example.internal/v1/briefs/diag-brief-01/export?token=secret',
    );
    expect(res).toEqual({
      ok: true,
      url: 'https://diag-enclave.regional.example.internal/v1/briefs/diag-brief-01/export?token=secret',
      defaultTitle: 'Diagnostic Brief diag-brief-01',
    });
  });

  it('falls back to a generic title when a full export URL does not match /v1/briefs/<id>/export', () => {
    const res = resolveDiagnosticBriefInput(
      'https://diag-enclave.regional.example.internal/custom/export?token=secret',
    );
    expect(res).toEqual({
      ok: true,
      url: 'https://diag-enclave.regional.example.internal/custom/export?token=secret',
      defaultTitle: 'Signed Diagnostic Brief',
    });
  });

  it('rejects a bare brief_id when diagnosticEnclaveUrl is absent', () => {
    const res = resolveDiagnosticBriefInput('diag-brief-01', '');
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error).toMatch(/enclave URL is required/i);
    }
  });

  it('still accepts a full HTTP(S) export URL when diagnosticEnclaveUrl is absent', () => {
    const res = resolveDiagnosticBriefInput(
      'https://diag-enclave.regional.example.internal/v1/briefs/diag-brief-02/export',
      '',
    );
    expect(res.ok).toBe(true);
  });

  it('rejects traversal characters in bare brief_id', () => {
    const res = resolveDiagnosticBriefInput('../other', 'https://diag-enclave.regional.example.internal');
    expect(res.ok).toBe(false);
  });
});
