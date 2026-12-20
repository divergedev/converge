import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { AvailableOAuthConnector, Capabilities } from '../gen/converge/v1/auth_pb.js';
import { OperationsAuditView } from './OperationsAuditView.js';

describe('Phase 7 UI Delegated OAuth Connect Flow', () => {
  const connectors = [
    new AvailableOAuthConnector({
      connector: 'tracker-conn',
      displayName: 'Issue Tracker',
      kind: 'issue_tracker',
      scopes: ['read:issues'],
      connected: false,
    }),
    new AvailableOAuthConnector({
      connector: 'wiki-conn',
      displayName: 'Wiki Docs',
      kind: 'wiki_doc',
      scopes: ['read:pages'],
      connected: true,
    }),
  ];

  it('renders Connect and Reconnect buttons, status/error banners, and invokes callback', async () => {
    const onConnectOAuth = vi.fn().mockResolvedValue(undefined);

    render(
      <OperationsAuditView
        paused={false}
        autoMergePaused={false}
        canaryCircuitOpen={false}
        capabilities={new Capabilities({ interactiveWebSession: true })}
        availableOAuthConnectors={connectors}
        oauthRegion="us"
        oauthStatusMessage="Connected delegated OAuth account for wiki-conn."
        oauthErrorMessage="Delegated OAuth connection failed: access_denied."
        loading={false}
        onSetControlFlags={vi.fn()}
        onResetCanary={vi.fn()}
        onVerifyAudit={vi.fn()}
        onExplainAuthz={vi.fn()}
        onSubmitWorkOrder={vi.fn()}
        onConnectOAuth={onConnectOAuth}
      />,
    );

    expect(screen.getByRole('status')).toHaveTextContent('Connected delegated OAuth account for wiki-conn.');
    expect(screen.getByRole('alert')).toHaveTextContent('Delegated OAuth connection failed: access_denied.');

    const connectBtn = screen.getByRole('button', { name: 'Connect Issue Tracker' });
    const reconnectBtn = screen.getByRole('button', { name: 'Reconnect Wiki Docs' });
    expect(connectBtn).toBeEnabled();
    expect(reconnectBtn).toBeEnabled();

    fireEvent.click(connectBtn);
    await waitFor(() => expect(onConnectOAuth).toHaveBeenCalledWith('tracker-conn'));
  });

  it('disables Connect buttons for non-interactive sessions with an accessible hint', () => {
    render(
      <OperationsAuditView
        paused={false}
        autoMergePaused={false}
        canaryCircuitOpen={false}
        capabilities={new Capabilities({ interactiveWebSession: false })}
        availableOAuthConnectors={connectors}
        oauthRegion="us"
        loading={false}
        onSetControlFlags={vi.fn()}
        onResetCanary={vi.fn()}
        onVerifyAudit={vi.fn()}
        onExplainAuthz={vi.fn()}
        onSubmitWorkOrder={vi.fn()}
        onConnectOAuth={vi.fn()}
      />,
    );

    const connectBtn = screen.getByRole('button', { name: 'Connect Issue Tracker' });
    expect(connectBtn).toBeDisabled();
    expect(connectBtn).toHaveAccessibleDescription(/interactive human web session/i);
  });
});
