import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { AvailableOAuthConnector, Capabilities, ConnectedOAuthAccount } from '../gen/converge/v1/auth_pb.js';
import { OperationsAuditView } from './OperationsAuditView.js';

describe('Phase 7 UI Delegated OAuth Connect Flow', () => {
  const connectors = [
    new AvailableOAuthConnector({
      connector: 'tracker-conn',
      displayName: 'Issue Tracker',
      kind: 'issue_tracker',
      scopes: ['read:issues'],
      connected: false,
      status: 'not_connected',
    }),
    new AvailableOAuthConnector({
      connector: 'wiki-conn',
      displayName: 'Wiki Docs',
      kind: 'wiki_doc',
      scopes: ['read:pages'],
      connected: true,
      status: 'refreshable',
    }),
    new AvailableOAuthConnector({
      connector: 'design-conn',
      displayName: 'Design Spec',
      kind: 'design_spec',
      scopes: ['read:files'],
      connected: false,
      status: 'needs_reconnect',
    }),
  ];

  const accounts = [
    new ConnectedOAuthAccount({
      connector: 'wiki-conn',
      dataRegion: 'us',
      scopes: ['read:pages'],
      hasRefreshToken: true,
      status: 'refreshable',
    }),
    new ConnectedOAuthAccount({
      connector: 'notes-conn',
      dataRegion: 'us',
      scopes: ['read:notes'],
      hasRefreshToken: false,
      status: 'expiring_soon',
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
        oauthAccounts={accounts}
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

    expect(screen.getAllByText('Connected (auto-refresh)').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('Expiring soon')).toBeInTheDocument();
    expect(screen.getByText('Needs reconnect')).toBeInTheDocument();
    expect(screen.getByText('Auto-refresh')).toBeInTheDocument();
    expect(screen.getByText('Manual')).toBeInTheDocument();

    const connectBtn = screen.getByRole('button', { name: 'Connect Issue Tracker' });
    const reconnectBtn = screen.getByRole('button', { name: 'Reconnect Wiki Docs' });
    const expiredReconnectBtn = screen.getByRole('button', { name: 'Reconnect Design Spec' });
    expect(connectBtn).toBeEnabled();
    expect(reconnectBtn).toBeEnabled();
    expect(expiredReconnectBtn).toBeEnabled();
    expect(expiredReconnectBtn.className).toContain('btn-primary');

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
