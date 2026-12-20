import type { Transport } from '@connectrpc/connect';
import type { CellConfig } from '@/src/types/cell';

export interface TransportCallbacks {
  onUnauthorized?: (cellKey: string) => void;
  onRedirectBlocked?: (cellKey: string) => void;
}

export declare function createConvergeTransport(cell: CellConfig | null, callbacks?: TransportCallbacks): Transport;
