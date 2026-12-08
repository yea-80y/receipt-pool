// Reading the stream and the registry from RPC operators. Uses the platform's fetch; nothing else beyond the
// library itself.

export {
  STREAM_START,
  SyncError,
  syncDoor,
  syncEvent,
  syncStream,
  type ChainSync,
  type StreamBatchRecord,
  type StreamSync,
  type StreamSyncOptions,
  type DoorSyncResult,
  type Operator,
  type PayloadSource,
  type StreamPoint,
  type SyncFailure,
  type SyncOptions,
  type SyncTarget,
} from "./sync.ts";
export { RpcError, httpTransport, type Transport } from "./rpc.ts";
export { AbiError } from "./abi.ts";
