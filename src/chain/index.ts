// Reading the stream and the registry from RPC operators. Uses the platform's fetch; nothing else beyond the
// library itself.

export {
  OWN_START,
  STREAM_START,
  SyncError,
  checkOwnPage,
  foldOwn,
  syncDoor,
  syncEvent,
  syncPosters,
  syncStream,
  type ChainSync,
  type IndexedRecord,
  type OwnFold,
  type OwnPage,
  type OwnPoint,
  type PosterSync,
  type PostersSync,
  type PostersSyncOptions,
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
export {
  AbiError,
  OWN_FINGERPRINT_SIZE,
  PAYLOAD_SIZE,
  POSTED_TOPIC,
  payloadOfCalldata,
  postCalldata,
  postForCalldata,
} from "./abi.ts";
export {
  MAX_GROUP,
  SEAT_CALLS,
  SEAT_DECODE,
  SOLD_TOPIC,
  SalesProofError,
  blocksOfSales,
  decodeSold,
  salesFromLogs,
  type SoldLog,
  type SoldLogAt,
  type SoldSeat,
} from "./seat-abi.ts";
export {
  syncDoorV2,
  syncSeatSales,
  type DoorSyncV2Options,
  type DoorSyncV2Result,
  type SalesSource,
  type SeatSalesOptions,
  type SeatSalesSync,
} from "./seat-sync.ts";
