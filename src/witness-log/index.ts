// Public surface of `@headlessoracle/chirindo/witness-log`: an outside receipt for
// every entry of any log (docs/spec/witness-log-1.md).

export { NoReceiptError, openWitnessedLog, BURST, REFILL_SECONDS } from "./log.js";
export type { Asked, OpenOptions, RecordOptions, Recorded, WitnessedLog } from "./log.js";
export { ACTION_RECEIPT_TYPE, checkActionReceipt, checkAnchor } from "./receipt.js";
export type { ActionCheck, ActionReceipt, AnchorCheck } from "./receipt.js";
export { EXIT, WitnessLogError, chooseWitness, parseLogId } from "./state.js";
export type { LogId, WitnessChoice, WitnessOptions } from "./state.js";
export { HEADLESS_ORACLE } from "./pins.js";
export type { PinnedKey, PinnedWitness } from "./pins.js";
export { KnownWitness } from "./known.js";
export { makeHandover } from "./handover.js";
export type { NewHandover } from "./handover.js";
export { keyHash } from "./signed.js";
export { checkFiles, checkLog } from "./check.js";
export type { CheckInput, CheckRequest, CheckResult, FilesResult } from "./check.js";
export { LogTree, contentHash, leafHash, nodeHash, rootFromPath, tagged } from "./tree.js";
export { SaltSource, sealedLeaf } from "./seal.js";
export { checkKeepers } from "./keepers.js";
export type { KeepersRequest, KeepersResult } from "./keepers.js";
