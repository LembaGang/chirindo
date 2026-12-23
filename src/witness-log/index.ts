// Public surface of `@headlessoracle/chirindo/witness-log`: an outside receipt for
// every entry of any log (docs/spec/witness-log-1.md).

export { NoReceiptError, openWitnessedLog, BURST, REFILL_SECONDS } from "./log.js";
export type { OpenOptions, RecordOptions, Recorded, WitnessedLog } from "./log.js";
export { ACTION_RECEIPT_TYPE, checkActionReceipt, checkAnchor } from "./receipt.js";
export type { ActionCheck, ActionReceipt, AnchorCheck } from "./receipt.js";
export { HO_WITNESS, WitnessLogError, parseLogId } from "./state.js";
export type { LogId, WitnessChoice, WitnessOptions } from "./state.js";
export { checkFiles, checkLog } from "./check.js";
export type { CheckInput, CheckRequest, CheckResult } from "./check.js";
export { LogTree, contentHash, leafAt, leafHash, nodeHash, rootFromPath, tagged } from "./tree.js";
export { checkKeepers } from "./keepers.js";
export type { KeepersRequest, KeepersResult } from "./keepers.js";
