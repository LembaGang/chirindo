// Comparing what a proof claims with the Bitcoin block itself, as two block explorers show
// it (docs/spec/witness-log-1.md section 4).

import { readBlocks, type AnchorCheck } from "./receipt.js";
import { EXIT } from "./state.js";

// A receipt without a Bitcoin proof after this long is overdue.
export const OVERDUE_MS = 48 * 3_600_000;

export interface BitcoinAnswer {
  exit: number;
  text: string;
  confirmed?: boolean;
}

// A block this long after the receipt's own time doesn't support that time.
const LATE_MS = 48 * 3_600_000;
// A block can't be older than what it holds. Its miner sets its time, though: Bitcoin
// takes one up to two hours ahead of the network's clock, and any that is later than the
// median of the eleven blocks before, usually about an hour behind. So a time up to two
// hours too early proves nothing, and an earlier one means that a date is false.
const EARLY_MS = 2 * 3_600_000;

// `newest` is the time of the receipt that everything checked rests on.
export async function compareWithBitcoin(a: AnchorCheck | undefined, receivedAt: string, newest: string): Promise<BitcoinAnswer> {
  if (a === undefined || a.claims.length === 0) {
    const late = Date.now() - Date.parse(newest) > OVERDUE_MS;
    return late
      ? { exit: EXIT.overdue, text: `Bitcoin: OVERDUE. The receipt is from ${newest}, more than 48 hours ago, and there is no block for it here. The receipt itself is not in doubt.` }
      : { exit: EXIT.ok, text: "There is nothing to compare yet with Bitcoin. A block confirms a receipt some hours later, within 48 hours; until then it rests on the witness's signature. That is normal." };
  }
  const wrong: number[] = [];
  let trouble = "";
  for (const claim of a.claims.slice(0, 4)) {
    let blocks;
    try {
      blocks = await readBlocks(claim.height);
    } catch (e) {
      trouble = `${(e as Error).message}. Block ${claim.height} must have the merkle root ${claim.merkleRoot}; any Bitcoin node or explorer shows it`;
      continue;
    }
    if (blocks.some((b) => b.root !== claim.merkleRoot)) {
      wrong.push(claim.height);
      continue;
    }
    const time = blocks[0]!.time;
    const from = blocks.map((b) => b.from).join(" and ");
    if (Date.parse(a.createdAt) - Date.parse(time) > EARLY_MS) {
      return { exit: EXIT.unreadable, text: `Bitcoin: REFUSED. Block ${claim.height} was mined on ${time}, before the witness says it made this batch (${a.createdAt}; the receipt says ${receivedAt}). A block can't hold what didn't exist yet, so one of these dates is false (read from ${from}).` };
    }
    if (Date.parse(time) - Date.parse(receivedAt) > LATE_MS) {
      return { exit: EXIT.unreadable, text: `Bitcoin: DOES NOT SUPPORT THE DATE. The receipt says ${receivedAt}, and Bitcoin shows only that it existed by ${time} (block ${claim.height}, read from ${from}).` };
    }
    return { exit: EXIT.ok, confirmed: true, text: `Bitcoin: confirmed. The receipt existed by ${time}, when block ${claim.height} was mined (read from ${from}).` };
  }
  if (trouble !== "") return { exit: EXIT.unreachable, text: `Bitcoin: NOT CHECKED (${trouble}).` };
  return { exit: EXIT.unreadable, text: `Bitcoin: DOES NOT MATCH. The proof names block ${wrong.join(", ")}, and that block has another merkle root. This says nothing against the log; the receipt rests on the witness's signature.` };
}
