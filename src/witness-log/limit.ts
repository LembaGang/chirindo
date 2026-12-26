// A check always ends: after so much computing it stops, whatever a stranger's files hold. Every
// loop over what was handed over calls `pause` as often as it goes round. Time in which nothing is
// computed, while a witness is asked for example, doesn't count, and neither does a busy machine.

import { AsyncLocalStorage } from "node:async_hooks";
import { TooLong } from "./state.js";

// Four times what a log of a million entries with 100,000 receipts took, in 2026 on a small server.
export const LIMIT = { ms: 300_000 };

const running = new AsyncLocalStorage<number>();
const computed = (): number => {
  const { user, system } = process.cpuUsage();
  return (user + system) / 1000;
};

// Does this with the limit, or without one. Within another check, that one's holds.
export const within = <T>(limits: boolean, work: () => Promise<T>, ms = LIMIT.ms): Promise<T> => (!limits || running.getStore() !== undefined ? work() : running.run(computed() + ms, work));

// One part of a check, with no more than half of the time that is left.
export function halfOf<T>(work: () => Promise<T>): Promise<T> {
  const end = running.getStore();
  const now = computed();
  return end === undefined ? work() : running.run(now + (end - now) / 2, work);
}

// Looking at the clock takes as long as some hundred small steps. `n`: how many this one counts for.
const STEPS = 512;
let steps = 0;
export function late(n = 1): boolean {
  if ((steps += n) < STEPS) return false;
  steps = 0;
  const end = running.getStore();
  return end !== undefined && computed() > end;
}

export const isLate = (): boolean => late(STEPS);
export const tooLong = (): TooLong => new TooLong(LIMIT.ms / 1000);

export function pause(n = 1): void {
  if (late(n)) throw tooLong();
}
// Before something that can take long by itself.
export const look = (): void => pause(STEPS);
