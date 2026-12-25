// Time that passes, in ms, for whatever waits. The system's clock can be set back meanwhile, by an
// hour or a year, and a wait that goes by it is then that much longer.
export const clock = (): number => performance.now();

export const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

// Whether a moment that was noted by the system's clock is longer ago than this. One that lies ahead
// by more than that was noted before the clock was set back, and says nothing any more.
export const longAgo = (then: number, ms: number): boolean => Math.abs(Date.now() - then) > ms;
