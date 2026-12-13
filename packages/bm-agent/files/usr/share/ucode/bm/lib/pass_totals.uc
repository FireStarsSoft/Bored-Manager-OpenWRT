// Bounded cumulative pass evidence. Updating one pass performs no I/O.
// Millisecond buckets 0..3000 are exact; 3001 contains every over-budget pass.
// A process identity plus generation distinguishes independent counter epochs.
/** Fixed pass acceptance budget; shared by both daemon accumulators. */
export const BUDGET_MS = 3000;

/** Empty bounded counters for one process-local generation. */
export function create(generation) {
	return {
		generation: type(generation) == 'int' ? generation : 0,
		attempts: 0, completed: 0, unread: 0, errors: 0, clockErrors: 0,
		samples: 0, totalMs: 0, maxMs: null, overBudget: 0, histogram: {}
	};
};

/** Account for one attempt with monotonic readings and ok/unread/error outcome. */
export function record(state, started, ended, outcome) {
	state.attempts++;
	if (outcome == 'ok')
		state.completed++;
	else if (outcome == 'unread')
		state.unread++;
	else
		state.errors++;

	if (type(started) != 'int' || type(ended) != 'int' || started <= 0 || ended < started) {
		state.clockErrors++;
		return false;
	}

	let ms = ended - started;
	let bucket = sprintf('%d', ms > BUDGET_MS ? BUDGET_MS + 1 : ms);
	state.histogram[bucket] = (state.histogram[bucket] ?? 0) + 1;
	state.samples++;
	state.totalMs += ms;
	if (state.maxMs == null || ms > state.maxMs)
		state.maxMs = ms;
	if (ms > BUDGET_MS)
		state.overBudget++;
	return true;
};

/** Copy counters without exposing the live histogram to readers. */
export function snapshot(state) {
	return { ...state, histogram: { ...state.histogram }, schema: 1,
		clock: 'monotonic', budgetMs: BUDGET_MS,
		read: state.samples > 0 && state.clockErrors == 0 };
};
