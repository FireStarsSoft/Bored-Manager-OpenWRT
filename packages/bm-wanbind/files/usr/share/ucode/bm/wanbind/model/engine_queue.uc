// Who is waiting for a WAN, in the order they asked.
//
// Arrival order is the only fair answer when a pool has run out, and the whole
// of this file is the three tricks that keep it from costing anything: leaving
// the queue is a delete from a map and nothing else, the array is walked by a
// head cursor that never goes back, and the array is rebuilt from the map once
// at the end of a pass rather than filtered on every departure.
//
// Nothing here reads the router or looks at a clock - `now` is handed in - so
// the whole of the queue's behaviour, including the one drift it is known to
// have, can be asked about with an object.

// ---------------------------------------------------------------------------
// The waiting queue. Order of arrival, which is the only fair answer when a
// pool has run out: the client that has been waiting longest goes next.

/** Adds `mac` to the back of the wait queue at time `now`, recording its
 * arrival order. Does nothing - not even bump `nextOrder` - for a `mac`
 * already waiting or already `held`, so calling this twice for the same
 * client is safe and costs nothing on the second call. */
export function enqueue(st, mac, now) {
	if (st.waiting[mac] || st.held[mac])
		return;

	st.waiting[mac] = { enqueuedAt: now, order: st.nextOrder };
	st.nextOrder = st.nextOrder + 1;
	push(st.waitOrder, mac);
};

/** Removes `mac` from the wait queue - a delete from `st.waiting` only; its
 * slot in `st.waitOrder` is left behind and skipped by `nextWaiting()` below
 * rather than removed by a linear scan, until `compactQueue()` next rebuilds
 * the array. Does nothing, and raises nothing, for a `mac` that was not
 * waiting. */
export function dequeue(st, mac) {
	// The array entry is left behind and skipped when it is reached. Removing
	// it would be a linear scan on a queue that may be thousands long, and the
	// only cost of leaving it is a string until the next compaction.
	delete st.waiting[mac];
};

/** The next MAC still genuinely waiting, or null. */
export function nextWaiting(st) {
	while (st.waitHead < length(st.waitOrder)) {
		let mac = st.waitOrder[st.waitHead];
		st.waitHead = st.waitHead + 1;

		if (st.waiting[mac])
			return mac;
	}

	// Everything before the head is gone; start the array again rather than
	// letting it grow for the life of the process.
	st.waitOrder = [];
	st.waitHead = 0;
	return null;
};

/**
 * Rebuild the queue array from the queue map, in arrival order.
 *
 * Called once at the end of a pass, never on the fast path. Rebuilding rather
 * than filtering is deliberate: the array and the map drift in exactly one way
 * - a client the drain loop took off the front and could not seat is still in
 * the map and no longer in the array - and rebuilding from the map is the only
 * form of this that cannot silently lose somebody. It is O(n log n) on the
 * number waiting, once every thirty seconds, against a fast path that stays
 * constant time.
 */
export function compactQueue(st) {
	let kept = [];
	for (let mac in st.waiting)
		push(kept, mac);

	sort(kept, (a, b) => st.waiting[a].order - st.waiting[b].order);

	st.waitOrder = kept;
	st.waitHead = 0;
};
