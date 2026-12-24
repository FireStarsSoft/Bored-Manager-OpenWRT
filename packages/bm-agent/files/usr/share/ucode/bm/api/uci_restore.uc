// Putting a refused write back, IN PLACE. §4.5's `restoreInPlace` row, in its
// own file because `bm/api/uci_commit.uc` reached the api layer's 300-line
// ceiling once the load-before-commit evidence was written out beside the code
// it explains (recorded as a split in the T14 report). The cut is the subject:
// `uci_commit.uc` decides whether a change becomes a file, and this decides
// what the file should say after a change was refused.
//
// IN PLACE IS THE WHOLE OF IT, and the reason is that FILE ORDER IS SEMANTIC
// in this tree - `readDirect` awards a contested priority to the section it
// reaches FIRST. libuci APPENDS a section it is asked to create (`uc_uci_add`,
// `ucode-src/lib/uci.c:880-`; `set` with three arguments, `:1014-`), so a
// restore that deleted and re-created moved the section it claims to have put
// back to the end of the file and handed its priority to whichever section had
// just been refused: "the failure was caused by an edit the operator had been
// told had failed"
// (`packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl/bind.uc:243-250`).
//
// SO DOES RE-CREATING ONE THAT IS GONE, which is the half the port missed and
// the reason `previous.index` is in §4.5's shape. When the refused write
// REMOVED the section, putting it back with `set(pkg, sec, type)` appends it -
// the same move, by the same C, on the one path this function exists to code
// for. `reorder` (`uci.c:1509-`, `uci_reorder_section` at `ucode-src/lib/uci.c:1540`) is what puts
// it at the number it held, and a `previous` carrying no usable index is
// refused rather than appended.

// WHAT `restoreInPlace` ANSWERS (`packages/docs/layers.md#anchor:api-answers`),
// in three shapes and no fourth:
//
//   a value    `{ok:true, readBack, unrestored, disagreed}` - the section is
//              back where it stood and the READ-BACK SAYS SO: `disagreed` is the
//              keys the file does not show holding what `previous` asked for,
//              empty when every one of them does, and `[ "." ]` when the
//              section itself did not read back at all (O59).
//   a refusal  `{ok:false, reason}` from `bm/lib/errors.uc:65`, either this
//              file's own (no section name, a `previous` that is not a snapshot
//              record, a re-create with no `.index` to put it back at) or one
//              handed straight on from `api/uci_edit`'s `del`/`withCursor`.
//              THE CALL IS WHAT HAS TO CHANGE; retrying it refuses again.
//   `null`     uci did not answer - which here always means the commit did not:
//              no cursor, a package that would not load, a flash that would not
//              take the write (`api/uci_commit.commit`). RETRY OR TELL AN
//              OPERATOR, and read `logread` for the sentence, because a null
//              carries none.
//
// AND `null` IS NOT `{ok:false}`: a caller that reads `.ok` off one raises
// (`ucode-src/vm.c:1204-1207`), so the test is `=== null` first.

import { err } from 'bm.lib.log';
import { isRefusal, refusal } from 'bm.lib.errors';
import { readSection } from 'bm.api.uci_cursor';
import { bookkeeping, renderValue, same } from 'bm.api.uci_render';
import { del, withCursor } from 'bm.api.uci_edit';
import { commit } from 'bm.api.uci_commit';

/**
 * A refusal this file decided on - logged as well as returned.
 *
 * `api/uci_edit.refuse` is the same shape and is deliberately not imported:
 * that one is silent, and §4's rule is that a refusal reaches an operator even
 * when the caller throws the value away. The refusals `del` and `withCursor`
 * hand back are passed on unchanged and stay that file's to log.
 */
function refuse(why) {
	err('uci.restoreInPlace refused: ' + why);

	return refusal(why);
}

/**
 * The keys the read-back does not show holding what `previous` asked for.
 *
 * THE READ-BACK WAS BEING TAKEN AND NOT LOOKED AT (O59, closed at T44). This
 * function has always answered `readBack: readSection(...)` and always left
 * the comparing to somebody who never did it - which made the read-back
 * decoration rather than evidence. §4's convention 3 as D152 words it asks for
 * a read-back where the OS has readable state, and `/etc/config/<pkg>` is
 * readable the instant the commit lands; the half that was missing is the
 * COMPARE.
 *
 * `unrestored` is excluded rather than counted: those keys are already known
 * to be absent and already said so out loud, and uci stores an empty option by
 * deleting it (`ucode-src/lib/uci.c:964-965`), so a second complaint about the same key
 * would be the same fact twice under two names.
 *
 * Comparison is `uci_render.same()`, the comparator the write side renders
 * through, so "what was asked for" and "what came back" are put through one
 * spelling of equality and not two. A `readBack` that is not an object at all
 * - the section is gone, or the package would not read - is one finding
 * (`.`), not one per key: naming twenty options absent when the section itself
 * never came back says the wrong thing about the same failure.
 */
function disagreements(pkg, sec, previous, after, unrestored) {
	if (type(after) != 'object' || isRefusal(after)) {
		err('uci.restoreInPlace on ' + pkg + '.' + sec +
			': the commit was saved and the section did not read back, so what is on disk now is unknown');

		return [ '.' ];
	}

	let missed = {};

	for (let key in unrestored)
		missed[key] = true;

	let out = [];

	for (let key in previous.options) {
		if (bookkeeping(key) || exists(missed, key))
			continue;

		if (!same(after[key], renderValue(previous.options[key])))
			push(out, key);
	}

	// And an option the failed write ADDED that is still standing. The loop
	// above cannot see one: it walks what `previous` held, and this is by
	// definition a key `previous` does not have.
	for (let key in after) {
		if (bookkeeping(key) || exists(previous.options, key) || exists(missed, key))
			continue;

		push(out, key);
	}

	if (length(out))
		err('uci.restoreInPlace on ' + pkg + '.' + sec + ': ' + sprintf('%J', out) +
			' did not read back as the snapshot recorded them - the write was saved, so this is what is on disk; check /etc/config/' + pkg + ' by hand');

	return out;
}

/**
 * Put a refused write back, IN PLACE. `putBack` at
 * `packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl/bind.uc:255-296`,
 * with §4's third convention added: it commits, and it reads back.
 *
 * `{ok:true, readBack, unrestored, disagreed}`, a refusal for a call this file
 * or `api/uci_edit` will not make, or `null` for a commit uci did not answer. The
 * third is the one a caller most often gets wrong: it is not "the restore was
 * refused", it is "the write is saved in /tmp/.uci and the flash cycle did not
 * happen", and `logread` holds the sentence.
 *
 * `previous` is `{type, options, index}` - the shape `snapshot().byName[sec]`
 * hands back, so a caller holds one snapshot record and gives it straight
 * back. TAKE IT FROM A `{fresh:true}` SNAPSHOT. A cached one can predate a
 * foreign `uci set` that was saved and not committed: those deltas are
 * overlaid on every fresh cursor's reads while `/etc/config/<pkg>` has not
 * moved (`uci.c:1626-1628`), so `(mtime, size)` cannot see them and the entry
 * is bounded only by `TTL` - and this is the one function that writes a
 * `previous` back to flash.
 *
 * `null` for `previous` is a section the failed write CREATED, and the correct
 * undo of a create is the delete.
 *
 * AN OPTION STORED AS `''` CANNOT BE PUT BACK, and this says so rather than
 * pretending. `set(config, section, option, '')` DELETES the option - "a value
 * of `\"\"` (empty string) can be used to delete an existing option"
 * (`uci.c:964-965`, demonstrated at `:1010-1011`) - so uci has no way to write
 * one, and `/etc/config` can nonetheless hold `option note ''` for `get_all`
 * to answer as `''`. Such an option is deleted deterministically, named in
 * `unrestored`, and logged: the alternative is a restore that reports success
 * over an option it silently dropped, which is the failure class this whole
 * function is an apology for.
 */
export function restoreInPlace(pkg, sec, previous) {
	if (type(sec) != 'string' || !length(sec))
		return refuse('restoreInPlace needs a section');

	// The correct undo of a refused CREATE is the delete.
	if (previous === null) {
		let dropped = del(pkg, sec, null);

		if (!dropped.ok)
			return dropped;

		let gone = commit(pkg);

		// `commit` answers null when uci did not answer at all, and reading
		// `.ok` off that raises rather than being false. The delete IS saved in
		// /tmp/.uci at this point and the caller has to know that the flash cycle
		// is the part that did not happen - `api/uci_commit.commit` has already
		// said which road it was.
		if (gone === null)
			return null;

		if (!gone.ok)
			return gone;

		// THE UNDO OF A CREATE IS A DELETE, so the read-back that proves it is
		// a section that is NOT there (O59). `readSection` answers `null` for a
		// section no longer in the file; anything else means the delete was
		// saved and committed and the section survived it, which is the one
		// outcome this road may not report as a success in silence.
		let after = readSection(pkg, sec);

		if (isRefusal(after)) {
			err('uci.restoreInPlace on ' + pkg + '.' + sec +
				': the delete committed and the read-back would not be made, so whether the section is gone is unknown');

			return { ok: true, readBack: after, unrestored: [], disagreed: [ '.' ] };
		}

		if (after !== null) {
			err('uci.restoreInPlace on ' + pkg + '.' + sec +
				': the delete committed and the section is still in the file - the create this was undoing is still standing');

			return { ok: true, readBack: after, unrestored: [], disagreed: [ '.' ] };
		}

		return { ok: true, readBack: null, unrestored: [], disagreed: [] };
	}

	if (type(previous) != 'object' || type(previous.options) != 'object' ||
	    type(previous.type) != 'string' || !length(previous.type))
		return refuse('restoreInPlace needs {type, options, index} from the snapshot, or null for a section the write created');

	let held = readSection(pkg, sec);

	// `readSection` refuses a package name it will not build a call out of, and
	// that object is TRUTHY: read as "the section is there" it would send the
	// whole write down the not-a-re-create road and drop the `reorder` this
	// function exists for. Handed on as the refusal it is.
	if (isRefusal(held))
		return held;

	let recreate = (held === null);

	if (recreate && (type(previous.index) != 'int' || previous.index < 0))
		return refuse('restoreInPlace: ' + pkg + '.' + sec + ' is GONE and previous carries no .index, so re-creating it would append it to the end of the file and hand its priority to whichever section follows - pass the record snapshot().byName gives you');

	let unrestored = [];

	let put = withCursor(pkg, 'restoreInPlace', (cur) => {
		// Only when the failed write REMOVED it. A section that is still there
		// is written over where it stands; asking for it again is what would
		// move it.
		if (recreate && cur.set(pkg, sec, previous.type) !== true)
			return false;

		for (let key in previous.options) {
			if (bookkeeping(key))
				continue;

			let value = renderValue(previous.options[key]);

			if (value === null || (type(value) == 'string' && !length(value))) {
				push(unrestored, key);

				// Deterministic rather than accidental: `set(..., '')` would
				// remove it anyway, and a value uci cannot hold was never in
				// the file this record claims to describe.
				if (!recreate && exists(held, key) && cur.delete(pkg, sec, key) !== true)
					return false;

				continue;
			}

			if (cur.set(pkg, sec, key, value) !== true)
				return false;
		}

		// And the options the failed write added that were not there before it.
		for (let key in recreate ? {} : held) {
			if (bookkeeping(key) || exists(previous.options, key))
				continue;

			if (cur.delete(pkg, sec, key) !== true)
				return false;
		}

		// Back to the position it held, on the same cursor and inside the same
		// save - the append the re-create above just performed, undone.
		return recreate ? (cur.reorder(pkg, sec, previous.index) === true) : true;
	});

	if (!put.ok)
		return put;

	// SAID BEFORE THE COMMIT, NOT AFTER IT. What could not be put back is known
	// the moment the write is saved, and the roads out below include one that
	// answers `null` and carries no `unrestored` list at all - a commit uci did
	// not answer. Logging it here is the only place from which every road out
	// has said it.
	if (length(unrestored))
		err('uci.restoreInPlace on ' + pkg + '.' + sec + ': ' + sprintf('%J', unrestored) +
			' could not be put back - uci stores an empty option by deleting it (uci.c:964-965), so those options are ABSENT rather than empty; check /etc/config/' + pkg + ' by hand');

	let landed = commit(pkg);

	if (landed === null)
		return null;

	if (!landed.ok)
		return landed;

	let after = readSection(pkg, sec);

	return { ok: true, readBack: after, unrestored: unrestored,
		disagreed: disagreements(pkg, sec, previous, after, unrestored) };
};
