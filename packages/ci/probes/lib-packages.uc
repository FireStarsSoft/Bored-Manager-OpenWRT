// The six UCI package names, and the two properties that make them one list.
//
// `bm/lib/uci_packages.uc` exists because two layers held the same six names
// privately and no edge lets either import the other: `bm/api/uci_text.uc`
// checked a name against its copy before asking for an `uci export` argv, and
// `bm/agent/model/snapshot_meta.uc` walked its copy to decide what a snapshot
// COVERS. Recorded as O78, closed at T38.
//
// WHAT THIS FILE ASSERTS THAT NEITHER SIBLING PROBE CAN. The two properties
// are about the relationship between three files, so an assertion inside any
// one of them proves only its own half:
//
//   ONE LIST      the api door and the model walk answer the same six names.
//                 If they ever differ, `agent/ctl/snapshot.take()` asks
//                 `uci_text.exportPackage` for a package the api door refuses
//                 and - since T37 made a refusal fail the whole take - the
//                 router stops being able to snapshot AT ALL, including the
//                 guard snapshot armed before every write. That is why this
//                 is asserted across the three modules rather than inside
//                 one.
//   NOT A HANDLE  what leaves is a copy, and `known()` reads neither copy.
//                 ucode has no `freeze` and `const` binds the NAME, so an
//                 exported array is an allowlist any module in the process
//                 can grow: one `push()` from anywhere would have made
//                 `known('wireless')` true in every importer at once.
//
// The second is asserted BY DOING IT - pushing into what came back and asking
// again - because a comment saying "this is a copy" is exactly the claim that
// stops being true without anybody noticing.

import * as packages from 'bm.lib.uci_packages';
import * as uciText from 'bm.api.uci_text';
import * as snapshotMeta from 'bm.agent.model.snapshot_meta';

import { check, report } from 'probe';

// ------------------------------------------------------------------ the six

const SIX = '[ "network", "firewall", "dhcp", "bm_agent", "bm_pppoe", "bm_wanbind" ]';

check('packages() answers the six, in the order the list was written',
	sprintf('%J', packages.packages()), SIX);
check('count() agrees with it without handing out a copy to count',
	packages.count(), 6);
check('and count() is what length() of the list says, which is the whole of what it promises',
	packages.count(), length(packages.packages()));

// ------------------------------------------------------- known() is closed

check('a package this project writes is known', packages.known('network'), true);
check('so is one of its own', packages.known('bm_wanbind'), true);
check('a package on the router that belongs to somebody else is not - a restore that put back a wireless password would be a surprise nobody asked for',
	packages.known('wireless'), false);
check('nor is an empty string', packages.known(''), false);
check('nor null', packages.known(null), false);
check('nor a number, which is the one that would raise if the type test went',
	packages.known(0), false);
check('nor an array', packages.known([]), false);
check('the answer is a bool and not the position `in` would give',
	type(packages.known('dhcp')), 'bool');

// -------------------------------------------- a copy, and a fresh one each time

let mine = packages.packages();

push(mine, 'wireless');

check('growing what came back does not grow the list', length(packages.packages()), 6);
check('AND IT DOES NOT MAKE THE NEW NAME KNOWN, which is the failure the private array exists to prevent',
	packages.known('wireless'), false);

let sorted = packages.packages();

sort(sorted);

check('sorting what came back does not reorder the next answer - sort() is in place in ucode and hands back the same array',
	sprintf('%J', packages.packages()), SIX);

let emptied = packages.packages();

while (length(emptied))
	pop(emptied);

check('emptying what came back leaves the next answer whole', length(packages.packages()), 6);

// ------------------------------------------------- one list, three modules
//
// The point of the file. Each of the three below reads the same private
// array; two of them used to hold their own.

check('the api door answers the same six',
	sprintf('%J', uciText.packages()), sprintf('%J', packages.packages()));
check('and the model walk answers them too',
	sprintf('%J', snapshotMeta.packages()), sprintf('%J', packages.packages()));

for (let name in packages.packages()) {
	check('the api door knows ' + name + ', so exportPackage will not refuse what a take asks for',
		uciText.known(name), true);
	check('and the model knows ' + name + ', so a meta.json naming it survives a restore',
		snapshotMeta.known(name), true);
}

check('a name none of them should take is refused at the api door',
	uciText.known('wireless'), false);
check('and at the model', snapshotMeta.known('wireless'), false);

// THE EXPORTED CONST IS STILL A CONST AND STILL COPYABLE-INTO, which is why
// `packages()` exists beside it. `snapshot_meta.PACKAGES` is kept for
// `bm/snapshot.uc`'s shim, which re-exports it under the name 2.5.0 callers
// import; anything that WALKS the list asks for a fresh one. Pushing into it
// must not reach `known()` - that is the T37 defect, arrived at from the
// other side.
push(snapshotMeta.PACKAGES, 'wireless');

check('pushing into the model export does not make the name known there',
	snapshotMeta.known('wireless'), false);
check('nor at the api door', uciText.known('wireless'), false);
check('nor in the lib the two of them read', packages.known('wireless'), false);
check('and the fresh walk is still six', length(snapshotMeta.packages()), 6);

report();
