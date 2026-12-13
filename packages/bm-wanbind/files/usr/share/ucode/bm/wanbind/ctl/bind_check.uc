// What `bind` would say, without writing anything.
//
// T61, out of `service.uc`, and it is ten lines because that is the whole
// point of T56: the check and the write read ONE answer. `ctl/bind.context`
// is the single reading of the router and `model/bind_plan.plan` is the single
// decision over it; this renders the findings and touches nothing.
//
// WHAT IT CANNOT DO is be exhaustive, and saying so is part of the contract. A
// surface puts Save behind this answer, so it has to be the answer `bind`
// would give - but `bind` writes the section and asks `bm.wanbind.config` to
// read it back, and that reader is the only thing that decides. This is
// everything that can be known before the write: all of what a person can act
// on, and none of what only the file can settle.
//
// `allocated.writeTable` is the one thing in the plan that would touch the
// router, and only `bind` reads it. Nothing here allocates, writes or reloads.

import * as cfg from 'bm.wanbind.ctl.config';
import * as planModel from 'bm.wanbind.model.bind_plan';
import * as bindCtl from 'bm.wanbind.ctl.bind';
import * as supportCtl from 'bm.wanbind.ctl.support';

/**
 * What would be refused, or worth a second look, about a binding not yet made.
 *
 * The same shape `instance_check` has, for the same reason: a surface puts Save
 * behind this answer, so it has to be the answer `bind` would give. What it
 * cannot do is be exhaustive - `bind` writes the section and asks
 * `bm.wanbind.config` to read it back, and that reader is the only thing that
 * decides. This is everything that can be known before the write, which is all
 * of what a person can act on and none of what only the file can settle.
 */
export function bindCheck(args) {
	let snap = cfg.snapshot();
	let ctx = { snap: snap, supportConfigs: { bm_wanbind: snap } };
	let planned = planModel.plan(args, bindCtl.context(args, ctx));
	if (planned.ok)
		for (let one in supportCtl.forecast(planned.section, 'direct', ctx.live, ctx.supportConfigs)) push(planned.findings, one);

	// Rendered, and nothing else. The plan chose a priority and possibly a
	// routing table, and neither is written: `allocated.writeTable` is the one
	// thing in the answer that would touch the router, and only `bind` reads it.
	return { ok: planned.ok, findings: planned.findings };
};
