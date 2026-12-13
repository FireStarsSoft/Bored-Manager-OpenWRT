// Stub of ucode-mod-rtnl for the compile-time syntax check. See ../README.md.
//
// This one used to store a rule table and a route table itself, which made it
// the one stub on this search path that a syntax check could not run safely -
// the search path here is shared with every module load above, and a "stub"
// that remembers a write is a stub that would start writing configuration the
// moment a probe and a plain compile check touched the same process. T07 moved
// that storing behaviour out to ../fakes/rtnl.uc, which only the probe run
// puts on the path, and left this file to do what every stub here does:
// nothing. `netlink.uc` and `layout.uc` both read constants off `rtnl.const ??
// {}`, never bare, so the values below being present or absent changes nothing
// about whether either module loads - they are kept because a stub that
// answers a real router's own numbers, even while doing nothing with them, is
// worth more than one that does not.

const CONSTANTS = {
	AF_INET: 2,
	AF_INET6: 10,

	RTM_NEWROUTE: 24,
	RTM_DELROUTE: 25,
	RTM_GETROUTE: 26,
	RTM_NEWRULE: 32,
	RTM_DELRULE: 33,
	RTM_GETRULE: 34,

	NLM_F_REQUEST: 1,
	NLM_F_ACK: 4,
	NLM_F_DUMP: 768,
	NLM_F_REPLACE: 256,
	NLM_F_EXCL: 512,
	NLM_F_CREATE: 1024,

	FR_ACT_UNSPEC: 0,
	FR_ACT_TO_TBL: 1,
	FR_ACT_BLACKHOLE: 6,
	FR_ACT_UNREACHABLE: 7,

	RTN_UNSPEC: 0,
	RTN_UNICAST: 1,
	RTN_BLACKHOLE: 6,
	RTN_UNREACHABLE: 7,

	RT_SCOPE_UNIVERSE: 0,
	RT_SCOPE_LINK: 253,
	RT_SCOPE_HOST: 254,
	RT_SCOPE_NOWHERE: 255,

	RT_TABLE_MAIN: 254,
	RT_TABLE_LOCAL: 255
};

export { CONSTANTS as 'const' };

export function request(cmd, flags, payload) { return null; };
export function listener(callback, groups) { return null; };
export function error(numeric) { return null; };
