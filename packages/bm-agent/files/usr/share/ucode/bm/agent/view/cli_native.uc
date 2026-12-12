/** Print the selected backend and firmware compatibility without promoting an
 * old agent's native availability flag into an unreported backend decision.
 */
export function printNative(data, io) {
	data = type(data) == 'object' ? data : {};
	let backend = (data.backend == 'bmfast' || data.backend == 'ucode') ? data.backend : 'unknown';
	let rules = data.rulesSafe === true ? 'verified' : data.rulesSafe === false ? 'unsafe' : 'unknown';
	let automatic = data.autoQualified === true ? 'qualified' : data.autoQualified === false ? 'not qualified' : 'unknown';
	io.out(sprintf('\nbackend %s; automatic native %s; rule library %s\n', backend, automatic, rules));
	if (type(data.profile) == 'string' && length(data.profile)) io.out('  profile: ' + data.profile + '\n');
	if (type(data.reason) == 'string' && length(data.reason)) io.out('  fallback: ' + data.reason + '\n');
	if (type(data.ruleReason) == 'string' && length(data.ruleReason)) io.out('  rules: ' + data.ruleReason + '\n');
};
