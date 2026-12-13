/* SPDX-License-Identifier: Apache-2.0
 * ABI 1 snapshots. All state is owned by ucode values, so handles and their
 * rows survive GC together and release without retaining any kernel fd.
 */
#include "bmfast.h"
#include <ucode/module.h>
#include <inttypes.h>
#include <limits.h>

static uc_value_t *rows_of(uc_vm_t *vm) { return bm_get(_uc_fn_this_res(vm), "_rows"); }
static enum bm_kind kind_of(uc_vm_t *vm) { return bm_num(_uc_fn_this_res(vm), "_kind"); }

static uc_value_t *all(uc_vm_t *vm, size_t nargs) { return ucv_get(rows_of(vm)); }
static uc_value_t *count(uc_vm_t *vm, size_t nargs) { return ucv_uint64_new(ucv_array_length(rows_of(vm))); }

static uc_value_t *select_rows(uc_vm_t *vm, const char *key, uc_value_t *wanted, bool number)
{
	uc_value_t *out = ucv_array_new(vm), *rows = rows_of(vm);
	for (size_t i = 0; i < ucv_array_length(rows); i++) {
		uc_value_t *row = ucv_array_get(rows, i);
		bool hit = number ? bm_num(row, key) == bm_int(wanted, -1) : !strcmp(bm_text(row, key), bm_str(wanted));
		if (hit) ucv_array_push(out, ucv_get(row));
	}
	return out;
}

static uc_value_t *find(uc_vm_t *vm, size_t nargs) { return select_rows(vm, "pref", uc_fn_arg(0), true); }
static uc_value_t *by_src(uc_vm_t *vm, size_t nargs) { return select_rows(vm, "cidr", uc_fn_arg(0), false); }
static uc_value_t *by_dev(uc_vm_t *vm, size_t nargs) { return select_rows(vm, "dev", uc_fn_arg(0), false); }
static uc_value_t *table(uc_vm_t *vm, size_t nargs) { return select_rows(vm, "table", uc_fn_arg(0), true); }

static uc_value_t *by_index(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *arg = uc_fn_arg(0);
	if (ucv_type(arg) == UC_STRING) return by_dev(vm, nargs);
	uc_value_t *out = ucv_object_new(vm);
	ucv_object_add(out, "asked", ucv_get(arg));
	bm_b(out, "ok", false); bm_s(out, "reason", "no-ifindex");
	return out;
}

static uc_value_t *by_ip(uc_vm_t *vm, size_t nargs)
{
	const char *asked = bm_str(uc_fn_arg(0));
	char *copy = strdup(asked);
	if (!copy) return NULL;
	char *slash = strchr(copy, '/');
	if (slash) *slash = 0;
	uc_value_t *key = ucv_string_new(copy);
	free(copy);
	uc_value_t *out = select_rows(vm, "ip", key, false);
	ucv_put(key);
	return out;
}

static uc_value_t *band(uc_vm_t *vm, size_t nargs)
{
	int64_t low = bm_int(uc_fn_arg(0), 0), high = bm_int(uc_fn_arg(1), UINT32_MAX);
	uc_value_t *out = ucv_array_new(vm), *rows = rows_of(vm);
	for (size_t i = 0; i < ucv_array_length(rows); i++) {
		uc_value_t *row = ucv_array_get(rows, i);
		if (bm_num(row, "pref") >= low && bm_num(row, "pref") <= high) ucv_array_push(out, ucv_get(row));
	}
	return out;
}

static uc_value_t *has_bare(uc_vm_t *vm, size_t nargs)
{
	int64_t pref = bm_int(uc_fn_arg(0), -1), tab = bm_int(uc_fn_arg(1), -1);
	uc_value_t *rows = rows_of(vm);
	for (size_t i = 0; i < ucv_array_length(rows); i++) {
		uc_value_t *row = ucv_array_get(rows, i);
		if (bm_num(row, "pref") == pref && bm_num(row, "table") == tab &&
		    !*bm_text(row, "cidr") && !*bm_text(row, "dst")) return ucv_boolean_new(true);
	}
	return ucv_boolean_new(false);
}

static char *rule_key(uc_value_t *row)
{
	char *key = NULL;
	if (asprintf(&key, "%" PRId64 "|%s|%s|%" PRId64, bm_num(row, "pref"),
	             bm_text(row, "cidr"), bm_text(row, "dst"), bm_num(row, "table")) < 0) return NULL;
	return key;
}

static uc_value_t *key_map(uc_vm_t *vm, uc_value_t *rows)
{
	uc_value_t *map = ucv_object_new(vm);
	for (size_t i = 0; i < ucv_array_length(rows); i++) {
		char *key = rule_key(ucv_array_get(rows, i));
		if (!key) { ucv_put(map); return NULL; }
		bm_b(map, key, true); free(key);
	}
	return map;
}

static uc_value_t *diff(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *wanted = uc_fn_arg(0), *rows = rows_of(vm), *held = key_map(vm, rows);
	if (!held) return NULL;
	uc_value_t *want = ucv_object_new(vm), *missing = ucv_array_new(vm), *extra = ucv_array_new(vm);
	for (size_t i = 0; i < ucv_array_length(wanted); i++) {
		uc_value_t *key = ucv_array_get(wanted, i);
		bm_b(want, bm_str(key), true);
		if (!bm_get(held, bm_str(key))) ucv_array_push(missing, ucv_get(key));
	}
	int64_t low = bm_int(uc_fn_arg(1), 0), high = bm_int(uc_fn_arg(2), UINT32_MAX);
	bool banded = ucv_type(uc_fn_arg(1)) == UC_INTEGER || ucv_type(uc_fn_arg(2)) == UC_INTEGER;
	for (size_t i = 0; i < ucv_array_length(rows); i++) {
		uc_value_t *row = ucv_array_get(rows, i);
		if (banded && (bm_num(row, "pref") < low || bm_num(row, "pref") > high)) continue;
		char *key = rule_key(row);
		if (!key) { ucv_put(want); ucv_put(held); ucv_put(missing); ucv_put(extra); return NULL; }
		if (!bm_get(want, key)) ucv_array_push(extra, ucv_string_new(key));
		free(key);
	}
	ucv_put(want); ucv_put(held);
	uc_value_t *out = ucv_object_new(vm);
	ucv_object_add(out, "missing", missing); ucv_object_add(out, "extra", extra);
	return out;
}

static uc_value_t *page(uc_vm_t *vm, size_t nargs)
{
	enum bm_kind kind = kind_of(vm);
	bool route = kind == BM_ROUTES, lease = kind == BM_LEASES;
	uc_value_t *rows = rows_of(vm), *selected = ucv_array_new(vm);
	int64_t from = lease ? bm_number(uc_fn_arg(0), 0) : bm_int(uc_fn_arg(route ? 1 : 0), 0);
	int64_t take = lease ? bm_number(uc_fn_arg(1), 0) : bm_int(uc_fn_arg(route ? 2 : 1), 0);
	if (from < 0) from = 0;
	if (lease && take <= 0) return selected;
	if (take <= 0) take = INT64_MAX;
	int64_t wanted_table = bm_int(uc_fn_arg(0), -1), seen = 0;
	const char *filter = bm_str(uc_fn_arg(2));
	for (size_t i = 0; i < ucv_array_length(rows); i++) {
		uc_value_t *row = ucv_array_get(rows, i);
		if (route && bm_num(row, "table") != wanted_table) continue;
		if (kind == BM_RULES && *filter && !strstr(bm_text(row, "cidr"), filter) && !strstr(bm_text(row, "dst"), filter)) continue;
		if (seen++ >= from && ucv_array_length(selected) < (uint64_t)take) ucv_array_push(selected, ucv_get(row));
	}
	if (lease) return selected;
	uc_value_t *out = ucv_object_new(vm);
	ucv_object_add(out, "rows", selected); bm_i(out, "offset", from); bm_i(out, "total", seen);
	return out;
}

static int compare_string(uc_value_t *a, uc_value_t *b, void *unused) { return strcmp(bm_str(a), bm_str(b)); }
static uc_value_t *tables(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *out = ucv_array_new(vm), *rows = rows_of(vm);
	int64_t previous = -1;
	for (size_t i = 0; i < ucv_array_length(rows); i++) {
		int64_t t = bm_num(ucv_array_get(rows, i), "table");
		if (t != previous) ucv_array_push(out, ucv_int64_new(t));
		previous = t;
	}
	return out;
}

static uc_value_t *default_devices(uc_vm_t *vm, size_t nargs)
{
	int64_t wanted = bm_int(uc_fn_arg(0), -1);
	uc_value_t *out = ucv_array_new(vm), *seen = ucv_object_new(vm), *rows = rows_of(vm);
	for (size_t i = 0; i < ucv_array_length(rows); i++) {
		uc_value_t *row = ucv_array_get(rows, i), *hops = bm_get(row, "nexthops");
		if (bm_num(row, "table") != wanted || *bm_text(row, "dst")) continue;
		if (*bm_text(row, "oif")) bm_b(seen, bm_text(row, "oif"), true);
		for (size_t h = 0; h < ucv_array_length(hops); h++) bm_b(seen, bm_str(ucv_array_get(hops, h)), true);
	}
	ucv_object_foreach(seen, key, value) { (void)value; ucv_array_push(out, ucv_string_new(key)); }
	ucv_put(seen); ucv_array_sort_r(out, compare_string, NULL);
	return out;
}

static uc_value_t *get(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *arg = uc_fn_arg(0);
	if (ucv_type(arg) != UC_STRING) return NULL;
	const char *key = bm_str(arg); char mac[18];
	if (kind_of(vm) == BM_LEASES) { if (!bm_mac(key, mac)) return NULL; key = mac; }
	return ucv_get(bm_get(bm_get(_uc_fn_this_res(vm), "_index"), key));
}

static uc_value_t *lease_by_ip(uc_vm_t *vm, size_t nargs)
{
	const char *key = bm_str(uc_fn_arg(0));
	char *copy = strdup(key); if (!copy) return NULL;
	char *start = copy; while (*start == ' ' || *start == '\t' || *start == '\n' || *start == '\r') start++;
	char *end = start + strlen(start); while (end > start && strchr(" \t\n\r", end[-1])) *--end = 0;
	uint32_t ip;
	uc_value_t *out = bm_ip(start, &ip) ? ucv_get(bm_get(bm_get(_uc_fn_this_res(vm), "_ips"), start)) : NULL;
	free(copy); return out;
}

static uc_value_t *names(uc_vm_t *vm, size_t nargs)
{
	int64_t from = bm_int(uc_fn_arg(0), 0), take = bm_int(uc_fn_arg(1), 100);
	if (from < 0) from = 0;
	if (take <= 0) take = 100;
	if (take > 1000) take = 1000;
	uc_value_t *rows = rows_of(vm), *out = ucv_array_new(vm);
	for (size_t i = from; i < ucv_array_length(rows) && ucv_array_length(out) < (uint64_t)take; i++)
		ucv_array_push(out, ucv_get(ucv_array_get(rows, i)));
	return out;
}

static uc_value_t *sum(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *prefixes = uc_fn_arg(0), *rows = rows_of(vm), *index = bm_get(_uc_fn_this_res(vm), "_index");
	bool valid = ucv_type(prefixes) == UC_ARRAY && ucv_array_length(prefixes);
	for (size_t i = 0; valid && i < ucv_array_length(prefixes); i++) valid = *bm_str(ucv_array_get(prefixes, i));
	if (!valid) {
		uc_value_t *out = ucv_object_new(vm);
		bm_s(out, "detail", "a prefix list is a non-empty array of non-empty strings");
		bm_b(out, "ok", false); bm_s(out, "reason", "bad-argument"); return out;
	}
	uint64_t totals[4] = {0}; size_t count = 0;
	const char *fields[] = {"rx", "tx", "rxPackets", "txPackets"};
	for (size_t i = 0; i < ucv_array_length(rows); i++) {
		const char *name = bm_str(ucv_array_get(rows, i)); bool hit = false;
		for (size_t p = 0; p < ucv_array_length(prefixes); p++) {
			const char *prefix = bm_str(ucv_array_get(prefixes, p));
			if (!strncmp(name, prefix, strlen(prefix))) { hit = true; break; }
		}
		if (!hit) continue;
		count++;
		for (int f = 0; f < 4; f++) totals[f] += ucv_uint64_get(bm_get(bm_get(index, name), fields[f]));
	}
	uc_value_t *out = ucv_object_new(vm);
	for (int f = 0; f < 4; f++) bm_u(out, fields[f], totals[f]);
	bm_u(out, "count", count); return out;
}

struct sort_row { uc_value_t *value; size_t position; char *key; };
static int row_compare(const void *a, const void *b)
{
	const struct sort_row *x = a, *y = b;
	int cmp = strcmp(x->key, y->key);
	return cmp ? cmp : (x->position > y->position) - (x->position < y->position);
}

static bool sort_rows(uc_value_t *rows, enum bm_kind kind)
{
	size_t n = ucv_array_length(rows);
	struct sort_row *sorter = calloc(n ? n : 1, sizeof(*sorter));
	if (!sorter) return false;
	bool ok = true;
	for (size_t i = 0; i < n; i++) {
		uc_value_t *v = ucv_array_get(rows, i); sorter[i].value = ucv_get(v); sorter[i].position = i;
		int rc;
		if (kind == BM_RULES) rc = asprintf(&sorter[i].key, "%010" PRId64 "|%s|%s|%010" PRId64,
			bm_num(v, "pref"), bm_text(v, "cidr"), bm_text(v, "dst"), bm_num(v, "table"));
		else if (kind == BM_ROUTES) rc = asprintf(&sorter[i].key, "%010" PRId64 "|%s|%s", bm_num(v, "table"), bm_text(v, "dst"), bm_text(v, "oif"));
		else if (kind == BM_ADDRS) rc = asprintf(&sorter[i].key, "%s|%s", bm_text(v, "dev"), bm_text(v, "cidr"));
		else rc = asprintf(&sorter[i].key, "%s", kind == BM_LINKS ? bm_str(v) : bm_text(v, "mac"));
		if (rc < 0) { ok = false; break; }
	}
	if (ok) {
		qsort(sorter, n, sizeof(*sorter), row_compare);
		for (size_t i = 0; i < n; i++) { ucv_array_set(rows, i, sorter[i].value); sorter[i].value = NULL; }
	}
	for (size_t i = 0; i < n; i++) { free(sorter[i].key); ucv_put(sorter[i].value); }
	free(sorter); return ok;
}

uc_value_t *bm_handle(uc_vm_t *vm, enum bm_kind kind, uc_value_t *rows)
{
	if (!rows) return NULL;
	if (!sort_rows(rows, kind)) { ucv_put(rows); return NULL; }
	uc_value_t *out = ucv_object_new(vm);
	ucv_object_add(out, "_rows", rows); bm_i(out, "_kind", kind);
	uc_function_register(out, "count", count);
	if (kind == BM_LINKS) {
		uc_function_register(out, "get", get); uc_function_register(out, "names", names); uc_function_register(out, "sumByPrefix", sum);
	} else if (kind == BM_LEASES) {
		uc_value_t *index = ucv_object_new(vm), *ips = ucv_object_new(vm);
		for (size_t i = 0; i < ucv_array_length(rows); i++) {
			uc_value_t *row = ucv_array_get(rows, i);
			ucv_object_add(index, bm_text(row, "mac"), ucv_get(row)); ucv_object_add(ips, bm_text(row, "ip"), ucv_get(row));
		}
		ucv_object_add(out, "_index", index); ucv_object_add(out, "_ips", ips);
		uc_function_register(out, "get", get); uc_function_register(out, "byIp", lease_by_ip); uc_function_register(out, "page", page);
	} else {
		uc_function_register(out, "all", all);
		if (kind == BM_RULES) {
			uc_function_register(out, "page", page); uc_function_register(out, "diff", diff); uc_function_register(out, "band", band);
			uc_function_register(out, "find", find); uc_function_register(out, "bySrc", by_src); uc_function_register(out, "hasBare", has_bare);
		} else if (kind == BM_ROUTES) {
			uc_function_register(out, "tables", tables); uc_function_register(out, "table", table);
			uc_function_register(out, "page", page); uc_function_register(out, "defaultDevices", default_devices);
		} else {
			uc_function_register(out, "byDev", by_dev); uc_function_register(out, "byIfindex", by_index); uc_function_register(out, "byIp", by_ip);
		}
	}
	return out;
}

static uc_value_t *rules(uc_vm_t *vm, size_t nargs) { return bm_handle(vm, BM_RULES, bm_dump(vm, BM_RULES)); }
static uc_value_t *routes(uc_vm_t *vm, size_t nargs) { return bm_handle(vm, BM_ROUTES, bm_dump(vm, BM_ROUTES)); }
static uc_value_t *addrs(uc_vm_t *vm, size_t nargs) { return bm_handle(vm, BM_ADDRS, bm_dump(vm, BM_ADDRS)); }
static uc_value_t *usable(uc_vm_t *vm, size_t nargs) { uc_value_t *v = bm_dump(vm, BM_RULES); bool ok = v != NULL; ucv_put(v); return ucv_boolean_new(ok); }

static uc_value_t *verify(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *wanted = uc_fn_arg(0), *present = ucv_array_new(vm), *missing = ucv_array_new(vm);
	uc_value_t *rows = ucv_array_length(wanted) ? bm_dump(vm, BM_RULES) : ucv_array_new(vm);
	uc_value_t *held = rows ? key_map(vm, rows) : NULL; ucv_put(rows);
	if (held) for (size_t i = 0; i < ucv_array_length(wanted); i++) {
		uc_value_t *one = ucv_array_get(wanted, i); char *key = rule_key(one);
		if (!key) {
			ucv_put(held); held = NULL;
			ucv_put(present); ucv_put(missing); present = ucv_array_new(vm); missing = ucv_array_new(vm);
			break;
		}
		ucv_array_push(bm_get(held, key) ? present : missing, ucv_get(one));
		free(key);
	}
	uc_value_t *out = ucv_object_new(vm); bm_b(out, "read", held != NULL); ucv_put(held);
	ucv_object_add(out, "present", present); ucv_object_add(out, "missing", missing); return out;
}

static uc_value_t *version(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *out = ucv_object_new(vm); bm_i(out, "abi", 1); bm_s(out, "build", "bm-native/3.0.0"); return out;
}
static uc_value_t *features(uc_vm_t *vm, size_t nargs)
{
	const char *names[] = {"rules4", "routes4", "addrs4", "apply", "usable", "verifyPresent", "routeReplace", "routeRemove", "links", "leases"};
	uc_value_t *out = ucv_array_new(vm);
	for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) ucv_array_push(out, ucv_string_new(names[i]));
	return out;
}
void uc_module_init(uc_vm_t *vm, uc_value_t *scope)
{
	uc_function_register(scope, "version", version); uc_function_register(scope, "features", features);
	uc_function_register(scope, "rules4", rules); uc_function_register(scope, "routes4", routes); uc_function_register(scope, "addrs4", addrs);
	uc_function_register(scope, "apply", bm_apply); uc_function_register(scope, "usable", usable); uc_function_register(scope, "verifyPresent", verify);
	uc_function_register(scope, "routeReplace", bm_route_replace); uc_function_register(scope, "routeRemove", bm_route_remove);
	uc_function_register(scope, "links", bm_links); uc_function_register(scope, "leases", bm_leases);
}
