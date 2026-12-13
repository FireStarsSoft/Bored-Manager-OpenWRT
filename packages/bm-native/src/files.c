/* SPDX-License-Identifier: Apache-2.0 */
#include "bmfast.h"
#include <ctype.h>
#include <inttypes.h>
#include <math.h>
#include <limits.h>

bool bm_ip(const char *text, uint32_t *out)
{
	uint32_t value = 0;
	for (int part = 0; part < 4; part++) {
		unsigned octet = 0, digits = 0;
		while (isdigit((unsigned char)*text)) { octet = octet * 10 + *text++ - '0'; digits++; }
		if (!digits || digits > 3 || octet > 255) return false;
		value = (value << 8) | octet;
		if (part < 3 && *text++ != '.') return false;
	}
	if (*text) return false;
	*out = value; return true;
}

bool bm_mac(const char *text, char out[18])
{
	while (isspace((unsigned char)*text)) text++;
	size_t n = strlen(text);
	while (n && isspace((unsigned char)text[n - 1])) n--;
	if (n != 17) return false;
	for (size_t i = 0; i < 17; i++) {
		if (i % 3 == 2) { if (text[i] != '-' && text[i] != ':') return false; out[i] = ':'; }
		else { if (!isxdigit((unsigned char)text[i])) return false; out[i] = tolower((unsigned char)text[i]); }
	}
	out[17] = 0; return true;
}

int64_t bm_number(uc_value_t *value, int64_t fallback)
{
	if (ucv_type(value) == UC_INTEGER) return ucv_int64_get(value);
	if (ucv_type(value) == UC_DOUBLE) {
		double n = ucv_double_get(value);
		return isfinite(n) && n >= -9223372036854775808.0 && n < 9223372036854775808.0 ? (int64_t)n : fallback;
	}
	if (ucv_type(value) != UC_STRING) return fallback;
	const char *start = bm_str(value); while (isspace((unsigned char)*start)) start++;
	const char *end = start; while (isdigit((unsigned char)*end)) end++;
	if (end == start) return fallback;
	const char *tail = end; while (isspace((unsigned char)*tail)) tail++;
	if (*tail) return fallback;
	errno = 0; unsigned long long n = strtoull(start, NULL, 10);
	return errno || n > INT64_MAX ? fallback : (int64_t)n;
}

uc_value_t *bm_links(uc_vm_t *vm, size_t nargs)
{
	FILE *file = fopen("/proc/net/dev", "re");
	if (!file) return NULL;
	uc_value_t *map = ucv_object_new(vm), *names = ucv_array_new(vm);
	char *line = NULL; size_t capacity = 0, bytes = 0; ssize_t size;
	bool good = true;
	while ((size = getline(&line, &capacity, file)) >= 0) {
		bytes += size;
		if (bytes > 4194304) { good = false; break; }
		char *colon = strchr(line, ':'); if (!colon) continue;
		*colon = 0; char *name = line; while (isspace((unsigned char)*name)) name++;
		char *end = colon; while (end > name && isspace((unsigned char)end[-1])) *--end = 0;
		if (!*name) continue;
		uint64_t values[10]; char *cursor = colon + 1; bool parsed = true;
		for (int i = 0; i < 10; i++) {
			while (isspace((unsigned char)*cursor)) cursor++;
			if (!isdigit((unsigned char)*cursor)) { parsed = false; break; }
			errno = 0; values[i] = strtoull(cursor, &end, 10);
			if (errno || (*end && !isspace((unsigned char)*end))) { parsed = false; break; }
			cursor = end;
		}
		if (!parsed) continue;
		uc_value_t *row = ucv_object_new(vm);
		bm_u(row, "rx", values[0]); bm_u(row, "tx", values[8]); bm_u(row, "rxPackets", values[1]); bm_u(row, "txPackets", values[9]);
		if (!bm_get(map, name)) ucv_array_push(names, ucv_string_new(name));
		ucv_object_add(map, name, row);
	}
	if (ferror(file)) good = false;
	free(line); fclose(file);
	if (!good || !ucv_array_length(names)) { ucv_put(map); ucv_put(names); return NULL; }
	uc_value_t *handle = bm_handle(vm, BM_LINKS, names);
	if (handle) ucv_object_add(handle, "_index", map); else ucv_put(map);
	return handle;
}

uc_value_t *bm_leases(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *path = uc_fn_arg(0);
	if (ucv_type(path) != UC_STRING || strlen(bm_str(path)) != ucv_string_length(path)) return NULL;
	FILE *file = fopen(bm_str(path), "re"); if (!file) return NULL;
	uc_value_t *held = ucv_object_new(vm);
	char *line = NULL; size_t capacity = 0; bool good = true;
	while (getline(&line, &capacity, file) >= 0) {
		char *fields[4], *save = NULL, *word = strtok_r(line, " \t\r\n", &save);
		int n = 0; while (word && n < 4) { fields[n++] = word; word = strtok_r(NULL, " \t\r\n", &save); }
		if (n < 4) continue;
		char mac[18]; uint32_t ip;
		if (!bm_mac(fields[1], mac) || !bm_ip(fields[2], &ip) || !*fields[0]) continue;
		bool digits = true; for (char *p = fields[0]; *p; p++) if (!isdigit((unsigned char)*p)) { digits = false; break; }
		if (!digits) continue;
		errno = 0; uint64_t expires = strtoull(fields[0], NULL, 10);
		if (errno || expires > INT64_MAX) continue;
		uc_value_t *previous = bm_get(held, mac);
		int64_t old = previous ? bm_num(previous, "expires") : -1;
		uint64_t rank = expires ? expires : INT32_MAX;
		if (previous && rank < (uint64_t)(old ? old : INT32_MAX)) continue;
		uc_value_t *row = ucv_object_new(vm);
		bm_s(row, "mac", mac); bm_s(row, "ip", fields[2]); bm_u(row, "expires", expires);
		const char *host = !strcmp(fields[3], "*") ? "" : fields[3];
		ucv_object_add(row, "host", ucv_string_new_length(host, strlen(host) > 253 ? 253 : strlen(host)));
		ucv_object_add(held, mac, row);
	}
	if (ferror(file)) good = false;
	free(line); fclose(file);
	if (!good) { ucv_put(held); return NULL; }
	uc_value_t *rows = ucv_array_new(vm);
	ucv_object_foreach(held, key, value) { (void)key; ucv_array_push(rows, ucv_get(value)); }
	ucv_put(held); return bm_handle(vm, BM_LEASES, rows);
}
