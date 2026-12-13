/* SPDX-License-Identifier: Apache-2.0 */
#ifndef BMFAST_H
#define BMFAST_H
#include <ucode/lib.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum bm_kind { BM_RULES, BM_ROUTES, BM_ADDRS, BM_LINKS, BM_LEASES };
static inline uc_value_t *bm_get(uc_value_t *v, const char *k) { return ucv_object_get(v, k, NULL); }
/* ucode stores short strings inside the value pointer itself. Its accessor
 * returns a pointer INTO that pointer, so a by-value helper would return
 * dangling stack storage. A C compound literal keeps the pointer slot alive
 * for the caller's entire enclosing block, including simultaneous accesses. */
static inline const char *bm_string(uc_value_t **v) { const char *s = _ucv_string_get(v); return s ? s : ""; }
#define bm_str(value) bm_string((uc_value_t *[]){ (value) })
static inline int64_t bm_int(uc_value_t *v, int64_t fallback) { return ucv_type(v) == UC_INTEGER ? ucv_int64_get(v) : fallback; }
#define bm_text(value, key) bm_str(bm_get((value), (key)))
static inline int64_t bm_num(uc_value_t *v, const char *k) { return bm_int(bm_get(v, k), 0); }
static inline void bm_s(uc_value_t *v, const char *k, const char *s) { ucv_object_add(v, k, ucv_string_new(s)); }
static inline void bm_i(uc_value_t *v, const char *k, int64_t n) { ucv_object_add(v, k, ucv_int64_new(n)); }
static inline void bm_u(uc_value_t *v, const char *k, uint64_t n) { ucv_object_add(v, k, ucv_uint64_new(n)); }
static inline void bm_b(uc_value_t *v, const char *k, bool b) { ucv_object_add(v, k, ucv_boolean_new(b)); }
uc_value_t *bm_handle(uc_vm_t *, enum bm_kind, uc_value_t *rows);
uc_value_t *bm_dump(uc_vm_t *, enum bm_kind);
uc_value_t *bm_apply(uc_vm_t *, size_t);
uc_value_t *bm_route_replace(uc_vm_t *, size_t);
uc_value_t *bm_route_remove(uc_vm_t *, size_t);
uc_value_t *bm_links(uc_vm_t *, size_t);
uc_value_t *bm_leases(uc_vm_t *, size_t);
bool bm_mac(const char *, char out[18]);
bool bm_ip(const char *, uint32_t *);
int64_t bm_number(uc_value_t *, int64_t);
#endif
