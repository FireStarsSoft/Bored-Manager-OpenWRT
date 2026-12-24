/* SPDX-License-Identifier: Apache-2.0
 * A fresh NETLINK_ROUTE socket per transaction. Interrupted, truncated or
 * malformed dumps are rejected as a whole; no partial snapshot is exposed.
 * Writes consume one ACK per item and never retry a possibly applied write.
 */
#include "bmfast.h"
#include <arpa/inet.h>
#include <linux/fib_rules.h>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define BM_DATAGRAM_MAX (16U * 1024U * 1024U)
#define BM_DUMP_MAX (64U * 1024U * 1024U)
struct request { struct nlmsghdr n; unsigned char body[1024]; };

static int open_socket(void)
{
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (fd < 0) return -1;
	struct sockaddr_nl address = { .nl_family = AF_NETLINK };
	struct timeval timeout = { .tv_sec = 2 };
	int buffer = 1024 * 1024;
	if (bind(fd, (struct sockaddr *)&address, sizeof(address)) ||
	    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
	    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout))) {
		int error = errno; close(fd); errno = error; return -1;
	}
	/* A lower kernel rmem_max is permitted; ENOBUFS still rejects the dump. */
	setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer));
	return fd;
}

static bool attribute(struct request *request, uint16_t type, const void *data, size_t length)
{
	size_t start = NLMSG_ALIGN(request->n.nlmsg_len), end = start + RTA_ALIGN(RTA_LENGTH(length));
	if (end > sizeof(*request)) return false;
	struct rtattr *attr = (struct rtattr *)((char *)request + start);
	attr->rta_type = type; attr->rta_len = RTA_LENGTH(length);
	memcpy(RTA_DATA(attr), data, length); request->n.nlmsg_len = end;
	return true;
}

static bool parse_attrs(struct rtattr **attrs, unsigned max, void *data, int size)
{
	memset(attrs, 0, (max + 1) * sizeof(*attrs));
	struct rtattr *attr = data;
	while (RTA_OK(attr, size)) {
		unsigned type = attr->rta_type & NLA_TYPE_MASK;
		if (type <= max) attrs[type] = attr;
		attr = RTA_NEXT(attr, size);
	}
	return size == 0;
}

static bool valid_size(struct rtattr *attr, size_t size) { return !attr || RTA_PAYLOAD(attr) >= size; }
static bool valid_string(struct rtattr *attr) { return !attr || memchr(RTA_DATA(attr), 0, RTA_PAYLOAD(attr)); }
static uint32_t attr_u32(struct rtattr *attr, uint32_t fallback)
{
	uint32_t value; if (!attr || RTA_PAYLOAD(attr) < sizeof(value)) return fallback;
	memcpy(&value, RTA_DATA(attr), sizeof(value)); return value;
}
static const char *attr_string(struct rtattr *attr)
{
	return attr && memchr(RTA_DATA(attr), 0, RTA_PAYLOAD(attr)) ? RTA_DATA(attr) : "";
}
static void ifname(uint32_t index, char out[IF_NAMESIZE]) { if (!index || !if_indextoname(index, out)) out[0] = 0; }
static bool ip_attr(struct rtattr *attr, unsigned prefix, bool mask, char out[32])
{
	out[0] = 0; if (!attr) return true;
	if (RTA_PAYLOAD(attr) < 4 || prefix > 32) return false;
	char ip[INET_ADDRSTRLEN]; if (!inet_ntop(AF_INET, RTA_DATA(attr), ip, sizeof(ip))) return false;
	if (mask) snprintf(out, 32, "%s/%u", ip, prefix); else snprintf(out, 32, "%s", ip);
	return true;
}

static uc_value_t *read_rule(uc_vm_t *vm, struct nlmsghdr *message)
{
	if (message->nlmsg_len < NLMSG_LENGTH(sizeof(struct fib_rule_hdr))) return NULL;
	struct fib_rule_hdr *rule = NLMSG_DATA(message); struct rtattr *a[FRA_MAX + 1];
	if (rule->family != AF_INET || !parse_attrs(a, FRA_MAX, (char *)rule + NLMSG_ALIGN(sizeof(*rule)),
	    message->nlmsg_len - NLMSG_LENGTH(sizeof(*rule)))) return NULL;
	if (!valid_size(a[FRA_PRIORITY], 4) || !valid_size(a[FRA_TABLE], 4) || !valid_size(a[FRA_FWMARK], 4)) return NULL;
	if (!valid_string(a[FRA_IIFNAME]) || !valid_string(a[FRA_OIFNAME])) return NULL;
	char source[32], dest[32];
	if (!ip_attr(a[FRA_SRC], rule->src_len, true, source) || !ip_attr(a[FRA_DST], rule->dst_len, true, dest)) return NULL;
	uc_value_t *row = ucv_object_new(vm);
	bm_u(row, "pref", attr_u32(a[FRA_PRIORITY], 0)); bm_s(row, "cidr", source); bm_s(row, "dst", dest);
	bm_u(row, "table", attr_u32(a[FRA_TABLE], rule->table)); bm_u(row, "action", rule->action);
	bm_s(row, "iif", attr_string(a[FRA_IIFNAME])); bm_s(row, "oif", attr_string(a[FRA_OIFNAME]));
	bm_u(row, "fwmark", attr_u32(a[FRA_FWMARK], 0)); return row;
}

static uc_value_t *read_route(uc_vm_t *vm, struct nlmsghdr *message)
{
	if (message->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg))) return NULL;
	struct rtmsg *route = NLMSG_DATA(message); struct rtattr *a[RTA_MAX + 1];
	if (route->rtm_family != AF_INET || !parse_attrs(a, RTA_MAX, RTM_RTA(route), RTM_PAYLOAD(message))) return NULL;
	if (!valid_size(a[RTA_TABLE], 4) || !valid_size(a[RTA_OIF], 4)) return NULL;
	char dest[32], gateway[32], device[IF_NAMESIZE];
	if (!ip_attr(a[RTA_DST], route->rtm_dst_len, true, dest) || !ip_attr(a[RTA_GATEWAY], 32, false, gateway)) return NULL;
	if (!strcmp(dest, "0.0.0.0/0")) dest[0] = 0;
	ifname(attr_u32(a[RTA_OIF], 0), device);
	uc_value_t *hops = ucv_array_new(vm);
	if (a[RTA_MULTIPATH]) {
		int left = RTA_PAYLOAD(a[RTA_MULTIPATH]); struct rtnexthop *hop = RTA_DATA(a[RTA_MULTIPATH]);
		while (RTNH_OK(hop, left)) {
			struct rtattr *nested[RTA_MAX + 1];
			if (!parse_attrs(nested, RTA_MAX, RTNH_DATA(hop), hop->rtnh_len - sizeof(*hop))) { ucv_put(hops); return NULL; }
			char name[IF_NAMESIZE]; ifname(hop->rtnh_ifindex, name); bool exists = false;
			for (size_t i = 0; i < ucv_array_length(hops); i++) if (!strcmp(name, bm_str(ucv_array_get(hops, i)))) exists = true;
			if (*name && !exists) ucv_array_push(hops, ucv_string_new(name));
			left -= RTNH_ALIGN(hop->rtnh_len); hop = RTNH_NEXT(hop);
		}
		if (left) { ucv_put(hops); return NULL; }
	}
	uc_value_t *row = ucv_object_new(vm);
	bm_u(row, "table", attr_u32(a[RTA_TABLE], route->rtm_table)); bm_s(row, "dst", dest); bm_s(row, "oif", device);
	bm_s(row, "gateway", gateway); bm_u(row, "kind", route->rtm_type); bm_u(row, "scope", route->rtm_scope);
	ucv_object_add(row, "nexthops", hops); return row;
}

static uc_value_t *read_address(uc_vm_t *vm, struct nlmsghdr *message)
{
	if (message->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifaddrmsg))) return NULL;
	struct ifaddrmsg *addr = NLMSG_DATA(message); struct rtattr *a[IFA_MAX + 1];
	if (addr->ifa_family != AF_INET || !parse_attrs(a, IFA_MAX, IFA_RTA(addr), IFA_PAYLOAD(message))) return NULL;
	if (!valid_size(a[IFA_FLAGS], 4)) return NULL;
	char cidr[32], ip[32], device[IF_NAMESIZE];
	if (!ip_attr(a[IFA_ADDRESS], addr->ifa_prefixlen, true, cidr) || !ip_attr(a[IFA_ADDRESS], 32, false, ip)) return NULL;
	ifname(addr->ifa_index, device);
	uc_value_t *row = ucv_object_new(vm); bm_s(row, "dev", device); bm_s(row, "cidr", cidr); bm_s(row, "ip", ip);
	bm_u(row, "family", AF_INET); bm_u(row, "scope", addr->ifa_scope); bm_u(row, "flags", attr_u32(a[IFA_FLAGS], addr->ifa_flags)); return row;
}

static int send_request(int fd, struct request *request)
{
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	request->n.nlmsg_seq = 1;
	request->n.nlmsg_flags |= NLM_F_REQUEST;
	ssize_t bytes = sendto(fd, request, request->n.nlmsg_len, 0, (struct sockaddr *)&kernel, sizeof(kernel));
	return bytes == (ssize_t)request->n.nlmsg_len ? 0 : (bytes < 0 ? errno : EIO);
}

/* Negative return means errno; zero is EOF and is never a complete dump. */
static ssize_t receive(int fd, void **buffer, size_t *capacity)
{
	struct sockaddr_nl sender = {0};
	char byte;
	struct iovec iov = { &byte, 1 };
	struct msghdr msg = { .msg_name = &sender, .msg_namelen = sizeof(sender), .msg_iov = &iov, .msg_iovlen = 1 };
	ssize_t wanted;
	do { wanted = recvmsg(fd, &msg, MSG_PEEK | MSG_TRUNC); } while (wanted < 0 && errno == EINTR);
	if (wanted <= 0) return wanted < 0 ? -errno : -EIO;
	if ((uint64_t)wanted > BM_DATAGRAM_MAX) return -EMSGSIZE;
	if (*capacity < (size_t)wanted) {
		void *fresh = realloc(*buffer, wanted); if (!fresh) return -ENOMEM;
		*buffer = fresh; *capacity = wanted;
	}
	iov.iov_base = *buffer; iov.iov_len = *capacity; msg.msg_flags = 0; msg.msg_namelen = sizeof(sender);
	ssize_t got;
	do { got = recvmsg(fd, &msg, 0); } while (got < 0 && errno == EINTR);
	if (got < 0) return -errno;
	if (got != wanted || (msg.msg_flags & MSG_TRUNC) || msg.msg_namelen < sizeof(sender) || sender.nl_family != AF_NETLINK || sender.nl_pid != 0) return -EBADMSG;
	return got;
}

static int ack(int fd, struct request *request)
{
	int error = send_request(fd, request); if (error) return error;
	void *buffer = NULL; size_t capacity = 0;
	ssize_t bytes = receive(fd, &buffer, &capacity);
	if (bytes < 0) error = -bytes;
	else {
		error = EBADMSG; int left = bytes;
		for (struct nlmsghdr *m = buffer; left > 0 && NLMSG_OK(m, (unsigned int)left); m = NLMSG_NEXT(m, left)) {
			if (m->nlmsg_seq != 1 || m->nlmsg_type != NLMSG_ERROR || m->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr))) continue;
			struct nlmsgerr *reply = NLMSG_DATA(m); error = reply->error > 0 || reply->error == INT32_MIN ? EBADMSG : -reply->error;
			break;
		}
	}
	free(buffer); return error;
}

uc_value_t *bm_dump(uc_vm_t *vm, enum bm_kind kind)
{
	int fd = open_socket(); if (fd < 0) return NULL;
	size_t header = kind == BM_RULES ? sizeof(struct fib_rule_hdr) : kind == BM_ROUTES ? sizeof(struct rtmsg) : sizeof(struct ifaddrmsg);
	struct request request = { .n = { .nlmsg_len = NLMSG_LENGTH(header), .nlmsg_flags = NLM_F_DUMP } };
	request.n.nlmsg_type = kind == BM_RULES ? RTM_GETRULE : kind == BM_ROUTES ? RTM_GETROUTE : RTM_GETADDR;
	((struct rtgenmsg *)request.body)->rtgen_family = AF_INET;
	uc_value_t *rows = ucv_array_new(vm); void *buffer = NULL; size_t capacity = 0, total = 0;
	int error = send_request(fd, &request); bool done = false;
	struct timespec start, current; clock_gettime(CLOCK_MONOTONIC, &start);
	while (!error && !done) {
		clock_gettime(CLOCK_MONOTONIC, &current);
		if (current.tv_sec - start.tv_sec > 5) { error = ETIMEDOUT; break; }
		ssize_t bytes = receive(fd, &buffer, &capacity);
		if (bytes < 0) { error = -bytes; break; }
		total += bytes; if (total > BM_DUMP_MAX) { error = EFBIG; break; }
		int left = bytes;
		for (struct nlmsghdr *m = buffer; left > 0 && NLMSG_OK(m, (unsigned int)left); m = NLMSG_NEXT(m, left)) {
			if (m->nlmsg_seq != 1 || m->nlmsg_flags & NLM_F_DUMP_INTR) { error = EINTR; break; }
			if (m->nlmsg_type == NLMSG_DONE) {
				int code = 0;
				if ((m->nlmsg_len != NLMSG_LENGTH(0) && m->nlmsg_len < NLMSG_LENGTH(sizeof(code))) || NLMSG_ALIGN(m->nlmsg_len) != (unsigned)left) {
					error = EBADMSG; break;
				}
				if (m->nlmsg_len >= NLMSG_LENGTH(sizeof(code))) memcpy(&code, NLMSG_DATA(m), sizeof(code));
				if (code) error = EIO;
				done = true; break;
			}
			if (m->nlmsg_type == NLMSG_ERROR || m->nlmsg_type == NLMSG_OVERRUN) { error = EIO; break; }
			int expected = kind == BM_RULES ? RTM_NEWRULE : kind == BM_ROUTES ? RTM_NEWROUTE : RTM_NEWADDR;
			if (m->nlmsg_type != expected) { error = EBADMSG; break; }
			uc_value_t *row = kind == BM_RULES ? read_rule(vm, m) : kind == BM_ROUTES ? read_route(vm, m) : read_address(vm, m);
			if (!row) { error = EBADMSG; break; }
			ucv_array_push(rows, row);
		}
		if (left && !done && !error) error = EBADMSG;
	}
	free(buffer); close(fd);
	if (error || !done) { ucv_put(rows); return NULL; }
	return rows;
}

static bool cidr(const char *text, uint32_t *address, uint8_t *prefix)
{
	char copy[32]; size_t n = strlen(text);
	if (!n || n >= sizeof(copy)) return false;
	memcpy(copy, text, n + 1); char *slash = strchr(copy, '/');
	*prefix = 32;
	if (slash) {
		*slash++ = 0; char *end; errno = 0; long bits = strtol(slash, &end, 10);
		if (errno || !*slash || *end || bits < 0 || bits > 32) return false;
		*prefix = bits;
	}
	uint32_t host; if (!bm_ip(copy, &host)) return false;
	*address = htonl(host); return true;
}

static bool u32_value(uc_value_t *value, uint32_t *out)
{
	if (ucv_type(value) != UC_INTEGER) return false;
	uint64_t n = ucv_uint64_get(value); if (n > UINT32_MAX) return false;
	*out = n; return true;
}

uc_value_t *bm_apply(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *ops = uc_fn_arg(0), *out = ucv_array_new(vm);
	/* Separate socket/sequence for each ACK: a timeout cannot be mistaken for
	 * the next operation's reply. Earlier writes are never replayed. */
	for (size_t i = 0; i < ucv_array_length(ops); i++) {
		uc_value_t *op = ucv_array_get(ops, i), *verb = ucv_array_get(op, 0), *side = ucv_array_get(op, 1);
		const char *action = bm_str(verb), *direction = bm_str(side);
		bool add = !strcmp(action, "add"), source = !strcmp(direction, "src");
		int error = -1;
		if (ucv_array_length(op) < 5 || (!add && strcmp(action, "del")) || (!source && strcmp(direction, "dst")) ||
		    ucv_type(ucv_array_get(op, 2)) != UC_INTEGER || ucv_type(ucv_array_get(op, 3)) != UC_STRING ||
		    ucv_type(ucv_array_get(op, 4)) != UC_INTEGER) goto result;
		uint32_t pref, tab, addr; uint8_t bits;
		if (!u32_value(ucv_array_get(op, 2), &pref) || !u32_value(ucv_array_get(op, 4), &tab) ||
		    !cidr(bm_str(ucv_array_get(op, 3)), &addr, &bits)) { error = EINVAL; goto result; }
		struct request request = { .n = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct fib_rule_hdr)),
			.nlmsg_type = add ? RTM_NEWRULE : RTM_DELRULE, .nlmsg_flags = NLM_F_ACK | (add ? NLM_F_CREATE | NLM_F_EXCL : 0) } };
		struct fib_rule_hdr *rule = (void *)request.body;
		rule->family = AF_INET; rule->action = FR_ACT_TO_TBL; rule->table = tab <= 255 ? tab : RT_TABLE_UNSPEC;
		if (source) rule->src_len = bits; else rule->dst_len = bits;
		attribute(&request, FRA_PRIORITY, &pref, sizeof(pref)); attribute(&request, FRA_TABLE, &tab, sizeof(tab));
		attribute(&request, source ? FRA_SRC : FRA_DST, &addr, sizeof(addr));
		int fd = open_socket(); if (fd < 0) error = errno; else { error = ack(fd, &request); close(fd); }
result:
		ucv_array_push(out, ucv_int64_new(error));
	}
	return out;
}

static uc_value_t *route_write(uc_vm_t *vm, size_t nargs, bool remove)
{
	uc_value_t *spec = uc_fn_arg(0); uint32_t tab, destination, gateway; uint8_t bits;
	if (!u32_value(bm_get(spec, "table"), &tab)) return ucv_boolean_new(false);
	const char *dst = bm_text(spec, "dst");
	if (!*dst || !strcmp(dst, "default")) dst = "0.0.0.0/0";
	if (!cidr(dst, &destination, &bits)) return ucv_boolean_new(false);
	struct request request = { .n = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg)),
		.nlmsg_type = remove ? RTM_DELROUTE : RTM_NEWROUTE, .nlmsg_flags = NLM_F_ACK | (remove ? 0 : NLM_F_CREATE | NLM_F_REPLACE) } };
	struct rtmsg *route = (void *)request.body;
	route->rtm_family = AF_INET; route->rtm_dst_len = bits; route->rtm_table = tab <= 255 ? tab : RT_TABLE_UNSPEC;
	route->rtm_scope = remove ? RT_SCOPE_NOWHERE : bm_int(bm_get(spec, "scope"), RT_SCOPE_UNIVERSE);
	route->rtm_type = remove ? RTN_UNSPEC : bm_int(bm_get(spec, "kind"), RTN_UNICAST);
	attribute(&request, RTA_TABLE, &tab, sizeof(tab)); attribute(&request, RTA_DST, &destination, sizeof(destination));
	if (*bm_text(spec, "oif")) {
		uint32_t index = if_nametoindex(bm_text(spec, "oif"));
		if (!index) return ucv_boolean_new(false);
		attribute(&request, RTA_OIF, &index, sizeof(index));
	}
	if (!remove && *bm_text(spec, "gateway")) {
		if (!bm_ip(bm_text(spec, "gateway"), &gateway)) return ucv_boolean_new(false);
		gateway = htonl(gateway); attribute(&request, RTA_GATEWAY, &gateway, sizeof(gateway));
	}
	int fd = open_socket(); if (fd < 0) return ucv_boolean_new(false);
	int error = ack(fd, &request); close(fd); return ucv_boolean_new(error == 0);
}
uc_value_t *bm_route_replace(uc_vm_t *vm, size_t nargs) { return route_write(vm, nargs, false); }
uc_value_t *bm_route_remove(uc_vm_t *vm, size_t nargs) { return route_write(vm, nargs, true); }
