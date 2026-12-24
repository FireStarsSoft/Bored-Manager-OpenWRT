/* Private rig diagnostic, not a firmware/package component. SPDX-License-Identifier: MIT
 * libubus delivers complete monitor blobs. Validate their structure again before
 * accessing metadata; never serialize arbitrary RPC data or credentials.
 * A contiguous uint16 monitor sequence cannot rule out a whole 65536-frame loss,
 * failures before ubusd assigns sequence numbers, or rejected oversized frames.
 */
#include <libubus.h>
#include <libubox/blobmsg_json.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

struct continuity {
    bool seen;
    uint16_t last;
    uint64_t count, gaps, duplicates, wraps;
};
static struct continuity stream;
static struct blob_buf record;
static struct uloop_timeout deadline;
static uint64_t frames_written, observed_bytes, output_bytes, byte_cap, deadline_ns;
static uint64_t malformed;
static const char *reason;
static bool output_failed, disconnected;
static volatile sig_atomic_t owner_stop;
static void request_stop(int signal_number) { (void)signal_number; owner_stop = 1; }
static const size_t footer_reserve = 2048;

static uint64_t monotonic_ns(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return 0;
    return (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec;
}

static void sequence(struct continuity *s, uint16_t seq)
{
    if (s->seen) {
        if (seq == s->last) s->duplicates++;
        else if (seq != (uint16_t)(s->last + 1)) s->gaps++;
        else if (seq < s->last) s->wraps++;
    }
    s->seen = true;
    s->last = seq;
    s->count++;
}

/* Unlike blob_parse(), reject malformed tails and duplicate known attributes. */
static bool attrs(struct blob_attr *root, size_t available,
                  struct blob_attr **tb, size_t count)
{
    if (!root || available < sizeof(*root) || blob_raw_len(root) < sizeof(*root) ||
        blob_raw_len(root) != available) return false;
    memset(tb, 0, count * sizeof(*tb));
    size_t left = blob_len(root);
    struct blob_attr *p = blob_data(root);
    while (left) {
        if (left < sizeof(*p) || blob_raw_len(p) < sizeof(*p) ||
            blob_raw_len(p) > left || blob_pad_len(p) > left || blob_is_extended(p)) return false;
        unsigned int id = blob_id(p);
        if (id < count) {
            if (tb[id]) return false;
            tb[id] = p;
        }
        left -= blob_pad_len(p);
        p = blob_next(p);
    }
    return true;
}

static bool valid_type(struct blob_attr *v, int type)
{
    return v && blob_check_type(blob_data(v), blob_len(v), type);
}

static bool add_string(const char *key, const char *value)
{
    if (strlen(value) > 192) return false;
    return blobmsg_add_string(&record, key, value) == 0;
}

static bool payload_metadata(struct blob_attr *data, const char *method)
{
    bool event = method && (!strcmp(method, "ubus.object.add") ||
        !strcmp(method, "ubus.object.remove") || !strcmp(method, "network.interface") ||
        !strcmp(method, "interface.update") || !strcmp(method, "interface.down"));
    bool control = method && !strcmp(method, "status");
    if (!event && !control) return true;
    size_t left = blob_len(data);
    struct blob_attr *p = blob_data(data);
    while (left) {
        if (left < sizeof(*p) || blob_raw_len(p) < sizeof(*p) ||
            blob_pad_len(p) > left || !blobmsg_check_attr_len(p, true, left)) return false;
        const char *name = blobmsg_name(p);
        int type = blobmsg_type(p);
        if (event && (!strcmp(name, "path") || !strcmp(name, "interface") || !strcmp(name, "action"))) {
            if (type != BLOBMSG_TYPE_STRING || !add_string(name, blobmsg_get_string(p))) return false;
        } else if (event && !strcmp(name, "up")) {
            if (type != BLOBMSG_TYPE_BOOL) return false;
            blobmsg_add_u8(&record, "up", blobmsg_get_bool(p));
        } else if (event && !strcmp(name, "id")) {
            if (type != BLOBMSG_TYPE_INT32) return false;
            blobmsg_add_u64(&record, "eventObject", blobmsg_get_u32(p));
        } else if (control && !strcmp(name, "bm_refactor_trace")) {
            if (type != BLOBMSG_TYPE_STRING) return false;
            const char *value = blobmsg_get_string(p);
            if (!strncmp(value, "bm_n1go_", 8) && !add_string("control", value)) return false;
        }
        left -= blob_pad_len(p);
        p = blob_next(p);
    }
    return true;
}

static bool metadata(uint32_t seq, struct blob_attr *msg, size_t length, uint64_t now)
{
    struct blob_attr *m[UBUS_MONITOR_MAX], *p[UBUS_ATTR_MAX];
    if (seq > UINT16_MAX || !attrs(msg, length, m, UBUS_MONITOR_MAX)) return false;
    const int types[UBUS_MONITOR_MAX] = {
        [UBUS_MONITOR_CLIENT] = BLOB_ATTR_INT32, [UBUS_MONITOR_PEER] = BLOB_ATTR_INT32,
        [UBUS_MONITOR_SEND] = BLOB_ATTR_INT8, [UBUS_MONITOR_SEQ] = BLOB_ATTR_INT32,
        [UBUS_MONITOR_TYPE] = BLOB_ATTR_INT32, [UBUS_MONITOR_DATA] = BLOB_ATTR_NESTED
    };
    for (int i = 0; i < UBUS_MONITOR_MAX; i++) if (!valid_type(m[i], types[i])) return false;
    uint32_t type = blob_get_u32(m[UBUS_MONITOR_TYPE]);
    if (type >= __UBUS_MSG_LAST || blob_get_u8(m[UBUS_MONITOR_SEND]) > 1 ||
        blob_get_u32(m[UBUS_MONITOR_SEQ]) > UINT16_MAX) return false;
    if (!attrs(m[UBUS_MONITOR_DATA], blob_raw_len(m[UBUS_MONITOR_DATA]), p, UBUS_ATTR_MAX)) return false;
    if (blob_buf_init(&record, 0)) return false;
    blobmsg_add_string(&record, "kind", "frame");
    blobmsg_add_u32(&record, "sequence", seq);
    blobmsg_add_u64(&record, "guestMonotonicNs", now);
    blobmsg_add_u32(&record, "bytes", length);
    blobmsg_add_u64(&record, "client", blob_get_u32(m[UBUS_MONITOR_CLIENT]));
    blobmsg_add_u64(&record, "peer", blob_get_u32(m[UBUS_MONITOR_PEER]));
    blobmsg_add_u32(&record, "messageSequence", blob_get_u32(m[UBUS_MONITOR_SEQ]));
    blobmsg_add_u32(&record, "type", type);
    blobmsg_add_u8(&record, "send", blob_get_u8(m[UBUS_MONITOR_SEND]));
    const unsigned int ints[] = { UBUS_ATTR_STATUS, UBUS_ATTR_OBJID };
    const char *names[] = { "status", "object" };
    for (size_t i = 0; i < ARRAY_SIZE(ints); i++) if (p[ints[i]]) {
        if (!valid_type(p[ints[i]], BLOB_ATTR_INT32)) return false;
        blobmsg_add_u64(&record, names[i], blob_get_u32(p[ints[i]]));
    }
    const char *method = NULL;
    if (p[UBUS_ATTR_METHOD]) {
        if (!valid_type(p[UBUS_ATTR_METHOD], BLOB_ATTR_STRING)) return false;
        method = blob_get_string(p[UBUS_ATTR_METHOD]);
        if (!add_string("method", method)) return false;
    }
    if (p[UBUS_ATTR_OBJPATH]) {
        if (!valid_type(p[UBUS_ATTR_OBJPATH], BLOB_ATTR_STRING) ||
            !add_string("objectPath", blob_get_string(p[UBUS_ATTR_OBJPATH]))) return false;
    }
    if (p[UBUS_ATTR_DATA]) {
        blobmsg_add_u32(&record, "payloadBytes", blob_len(p[UBUS_ATTR_DATA]));
        if (!payload_metadata(p[UBUS_ATTR_DATA], method)) return false;
    }
    return true;
}

static void finish(const char *why)
{
    if (!reason) reason = why;
    uloop_end();
}

static bool emit(bool footer)
{
    char *json = blobmsg_format_json(record.head, true);
    if (!json) { output_failed = true; finish("allocation"); return false; }
    size_t length = strlen(json);
    if (length + 1 > 2048 || output_bytes + length + 1 + (footer ? 0 : footer_reserve) > byte_cap) {
        free(json); finish("byte_cap"); return false;
    }
    json[length] = '\n';
    ssize_t written;
    do { written = write(STDOUT_FILENO, json, length + 1); } while (written < 0 && errno == EINTR);
    free(json);
    if (written != (ssize_t)length + 1) {
        fprintf(stderr, "trace_output_error errno=%d written=%zd expected=%zu\n", written < 0 ? errno : 0, written, length + 1);
        output_failed = true; finish("output_error"); return false;
    }
    output_bytes += (uint64_t)written;
    return true;
}

static void monitor_cb(struct ubus_context *ctx, uint32_t seq, struct blob_attr *msg)
{
    (void)ctx;
    if (reason) return;
    if (owner_stop) { finish("owner_stop"); return; }
    uint64_t now = monotonic_ns();
    if (!now) { finish("clock_error"); return; }
    if (now >= deadline_ns) { finish("deadline"); return; }
    sequence(&stream, (uint16_t)seq);
    observed_bytes += blob_raw_len(msg);
    if (!metadata(seq, msg, blob_raw_len(msg), now)) {
        malformed++; finish("malformed"); return;
    }
    if (emit(false)) frames_written++;
}

static void timed_out(struct uloop_timeout *t)
{
    if (owner_stop) finish("owner_stop");
    else if (monotonic_ns() >= deadline_ns) finish("deadline");
    else uloop_timeout_set(t, 100);
}
static void lost(struct ubus_context *ctx) { (void)ctx; disconnected = true; finish("disconnect"); }

static int selftest(void)
{
    unsigned int assertions = 0;
#define REQUIRE(c) do { assertions++; if (!(c)) { fprintf(stderr, "selftest line %d\n", __LINE__); return 1; } } while (0)
    struct continuity s = {0};
    sequence(&s, 65534); sequence(&s, 65535); sequence(&s, 0); sequence(&s, 1);
    REQUIRE(s.count == 4 && s.wraps == 1 && !s.gaps && !s.duplicates);
    sequence(&s, 3); REQUIRE(s.gaps == 1);
    sequence(&s, 3); REQUIRE(s.duplicates == 1);
    sequence(&s, 2); REQUIRE(s.gaps == 2);
    struct blob_buf m = {0}, p = {0}, d = {0};
    blob_buf_init(&m, 0); blob_buf_init(&p, 0); blob_buf_init(&d, 0);
    blobmsg_add_string(&d, "bm_refactor_trace", "bm_n1go_selftest");
    blobmsg_add_string(&d, "password", "MUST_NOT_ESCAPE");
    blob_put_string(&p, UBUS_ATTR_METHOD, "status");
    blob_put_u32(&p, UBUS_ATTR_OBJID, UINT32_MAX);
    blob_put(&p, UBUS_ATTR_DATA, blob_data(d.head), blob_len(d.head));
    blob_put_u32(&m, UBUS_MONITOR_CLIENT, UINT32_MAX);
    blob_put_u32(&m, UBUS_MONITOR_PEER, 2147483648U);
    blob_put_u32(&m, UBUS_MONITOR_SEQ, 65535);
    blob_put_u32(&m, UBUS_MONITOR_TYPE, UBUS_MSG_INVOKE);
    blob_put_u8(&m, UBUS_MONITOR_SEND, 0);
    blob_put(&m, UBUS_MONITOR_DATA, blob_data(p.head), blob_len(p.head));
    REQUIRE(metadata(65535, m.head, blob_raw_len(m.head), 123));
    char *json = blobmsg_format_json(record.head, true);
    REQUIRE(json && strstr(json, "bm_n1go_selftest") && !strstr(json, "MUST_NOT_ESCAPE") && !strstr(json, "password"));
    REQUIRE(strstr(json, "65535") && strstr(json, "123"));
    REQUIRE(strstr(json, "4294967295") && strstr(json, "2147483648") && !strstr(json, "-1") && !strstr(json, "-2147483648")); free(json);
    REQUIRE(!metadata(65536, m.head, blob_raw_len(m.head), 123));
    REQUIRE(!metadata(1, m.head, blob_raw_len(m.head) - 1, 123));
    REQUIRE(!metadata(1, m.head, 2, 123));
    struct blob_attr *tb[UBUS_MONITOR_MAX];
    REQUIRE(attrs(m.head, blob_raw_len(m.head), tb, UBUS_MONITOR_MAX));
    uint32_t old = tb[UBUS_MONITOR_CLIENT]->id_len;
    tb[UBUS_MONITOR_CLIENT]->id_len = cpu_to_be32(3);
    REQUIRE(!metadata(1, m.head, blob_raw_len(m.head), 123));
    tb[UBUS_MONITOR_CLIENT]->id_len = old;
    unsigned char *send = blob_data(tb[UBUS_MONITOR_SEND]); *send = 2;
    REQUIRE(!metadata(1, m.head, blob_raw_len(m.head), 123)); *send = 0;
    blob_put_u32(&m, UBUS_MONITOR_CLIENT, 9);
    REQUIRE(!metadata(1, m.head, blob_raw_len(m.head), 123));
    blob_buf_free(&m); blob_buf_init(&m, 0);
    REQUIRE(!metadata(1, m.head, blob_raw_len(m.head), 123));
    disconnected = false; reason = NULL; lost(NULL);
    REQUIRE(disconnected && !strcmp(reason, "disconnect"));
    blob_buf_free(&m); blob_buf_free(&p); blob_buf_free(&d); blob_buf_free(&record);
    printf("{\"selftest\":true,\"assertions\":%u}\n", assertions);
    return 0;
#undef REQUIRE
}

static bool number(const char *text, unsigned long long min, unsigned long long max, uint64_t *out)
{
    char *end;
    errno = 0;
    unsigned long long value = strtoull(text, &end, 10);
    if (errno || !*text || *end || value < min || value > max) return false;
    *out = value; return true;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--selftest")) return selftest();
    uint64_t seconds;
    if ((argc != 3 && argc != 4) || !number(argv[1], 1, 900, &seconds) ||
        !number(argv[2], 4096, 134217728, &byte_cap) ||
        (argc == 4 && strncmp(argv[3], "/tmp/bm-n1go-", 13))) {
        fprintf(stderr, "usage: n1go-ubus-trace SECONDS MAX_OUTPUT_BYTES [OWNED_TEST_SOCKET] | --selftest\n"); return 64;
    }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGUSR1, request_stop);
    int flags = fcntl(STDOUT_FILENO, F_GETFL);
    if (flags < 0 || fcntl(STDOUT_FILENO, F_SETFL, flags | O_NONBLOCK) < 0 || uloop_init()) return 1;
    uint64_t started = monotonic_ns();
    if (!started) return 1;
    deadline_ns = started + seconds * 1000000000ULL;
    struct ubus_context *ctx = ubus_connect(argc == 4 ? argv[3] : NULL);
    if (!ctx) { fprintf(stderr, "ubus_connect failed\n"); uloop_done(); return 1; }
    ctx->monitor_cb = monitor_cb;
    ctx->connection_lost = lost;
    ubus_add_uloop(ctx);
    blob_buf_init(&record, 0);
    blobmsg_add_string(&record, "kind", "start");
    blobmsg_add_u64(&record, "guestMonotonicNs", started);
    blobmsg_add_u64(&record, "client", ctx->local_id);
    blobmsg_add_u32(&record, "seconds", seconds);
    blobmsg_add_u32(&record, "pid", getpid());
    blobmsg_add_u64(&record, "maxBytes", byte_cap);
    if (!emit(false)) finish("output_error");
    int status = reason ? UBUS_STATUS_SYSTEM_ERROR : ubus_monitor_start(ctx);
    if (status) finish("start_error");
    if (!reason) {
        deadline.cb = timed_out;
        uint64_t now = monotonic_ns();
        if (!now || now >= deadline_ns) finish("deadline");
        else { uloop_timeout_set(&deadline, 100); uloop_run(); }
    }
    if (!reason) reason = "interrupted";
    uloop_timeout_cancel(&deadline);
    /* Closing only our socket unregisters this monitor without another RPC wait. */
    ubus_free(ctx);
    uloop_done();
    bool complete = (!strcmp(reason, "deadline") || !strcmp(reason, "owner_stop")) && !malformed && !disconnected &&
                    !output_failed && !stream.gaps && !stream.duplicates && frames_written == stream.count;
    blob_buf_init(&record, 0);
    blobmsg_add_string(&record, "kind", "end");
    blobmsg_add_string(&record, "reason", reason);
    blobmsg_add_u8(&record, "complete", complete);
    blobmsg_add_u64(&record, "guestMonotonicNs", monotonic_ns());
    blobmsg_add_u64(&record, "framesObserved", stream.count);
    blobmsg_add_u64(&record, "framesWritten", frames_written);
    blobmsg_add_u64(&record, "bytesObserved", observed_bytes);
    blobmsg_add_u64(&record, "bytesBeforeFooter", output_bytes);
    blobmsg_add_u64(&record, "gaps", stream.gaps);
    blobmsg_add_u64(&record, "duplicates", stream.duplicates);
    blobmsg_add_u64(&record, "wraps", stream.wraps);
    blobmsg_add_u64(&record, "malformed", malformed);
    blobmsg_add_u8(&record, "disconnected", disconnected);
    if (!emit(true)) complete = false;
    blob_buf_free(&record);
    return complete ? 0 : 2;
}
