/* Build the production netlink reader with a controlled transport. No sockets
 * or network changes occur here; real-kernel parity runs separately. */
#include "../packages/bm-native/src/bmfast.h"
#include <assert.h>
#include <sys/socket.h>
#include <unistd.h>
static int test_socket(int domain, int type, int protocol);
static int test_bind(int fd, const struct sockaddr *address, socklen_t size);
static int test_setsockopt(int fd, int level, int option, const void *value, socklen_t size);
static ssize_t test_sendto(int fd, const void *data, size_t size, int flags, const struct sockaddr *address, socklen_t length);
static ssize_t test_recvmsg(int fd, struct msghdr *msg, int flags);
static int test_close(int fd);
#define socket test_socket
#define bind test_bind
#define setsockopt test_setsockopt
#define sendto test_sendto
#define recvmsg test_recvmsg
#define close test_close
#include "../packages/bm-native/src/netlink.c"
#undef socket
#undef bind
#undef setsockopt
#undef sendto
#undef recvmsg
#undef close

static unsigned char packet[4096];
static size_t length;
static int opened, closed, receives, socket_error, send_error, read_error, truncation, sender_pid;
static bool oversize, short_sender;
static int test_socket(int domain, int type, int protocol) { (void)domain; (void)type; (void)protocol; if (socket_error) { errno = socket_error; return -1; } opened++; return 77; }
static int test_bind(int fd, const struct sockaddr *address, socklen_t size) { (void)fd; (void)address; (void)size; return 0; }
static int test_setsockopt(int fd, int level, int option, const void *value, socklen_t size) { (void)fd; (void)level; (void)option; (void)value; (void)size; return 0; }
static ssize_t test_sendto(int fd, const void *data, size_t size, int flags, const struct sockaddr *address, socklen_t size_address) {
  (void)fd; (void)data; (void)flags; (void)address; (void)size_address;
  if (send_error) { errno = send_error; return -1; } return size;
}
static ssize_t test_recvmsg(int fd, struct msghdr *msg, int flags) {
  (void)fd;
  if (read_error) { errno = read_error; return -1; }
  if (receives || !length) return 0; /* incomplete stream without DONE */
  if (oversize) return BM_DATAGRAM_MAX + 1;
  if (flags & MSG_PEEK) return length;
  memcpy(msg->msg_iov[0].iov_base, packet, length);
  struct sockaddr_nl *sender = msg->msg_name;
  sender->nl_family = AF_NETLINK; sender->nl_pid = sender_pid;
  msg->msg_namelen = short_sender ? 2 : sizeof(*sender);
  msg->msg_flags = truncation ? MSG_TRUNC : 0;
  receives++;
  return length;
}
static int test_close(int fd) { assert(fd == 77); closed++; return 0; }
static void reset(void) {
  memset(packet, 0, sizeof(packet)); length = 0;
  opened = closed = receives = socket_error = send_error = read_error = truncation = sender_pid = 0;
  oversize = short_sender = false;
}
static struct nlmsghdr *append(uint16_t kind, size_t body) {
  struct nlmsghdr *header = (void *)(packet + length);
  header->nlmsg_len = NLMSG_LENGTH(body); header->nlmsg_seq = 1; header->nlmsg_type = kind;
  length += NLMSG_ALIGN(header->nlmsg_len);
  return header;
}
static void rule(void) {
  struct fib_rule_hdr *row = NLMSG_DATA(append(RTM_NEWRULE, sizeof(*row)));
  row->family = AF_INET; row->table = 254; row->action = FR_ACT_TO_TBL;
}
static void finished(int error) { memcpy(NLMSG_DATA(append(NLMSG_DONE, sizeof(error))), &error, sizeof(error)); }
static void expect_dump(uc_vm_t *vm, const char *label, bool okay) {
  uc_value_t *rows = bm_dump(vm, BM_RULES);
  assert((rows != NULL) == okay);
  if (okay) assert(ucv_array_length(rows) == 1);
  assert(opened == closed);
  ucv_put(rows);
  printf("ok %s\n", label);
}
int main(void) {
  uc_vm_t vm; uc_parse_config_t config = {0}; uc_vm_init(&vm, &config);
  reset(); rule(); finished(0); expect_dump(&vm, "complete dump", true);
  reset(); rule(); expect_dump(&vm, "missing DONE rejects partial rows", false);
  reset(); rule(); finished(-EINTR); expect_dump(&vm, "DONE error rejects partial rows", false);
  reset(); rule(); finished(0); packet[length++] = 42; expect_dump(&vm, "trailing byte after DONE", false);
  reset(); rule(); append(NLMSG_DONE, 1); expect_dump(&vm, "short DONE status", false);
  reset(); rule(); finished(0); ((struct nlmsghdr *)packet)->nlmsg_flags = NLM_F_DUMP_INTR; expect_dump(&vm, "interrupted dump", false);
  reset(); rule(); finished(0); ((struct nlmsghdr *)packet)->nlmsg_seq = 2; expect_dump(&vm, "wrong sequence", false);
  reset(); rule(); finished(0); ((struct nlmsghdr *)packet)->nlmsg_len = 1; expect_dump(&vm, "invalid message length", false);
  reset(); append(RTM_NEWRULE, 1); finished(0); expect_dump(&vm, "short rule header", false);
  reset(); rule(); finished(0); truncation = 1; expect_dump(&vm, "truncated datagram", false);
  reset(); rule(); finished(0); sender_pid = 1; expect_dump(&vm, "non-kernel sender", false);
  reset(); rule(); finished(0); short_sender = true; expect_dump(&vm, "incomplete sender address", false);
  reset(); rule(); finished(0); oversize = true; expect_dump(&vm, "oversized datagram", false);
  reset(); socket_error = EMFILE; expect_dump(&vm, "socket exhaustion", false);
  reset(); rule(); send_error = ENETDOWN; expect_dump(&vm, "send failure", false);
  reset(); read_error = ENOBUFS; expect_dump(&vm, "receive overrun", false);
  reset(); rule(); append(NLMSG_OVERRUN, 0); expect_dump(&vm, "kernel overrun message", false);
  reset(); rule(); append(NLMSG_ERROR, sizeof(struct nlmsgerr)); expect_dump(&vm, "kernel error after partial rows", false);
  uc_vm_free(&vm);
  return 0;
}
