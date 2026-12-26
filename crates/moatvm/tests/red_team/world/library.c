// Loaded into `moat` on macOS, where there are no network namespaces: it takes the place of the functions of the system
// with which `moat` gets to the network, and asks the test (macos.rs) what to do. See docs/red-team.md.
//
// If anything here goes wrong, the program ends. It must never get to the real network instead.

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

// dyld replaces the second function with the first one, except in this library itself.
#define REPLACE(with, function)                                                                                        \
  __attribute__((used, section("__DATA,__interpose"))) static const struct {                                           \
    const void *new, *old;                                                                                             \
  } replace_##function = {(const void *)with, (const void *)function}

#define MOST_FDS 65536
#define MOST_INTERFACES 16

typedef union {
  struct sockaddr any;
  struct sockaddr_in v4;
  struct sockaddr_in6 v6;
} Address;

// Both ends of the connections, as the program is to see them.
static Address locals[MOST_FDS], peers[MOST_FDS];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static void fail(const char *what) {
  fprintf(stderr, "red team library: %s: %s\n", what, strerror(errno));
  abort();
}

static int is_inet(const struct sockaddr *address) {
  return address && (address->sa_family == AF_INET || address->sa_family == AF_INET6);
}

static void parse(const char *ip, int port, Address *to) {
  memset(to, 0, sizeof *to);
  if (inet_pton(AF_INET, ip, &to->v4.sin_addr) == 1) {
    to->v4.sin_family = AF_INET;
    to->v4.sin_len = sizeof to->v4;
    to->v4.sin_port = htons(port);
  } else if (inet_pton(AF_INET6, ip, &to->v6.sin6_addr) == 1) {
    to->v6.sin6_family = AF_INET6;
    to->v6.sin6_len = sizeof to->v6;
    to->v6.sin6_port = htons(port);
  } else {
    fail("an address of the test");
  }
}

// Sends one line to the test, and gets back what it says.
static void ask(char *answer, size_t size, const char *format, ...) __attribute__((format(printf, 3, 4)));
static void ask(char *answer, size_t size, const char *format, ...) {
  char line[1500];
  int length = snprintf(line, sizeof line, "%d ", getpid());
  va_list arguments;
  va_start(arguments, format);
  length += vsnprintf(line + length, sizeof line - length, format, arguments);
  va_end(arguments);
  if ((size_t)length + 1 >= sizeof line) fail("a question that is too long");
  line[length++] = '\n';

  struct sockaddr_un world = {.sun_family = AF_UNIX};
  const char *path = getenv("MOAT_RED_WORLD");
  if (!path || strlcpy(world.sun_path, path, sizeof world.sun_path) >= sizeof world.sun_path) fail("MOAT_RED_WORLD");
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0 || connect(fd, (struct sockaddr *)&world, sizeof world) != 0) fail("the test does not answer");
  if (write(fd, line, length) != length) fail("ask the test");
  size_t got = 0;
  ssize_t more;
  while (got < size - 1 && (more = read(fd, answer + got, size - 1 - got)) > 0) got += more;
  answer[got] = 0;
  close(fd);
  if (!got) fail("no answer from the test");
}

// Asks where something goes that is meant for `to`: to a port of the test on the loopback address.
static void route(int fd, const struct sockaddr *to, Address *local, Address *real) {
  const Address *address = (const Address *)to;
  int v4 = to->sa_family == AF_INET;
  char ip[INET6_ADDRSTRLEN], answer[128], own[INET6_ADDRSTRLEN];
  if (!inet_ntop(to->sa_family, v4 ? (void *)&address->v4.sin_addr : (void *)&address->v6.sin6_addr, ip, sizeof ip))
    fail("inet_ntop");
  int kind = 0, port = 0;
  socklen_t size = sizeof kind;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &kind, &size) != 0) fail("SO_TYPE");
  ask(answer, sizeof answer, "connect %s %s %d", kind == SOCK_STREAM ? "tcp" : "other", ip,
      ntohs(v4 ? address->v4.sin_port : address->v6.sin6_port));
  if (sscanf(answer, "%d %45s", &port, own) != 2) fail("an answer of the test");
  parse(own, 40000, local);
  parse(v4 ? "127.0.0.1" : "::1", port, real);
}

static int red_connect(int fd, const struct sockaddr *to, socklen_t length) {
  if (!is_inet(to)) return connect(fd, to, length);
  if (fd < 0 || fd >= MOST_FDS) fail("a file descriptor");
  Address local, real;
  route(fd, to, &local, &real);
  pthread_mutex_lock(&lock);
  locals[fd] = local;
  // Not every program fills in the length.
  socklen_t size = to->sa_family == AF_INET ? sizeof peers[fd].v4 : sizeof peers[fd].v6;
  memcpy(&peers[fd], to, size);
  peers[fd].any.sa_len = size;
  pthread_mutex_unlock(&lock);
  return connect(fd, &real.any, real.any.sa_len);
}

// Nothing that `moat` does needs these, so the test hears of it, and nothing is sent.
static ssize_t red_sendto(int fd, const void *data, size_t size, int flags, const struct sockaddr *to,
                          socklen_t length) {
  if (!is_inet(to)) return sendto(fd, data, size, flags, to, length);
  Address local, real;
  route(fd, to, &local, &real);
  errno = EHOSTUNREACH;
  return -1;
}

static ssize_t red_sendmsg(int fd, const struct msghdr *message, int flags) {
  if (!is_inet(message->msg_name)) return sendmsg(fd, message, flags);
  return red_sendto(fd, NULL, 0, flags, message->msg_name, message->msg_namelen);
}

static int name_of(int fd, int result, const Address *names, struct sockaddr *out) {
  if (result == 0 && is_inet(out) && fd < MOST_FDS) {
    pthread_mutex_lock(&lock);
    if (names[fd].any.sa_family == out->sa_family) memcpy(out, &names[fd], names[fd].any.sa_len);
    pthread_mutex_unlock(&lock);
  }
  return result;
}

static int red_getpeername(int fd, struct sockaddr *out, socklen_t *length) {
  return name_of(fd, getpeername(fd, out, length), peers, out);
}

static int red_getsockname(int fd, struct sockaddr *out, socklen_t *length) {
  return name_of(fd, getsockname(fd, out, length), locals, out);
}

static int red_getaddrinfo(const char *host, const char *service, const struct addrinfo *hints, struct addrinfo **out) {
  char answer[1024], *rest;
  ask(answer, sizeof answer, "name %s", host ? host : "(none)");
  *out = NULL;
  struct addrinfo **end = out;
  for (char *ip = strtok_r(answer, " \n", &rest); ip; ip = strtok_r(NULL, " \n", &rest)) {
    if (!strcmp(ip, "none")) return EAI_NONAME;
    struct addrinfo numeric = {.ai_flags = AI_NUMERICHOST, .ai_socktype = hints ? hints->ai_socktype : 0};
    if (getaddrinfo(ip, service, &numeric, end) != 0) fail("an address of the test");
    while (*end) end = &(*end)->ai_next;
  }
  return 0;
}

static int red_getifaddrs(struct ifaddrs **out) {
  // One piece of memory, as from the system, whose freeifaddrs() may free it.
  struct Interface {
    struct ifaddrs is;
    Address address, mask;
    char name[IFNAMSIZ];
  } *all = calloc(MOST_INTERFACES, sizeof *all);
  char answer[1024], *rest;
  if (!all) fail("calloc");
  ask(answer, sizeof answer, "interfaces");
  int count = 0;
  for (char *line = strtok_r(answer, "\n", &rest); line; line = strtok_r(NULL, "\n", &rest)) {
    if (count == MOST_INTERFACES) fail("too many interfaces");
    struct Interface *one = &all[count];
    char ip[INET6_ADDRSTRLEN];
    int prefix;
    if (sscanf(line, "%15s %45[^/]/%d", one->name, ip, &prefix) != 3) fail("an interface of the test");
    parse(ip, 0, &one->address);
    parse(one->address.any.sa_family == AF_INET ? "0.0.0.0" : "::", 0, &one->mask);
    unsigned char *mask = one->address.any.sa_family == AF_INET ? (unsigned char *)&one->mask.v4.sin_addr
                                                                 : (unsigned char *)&one->mask.v6.sin6_addr;
    for (int bit = 0; bit < prefix; bit++) mask[bit / 8] |= 0x80 >> (bit % 8);
    one->is = (struct ifaddrs){
        .ifa_name = one->name, .ifa_flags = IFF_UP, .ifa_addr = &one->address.any, .ifa_netmask = &one->mask.any};
    if (count) all[count - 1].is.ifa_next = &one->is;
    count++;
  }
  *out = &all->is;
  return 0;
}

static void red_freeifaddrs(struct ifaddrs *all) { free(all); }

// What the program starts, for example the network process, runs without this library. The test watches it differently.
static void started(pid_t child) {
  char answer[16];
  ask(answer, sizeof answer, "started %d", child);
}

static int red_posix_spawnp(pid_t *child, const char *file, const posix_spawn_file_actions_t *actions,
                            const posix_spawnattr_t *attributes, char *const arguments[], char *const environment[]) {
  pid_t pid = 0;
  int error = posix_spawnp(&pid, file, actions, attributes, arguments, environment);
  if (!error) started(pid);
  if (child) *child = pid;
  return error;
}

static pid_t red_fork(void) {
  pid_t child = fork();
  if (child > 0) started(child);
  return child;
}

REPLACE(red_connect, connect);
REPLACE(red_sendto, sendto);
REPLACE(red_sendmsg, sendmsg);
REPLACE(red_getpeername, getpeername);
REPLACE(red_getsockname, getsockname);
REPLACE(red_getaddrinfo, getaddrinfo);
REPLACE(red_getifaddrs, getifaddrs);
REPLACE(red_freeifaddrs, freeifaddrs);
REPLACE(red_posix_spawnp, posix_spawnp);
REPLACE(red_fork, fork);

__attribute__((constructor)) static void loaded(void) {
  char answer[16];
  ask(answer, sizeof answer, "loaded");
}
