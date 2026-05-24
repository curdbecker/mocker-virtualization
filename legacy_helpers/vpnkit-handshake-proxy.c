/*
 * complete Docker Desktop's VPNKit services-negotiation phase, then
 * hand the connected socket to socat, which splices it to VPNKit
 * listening UNIX socket and hexdumps both directions.
 *
 * Wire protocol (initial phase only):
 *   VM  -> HOST : u32 LE  max service message length (???)
 *   HOST -> VM  : u32 LE  length of services message
 *   HOST -> VM  : services message bytes
 *   ... thereafter VPNKit; we exec `socat -x -v FD:n UNIX-CONNECT:...`
 *       and let socat carry + dump it. We interpret nothing.
 *
 * Single connection only. No concurrency.
 *
 * Build (macOS):  cc -Wall -Wextra -O2 -o vpnkit-handshake-proxy vpnkit-handshake-proxy.c
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define DUMP_CHUNK 4096
#define MAX_FDS_PER_MSG 16
#define BUF_SIZE 8192

static volatile sig_atomic_t stop = 0;
static const char *control_path = NULL;

static void on_signal(int sig) {
  (void)sig;
  exit(1);
}

static void cleanup_socket(void) {
  if (control_path)
    unlink(control_path);
}

/* Read exactly n bytes or fail. Returns 0 ok, -1 error, 1 peer closed. */
static int read_full(int fd, void *buf, size_t n) {
  uint8_t *p = buf;
  size_t got = 0;
  while (got < n) {
    ssize_t r = read(fd, p + got, n - got);
    if (r < 0) {
      if (errno == EINTR)
        continue;
      fprintf(stderr, "read: %s\n", strerror(errno));
      return -1;
    }
    if (r == 0)
      return 1; /* EOF */
    got += (size_t)r;
  }
  return 0;
}

/* Write exactly n bytes or fail. Returns 0 ok, -1 error. */
static int write_full(int fd, const void *buf, size_t n) {
  const uint8_t *p = buf;
  size_t put = 0;
  while (put < n) {
    ssize_t w = write(fd, p + put, n - put);
    if (w < 0) {
      if (errno == EINTR)
        continue;
      fprintf(stderr, "write: %s\n", strerror(errno));
      return -1;
    }
    put += (size_t)w;
  }
  return 0;
}

/* Slurp a file into a freshly malloc'd buffer. Caller frees. */
static uint8_t *read_services_from_file(const char *path, size_t *out_len) {
  FILE *f = fopen(path, "rb");
  if (!f) {
    fprintf(stderr, "fopen(%s): %s\n", path, strerror(errno));
    return NULL;
  }
  if (fseek(f, 0, SEEK_END) != 0) {
    fclose(f);
    return NULL;
  }
  uint32_t sz = ftell(f);
  if (sz < 0) {
    fclose(f);
    return NULL;
  }
  rewind(f);

  *out_len = (size_t)sz + sizeof(sz);
  uint8_t *buf = malloc(*out_len);
  if (!buf) {
    fclose(f);
    return NULL;
  }
  memcpy(buf, &sz, sizeof(sz));

  if (sz > 0 && fread(&buf[4], 1, (size_t)sz, f) != (size_t)sz) {
    fprintf(stderr, "short read on %s\n", path);
    free(buf);
    fclose(f);
    return NULL;
  }
  fclose(f);
  return buf;
}

static int unix_addr(struct sockaddr_un *addr, const char *path) {
  memset(addr, 0, sizeof(*addr));
  if (strlen(path) >= sizeof(addr->sun_path)) {
    fprintf(stderr, "socket path too long: %s\n", path);
    return -1;
  }
  addr->sun_family = AF_UNIX;
  strncpy(addr->sun_path, path, sizeof(addr->sun_path) - 1);
  return 0;
}

static int listen_unix(const char *path) {
  struct sockaddr_un addr;
  if (unix_addr(&addr, path) < 0)
    return -1;

  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  if (s < 0) {
    fprintf(stderr, "socket: %s\n", strerror(errno));
    return -1;
  }
  unlink(path);
  if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
    fprintf(stderr, "bind(%s): %s\n", path, strerror(errno));
    close(s);
    return -1;
  }
  if (listen(s, 8) < 0) {
    fprintf(stderr, "listen(%s): %s\n", path, strerror(errno));
    close(s);
    return -1;
  }
  return s;
}

/*
 * Receive the first socket-type fd from `conn` via SCM_RIGHTS. Any extra
 * fds (sockets or not) are closed. Returns the fd or -1.
 */
static int recv_socket_fd(int conn) {
  char data[BUF_SIZE];
  union {
    char buf[CMSG_SPACE(sizeof(int) * MAX_FDS_PER_MSG)];
    struct cmsghdr align;
  } cmsg_buf;

  int chosen = -1;

  for (;;) {
    struct iovec iov = {.iov_base = data, .iov_len = sizeof(data)};
    struct msghdr msg = {
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = cmsg_buf.buf,
        .msg_controllen = sizeof(cmsg_buf.buf),
    };

    ssize_t n = recvmsg(conn, &msg, 0);
    if (n < 0) {
      if (errno == EINTR) {
        if (stop)
          goto fail;
        continue;
      }
      fprintf(stderr, "recvmsg: %s\n", strerror(errno));
      goto fail;
    }
    if (n == 0)
      return chosen;

    if (msg.msg_flags & MSG_CTRUNC)
      fprintf(stderr, "warning: control data truncated\n");

    for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c != NULL;
         c = CMSG_NXTHDR(&msg, c)) {
      if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
        continue;
      int count = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
      int *p = (int *)CMSG_DATA(c);
      for (int i = 0; i < count; i++) {
        int fd = p[i];
        if (chosen < 0) {
          struct stat st;
          if (fstat(fd, &st) == 0 && S_ISSOCK(st.st_mode)) {
            chosen = fd;
            continue;
          }
          fprintf(stderr, "ignoring non-socket fd %d\n", fd);
        }
        close(fd);
      }
    }

    if (chosen >= 0)
      return chosen;
  }

fail:
  if (chosen >= 0)
    close(chosen);
  return -1;
}

int main(int argc, char **argv) {
  if (argc != 4) {
    fprintf(stderr,
            "usage: %s <control-path> <services-file> "
            "<vpnkit-socket-path>\n",
            argv[0]);
    return 2;
  }
  control_path = argv[1];
  const char *services_path = argv[2];

  size_t services_len = 0;
  uint8_t *services = read_services_from_file(services_path, &services_len);
  if (!services)
    return 1;
  printf("services message: %zu byte(s) from %s\n", services_len,
         services_path);

  atexit(cleanup_socket);
  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);
  signal(SIGPIPE, SIG_IGN);

  int control_listen = listen_unix(control_path);
  if (control_listen < 0) {
    return 1;
  }
  printf("listening on control: %s\n", control_path);

  int conn = accept(control_listen, NULL, NULL);
  if (conn < 0) {
    fprintf(stderr, "accept: %s\n", strerror(errno));
    close(control_listen);
    return 1;
  }
  printf("control connection accepted\n");

  int received = recv_socket_fd(conn);
  if (received < 0) {
    fprintf(stderr, "no socket fd received\n");
    close(conn);
    close(control_listen);
    return 1;
  }
  uint8_t ack[] = {253};
  if (send(conn, &ack, 1, 0) < 0) {
    fprintf(stderr, "ack send_fd failed: %s\n", strerror(errno));
    close(received);
    close(conn);
    return 1;
  }

  printf("received socket fd; doing services handshake\n");
  close(control_listen);

  /* VM -> HOST: u32 max services message length (????) */
  uint32_t max_services_len = 0;
  int rc = read_full(received, &max_services_len, sizeof(max_services_len));
  if (rc != 0) {
    fprintf(stderr, rc == 1 ? "peer closed before max-buf\n"
                            : "failed reading max-buf\n");
    goto done;
  }
  printf("max services len: 0x%08x\n", max_services_len);

  /* HOST -> VM: services message: u32 services message length + message. */
  if (write_full(received, services, services_len) < 0)
    goto done;
  printf("sent services message %zu\n", services_len);
  printf("handshake completed\n");

  /*
   * Post-handshake the VM fd is plain VPNKit stream traffic. We do
   * NOT bridge it ourselves. Hand the connected VM fd to socat
   * and it will connect to vpnkit as a client.
   *
   * -x -v makes socat hexdump both directions to stderr, so we no
   * longer dump anything ourselves.
   */
  {
    const char *vpnkit_path = argv[3];
    char fdspec[32];
    snprintf(fdspec, sizeof(fdspec), "FD:%d", received);

    /* socat needs conn to survive exec: clear FD_CLOEXEC. */
    int fl = fcntl(received, F_GETFD);
    if (fl < 0 || fcntl(received, F_SETFD, fl & ~FD_CLOEXEC) < 0) {
      fprintf(stderr, "fcntl(clear CLOEXEC): %s\n", strerror(errno));
      goto done;
    }

    printf("handing fd %d to socat -> %s\n", received, vpnkit_path);
    fflush(stdout);

    char vpnkitspec[PATH_MAX + 16];
    snprintf(vpnkitspec, sizeof(vpnkitspec), "UNIX-CONNECT:%s", vpnkit_path);

    /*
     * -x : hexdump traffic
     * -v : also print it in text form
     * Both directions go to stderr, prefixed with "> " (data
     * flowing to vpnkit) and "< " (data from vpnkit to VM).
     * exec replaces us; socat owns the splice from here.
     */
    execlp("socat", "socat", "-x", "-v", fdspec, vpnkitspec, (char *)NULL);
    fprintf(stderr, "execlp(socat): %s\n", strerror(errno));
    goto done;
  }

done:
  close(received);
  free(services);
  return 0;
}
