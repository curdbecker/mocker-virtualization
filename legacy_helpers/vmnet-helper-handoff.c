/*
 * open a connection to an upstream UNIX socket. Listen on a
 * control UNIX socket, accept one connection, receive a socket fd via
 * SCM_RIGHTS, then launch vmnet-helper and handoff the fd.
 *
 * Build (macOS):  cc -Wall -Wextra -O2 -o vmnet-helper-handoff vmnet-helper-handoff.c
 */

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define MAX_FDS_PER_MSG 16
#define BUF_SIZE 8192

static volatile sig_atomic_t stop = 0;
static const char *control_path = NULL;

static void on_signal(int sig) {
  (void)sig;
  stop = 1;
}

static void cleanup_paths(void) {
  if (control_path)
    unlink(control_path);
}

static void install_handler(int sig, void (*h)(int)) {
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = h;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;
  sigaction(sig, &sa, NULL);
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
  if (argc < 2) {
    fprintf(
        stderr,
        "usage: %s <control-socket-path> <optional args for vmnet-helper>\n",
        argv[0]);
    return 2;
  }
  control_path = argv[1];

  install_handler(SIGINT, on_signal);
  install_handler(SIGTERM, on_signal);
  install_handler(SIGPIPE, SIG_IGN);
  atexit(cleanup_paths);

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

  printf("received socket fd; starting vmnet helper\n");
  close(control_listen);

  char fdarg[255];
  if (snprintf(fdarg, sizeof(fdarg), "%d", received) < 0) {
    fprintf(stderr, "invalid socket fd received\n");
    return 1;
  }

  int helper_argc = argc - 1 + 2;
  char **helper_argv = (char **)alloca((helper_argc + 1) * sizeof(char *));
  helper_argv[0] = "vmnet-helper";
  helper_argv[1] = "--fd";
  helper_argv[2] = fdarg;
  memcpy(&helper_argv[3], &argv[2], (helper_argc - 2 - 1) * sizeof(char *));
  helper_argv[helper_argc] = NULL;

  execvp("vmnet-helper", helper_argv);

  fprintf(stderr, "execvp failed: %s\n", strerror(errno));

  return 1;
}
