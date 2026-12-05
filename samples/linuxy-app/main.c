/*
 * linuxy-app -- a deliberately non-portable Linux service.
 *
 * This sample exists to exercise qnx-portwise: epoll, timerfd, Linux procfs,
 * systemd notification, inotify without the QNX link flag, sockets without
 * -l socket, and a Linux-only code path behind #ifdef __linux__.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <systemd/sd-daemon.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/timerfd.h>

#define MAX_EVENTS 16
#define WATCH_DIR "/tmp"
#define LISTEN_PORT 8080

static int epoll_fd = -1;
static int timer_fd = -1;
static int inotify_fd = -1;

static int read_resident_kb(void)
{
    char line[256];
    long rss = -1;
    FILE *status = fopen("/proc/self/status", "r");

    if (status == NULL)
        return -1;

    while (fgets(line, sizeof(line), status) != NULL) {
        if (sscanf(line, "VmRSS: %ld kB", &rss) == 1)
            break;
    }
    fclose(status);
    return (int)rss;
}

static int setup_timer(void)
{
    timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (timer_fd < 0) {
        perror("timerfd_create");
        return -1;
    }
    return 0;
}

static int setup_inotify(void)
{
    inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (inotify_fd < 0) {
        perror("inotify_init1");
        return -1;
    }
    if (inotify_add_watch(inotify_fd, WATCH_DIR, IN_CREATE | IN_DELETE) < 0) {
        perror("inotify_add_watch");
        return -1;
    }
    return 0;
}

static int setup_listener(void)
{
    struct sockaddr_in addr;
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    if (fd < 0) {
        perror("socket");
        return -1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(LISTEN_PORT);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }
    if (listen(fd, 8) < 0) {
        perror("listen");
        close(fd);
        return -1;
    }
    return fd;
}

static void *accept_worker(void *arg)
{
    int listen_fd = *(int *)arg;
    int client = accept(listen_fd, NULL, NULL);

    if (client < 0) {
        fprintf(stderr, "accept: %s\n", strerror(errno));
        return NULL;
    }
    close(client);
    return NULL;
}

static void watch_events(void)
{
    struct epoll_event events[MAX_EVENTS];
    int ready = epoll_wait(epoll_fd, events, MAX_EVENTS, -1);
    int i;

    for (i = 0; i < ready; i++)
        fprintf(stderr, "event on fd %d\n", events[i].data.fd);
}

static void linux_fast_path(void)
{
#ifdef __linux__
    /* Linux-only: register stdin with epoll for the fast path. */
    struct epoll_event ev;

    ev.events = EPOLLIN;
    ev.data.fd = STDIN_FILENO;
    epoll_ctl(epoll_fd, EPOLL_CTL_ADD, STDIN_FILENO, &ev);
#else
    /* A QNX build would poll() stdin instead. */
#endif
}

int main(void)
{
    struct epoll_event ev;
    struct itimerspec interval;
    int listen_fd;
    pthread_t worker;

    sd_notify(0, "STATUS=starting");
    sd_journal_print(LOG_INFO, "linuxy-app starting");

    epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd < 0) {
        perror("epoll_create1");
        return 1;
    }

    if (setup_timer() < 0 || setup_inotify() < 0)
        return 1;

    memset(&interval, 0, sizeof(interval));
    interval.it_value.tv_sec = 5;
    interval.it_interval.tv_sec = 5;

    ev.events = EPOLLIN;
    ev.data.fd = timer_fd;
    epoll_ctl(epoll_fd, EPOLL_CTL_ADD, timer_fd, &ev);

    listen_fd = setup_listener();
    if (listen_fd < 0)
        return 1;
    pthread_create(&worker, NULL, accept_worker, &listen_fd);

    fprintf(stderr, "RSS: %d kB\n", read_resident_kb());

    linux_fast_path();
    watch_events();

    sd_notify(0, "STATUS=stopping");
    return 0;
}
