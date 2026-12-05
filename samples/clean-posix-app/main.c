/*
 * clean-posix-app -- portable POSIX daemon skeleton.
 *
 * Everything here is available on QNX SDP 8.0: poll(), pthreads,
 * timer_create() with SIGEV_SIGNAL, POSIX shared memory, io-sock sockets
 * (with -l socket) and inotify (with -l fsnotify).  qnx-portwise should
 * report zero blockers and zero warnings for this sample.
 */
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define SHM_NAME "/clean-posix-app"
#define SHM_SIZE 4096
#define WATCH_DIR "."
#define SOCKET_PATH "/tmp/clean-posix-app.sock"

static volatile sig_atomic_t stop_requested;

static void handle_term(int signo)
{
    (void)signo;
    stop_requested = 1;
}

static void install_handlers(void)
{
    struct sigaction action;

    memset(&action, 0, sizeof(action));
    action.sa_handler = handle_term;
    action.sa_flags = 0;
    sigemptyset(&action.sa_mask);
    sigaction(SIGTERM, &action, NULL);
    sigaction(SIGINT, &action, NULL);
}

static void *worker_main(void *arg)
{
    int *counter = arg;
    int i;

    for (i = 0; i < 5 && !stop_requested; i++) {
        struct timespec nap;

        nap.tv_sec = 0;
        nap.tv_nsec = 50 * 1000 * 1000;
        (*counter)++;
        nanosleep(&nap, NULL);
    }
    return NULL;
}

static int make_listener(void)
{
    struct sockaddr_un addr;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);

    if (fd < 0) {
        perror("socket");
        return -1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCKET_PATH, sizeof(addr.sun_path) - 1);
    unlink(SOCKET_PATH);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }
    if (listen(fd, 4) < 0) {
        perror("listen");
        close(fd);
        return -1;
    }
    return fd;
}

static void *map_shared(void)
{
    int fd = shm_open(SHM_NAME, O_CREAT | O_RDWR, 0600);
    void *area;

    if (fd < 0) {
        perror("shm_open");
        return NULL;
    }
    if (ftruncate(fd, SHM_SIZE) < 0) {
        close(fd);
        return NULL;
    }
    area = mmap(NULL, SHM_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (area == MAP_FAILED) {
        perror("mmap");
        return NULL;
    }
    return area;
}

int main(void)
{
    struct pollfd fds[2];
    struct sigevent tick;
    struct itimerspec interval;
    void *shared;
    timer_t timer;
    pthread_t worker;
    int listener;
    int watcher;
    int counter = 0;

    install_handlers();

    shared = map_shared();
    if (shared == NULL)
        return 1;
    memset(shared, 0, SHM_SIZE);

    listener = make_listener();
    watcher = inotify_init1(IN_NONBLOCK);
    if (listener < 0 || watcher < 0)
        return 1;
    if (inotify_add_watch(watcher, WATCH_DIR, IN_CREATE | IN_DELETE) < 0)
        return 1;

    memset(&tick, 0, sizeof(tick));
    tick.sigev_notify = SIGEV_SIGNAL;
    tick.sigev_signo = SIGUSR1;
    if (timer_create(CLOCK_MONOTONIC, &tick, &timer) < 0)
        return 1;

    memset(&interval, 0, sizeof(interval));
    interval.it_value.tv_sec = 1;
    interval.it_interval.tv_sec = 1;
    if (timer_settime(timer, 0, &interval, NULL) < 0)
        return 1;

    if (pthread_create(&worker, NULL, worker_main, &counter) != 0)
        return 1;

    fds[0].fd = listener;
    fds[0].events = POLLIN;
    fds[1].fd = watcher;
    fds[1].events = POLLIN;

    while (!stop_requested) {
        int ready = poll(fds, 2, 250);

        if (ready > 0 && (fds[1].revents & POLLIN)) {
            char events[1024];

            (void)read(watcher, events, sizeof(events));
        }
    }

    pthread_join(worker, NULL);
    timer_delete(timer);
    close(watcher);
    close(listener);
    shm_unlink(SHM_NAME);
    return 0;
}
