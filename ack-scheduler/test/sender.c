// Test sender (node1, node2, node3): plain TCP, no eBPF.
// Each round: connect, wait for the receiver's go signal, send one message.
// Runs until Ctrl+C, so the receiver can be restarted.
#include <arpa/inet.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

// The same as in receiver.c
#define PORT 9000
#define MSG_SIZE 500000 // bytes per message

static char msg[MSG_SIZE];

static void send_message(int fd)
{
    char byte;

    if (read(fd, &byte, 1) != 1) // go signal
        return;
    for (size_t sent = 0; sent < MSG_SIZE;) {
        ssize_t n = write(fd, msg + sent, MSG_SIZE - sent);

        if (n <= 0)
            return;
        sent += n;
    }
    shutdown(fd, SHUT_WR); // no more data (FIN), so the receiver knows that the message ends
    // Wait for the receiver to close the connection: it has everything
    while (read(fd, &byte, 1) > 0)
        ;
}

// One thread for each concurrent message
static void *run(void *arg)
{
    struct sockaddr_in *addr = arg;

    for (;;) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);

        if (connect(fd, (struct sockaddr *)addr, sizeof(*addr)) == 0)
            send_message(fd);
        else
            sleep(1); // the receiver is not running
        close(fd);
    }
    return NULL;
}

int main(int argc, char **argv)
{
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(PORT)};
    int count = argc == 3 ? atoi(argv[2]) : 1;

    if (argc < 2 || argc > 3 || count < 1 || inet_pton(AF_INET, argv[1], &addr.sin_addr) != 1) {
        fprintf(stderr, "Usage: %s RECEIVER_IP [MESSAGES_AT_ONCE]\n", argv[0]);
        return 1;
    }
    // Each connection needs a file descriptor: use as many as the system allows
    struct rlimit files;

    if (!getrlimit(RLIMIT_NOFILE, &files)) {
        files.rlim_cur = files.rlim_max;
        setrlimit(RLIMIT_NOFILE, &files);
    }
    signal(SIGPIPE, SIG_IGN);
    printf("Sending %d message(s) at once to %s. Press Ctrl+C to stop.\n", count, argv[1]);
    fflush(stdout);

    for (int i = 1; i < count; i++) {
        pthread_t thread;

        if (pthread_create(&thread, NULL, run, &addr)) {
            fprintf(stderr, "Could not create a thread\n");
            return 1;
        }
    }
    run(&addr); // the main thread sends too
}
