// Sender (node1, node2, node3): plain TCP, no eBPF.
// Each round: connect, wait for the receiver's go signal, send one message.
#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>
#include "../common.h"

static char msg[MSG_SIZE];

int main(int argc, char **argv)
{
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(PORT)};
    int rounds = 0;
    char byte;

    if (argc != 2 || inet_pton(AF_INET, argv[1], &addr.sin_addr) != 1) {
        fprintf(stderr, "Usage: %s RECEIVER_IP\n", argv[0]);
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    printf("Waiting for the receiver...\n");

    for (;;) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);

        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
            close(fd);
            if (rounds)
                break; // the receiver has finished
            sleep(1);
            continue;
        }
        if (read(fd, &byte, 1) != 1) { // go signal
            close(fd);
            break;
        }
        for (size_t sent = 0; sent < MSG_SIZE;) {
            ssize_t n = write(fd, msg + sent, MSG_SIZE - sent);

            if (n <= 0) {
                perror("write");
                return 1;
            }
            sent += n;
        }
        if (read(fd, &byte, 1) == 0) // the receiver closes when it has everything
            rounds++;
        close(fd);
    }
    printf("Sent %d messages of %d bytes\n", rounds, MSG_SIZE);
    return 0;
}
