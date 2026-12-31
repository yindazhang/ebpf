// Test sender (node1, node2, node3): a Thrift client, no eBPF.
// Each round: connect, wait until all senders are ready, send one message. The receiver decides whether the connection
// stays open for the next round.
// Runs until Ctrl+C, so the receiver can be restarted.
#include <sys/resource.h>
#include <unistd.h>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>
#include <thrift/protocol/TBinaryProtocol.h>
#include <thrift/transport/TBufferTransports.h>
#include <thrift/transport/TSocket.h>
#include "../build/gen/Message.h"

using namespace apache::thrift;

static const int PORT = 9000;       // the same as in receiver.c
static const int MSG_SIZE = 500000; // bytes of data per message

// One thread for each concurrent message, each with its own connection
static void run(const std::string &receiver)
{
    const std::string data(MSG_SIZE, 'x');

    for (;;) {
        auto socket = std::make_shared<transport::TSocket>(receiver, PORT);
        auto framed = std::make_shared<transport::TFramedTransport>(socket);
        MessageClient client(std::make_shared<protocol::TBinaryProtocol>(framed));

        // Close with a reset. Otherwise Linux would block our port for 60 s, and a long test would use up all.
        socket->setLinger(true, 0);
        try {
            framed->open();
            do
                client.ready();
            while (client.put(data));
        } catch (const TException &) {
            sleep(1); // the receiver is not running
        }
    }
}

int main(int argc, char **argv)
{
    int count = argc == 3 ? atoi(argv[2]) : 1;
    std::vector<std::thread> threads;
    rlimit files;

    if (argc < 2 || argc > 3 || count < 1) {
        std::cerr << "Usage: " << argv[0] << " RECEIVER_IP [MESSAGES_AT_ONCE]\n";
        return 1;
    }
    // Each connection needs a file descriptor: use as many as the system allows
    if (!getrlimit(RLIMIT_NOFILE, &files)) {
        files.rlim_cur = files.rlim_max;
        setrlimit(RLIMIT_NOFILE, &files);
    }
    GlobalOutput.setOutputFunction([](const char *) {}); // no message for each failed connection
    std::cout << "Sending " << count << " message(s) at once to " << argv[1] << ". Press Ctrl+C to stop." << std::endl;
    for (int i = 0; i < count; i++)
        threads.emplace_back(run, argv[1]);
    threads[0].join(); // never happens
}
