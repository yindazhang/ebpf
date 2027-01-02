// Test sender (node1, node2, node3): a Thrift client, no eBPF.
// Each round: connect, wait until all senders are ready, send one message, report what we have measured. The receiver
// decides whether the connection stays open for the next round.
// Runs until Ctrl+C, so the receiver can be restarted.
#include <ifaddrs.h>
#include <netinet/in.h>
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
#include "counters.h"

using namespace apache::thrift;

static const int PORT = 9000;       // the same as in receiver.c
static const int MSG_SIZE = 500000; // bytes of data per message

// The network card that this connection uses
static std::string find_interface(int socket)
{
    sockaddr_in own = {};
    socklen_t size = sizeof(own);
    std::string name;
    ifaddrs *all;

    if (getsockname(socket, (sockaddr *)&own, &size) || getifaddrs(&all))
        return name;
    for (ifaddrs *i = all; i; i = i->ifa_next)
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET &&
            ((sockaddr_in *)i->ifa_addr)->sin_addr.s_addr == own.sin_addr.s_addr)
            name = i->ifa_name;
    freeifaddrs(all);
    return name;
}

// One thread for each concurrent message, each with its own connection. One of them also reads the counters of the
// whole node (`measures`).
static void run(const std::string &receiver, bool measures)
{
    const std::string data(MSG_SIZE, 'x');
    std::string interface;

    for (;;) {
        auto socket = std::make_shared<transport::TSocket>(receiver, PORT);
        auto framed = std::make_shared<transport::TFramedTransport>(socket);
        MessageClient client(std::make_shared<protocol::TBinaryProtocol>(framed));

        // Close with a reset. Otherwise Linux would block our port for 60 s, and a long test would use up all.
        socket->setLinger(true, 0);
        socket->setNoDelay(true); // TCP_NODELAY: never wait for an ACK before sending a small packet
        try {
            bool keep_open;

            framed->open();
            // Only once: doing this for every connection slows down the opening of all others
            if (measures && interface.empty())
                interface = find_interface(socket->getSocketFD());
            do {
                counters before = {}, after = {};

                client.ready();
                if (measures)
                    before = read_counters(interface.c_str());
                keep_open = client.put(data);
                if (measures)
                    after = read_counters(interface.c_str());
                measurements result = calculate_measurements(&before, &after);
                client.report(result.gro, result.tso, result.cpu);
            } while (keep_open);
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
        threads.emplace_back(run, argv[1], i == 0);
    threads[0].join(); // never happens
}
