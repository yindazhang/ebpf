// The RPC server of the test, with Thrift: one thread for each connection
#include "server.h"
#include <netinet/tcp.h>
#include <chrono>
#include <mutex>
#include <semaphore>
#include <thread>
#include <vector>
#include <thrift/protocol/TBinaryProtocol.h>
#include <thrift/server/TThreadedServer.h>
#include <thrift/transport/TBufferTransports.h>
#include <thrift/transport/TServerSocket.h>
#include <thrift/transport/TSocket.h>
#include "../build/gen/Message.h"

using namespace apache::thrift;
using Clock = std::chrono::steady_clock;
using Lock = std::lock_guard<std::mutex>;

// All threads of a round wait at `round_start` and `round_end`. Each of them takes one permit. A sender enters the next
// round only after all have left this one, so nobody can take the permit of another.
static std::counting_semaphore<> round_start{0}, round_end{0};
// Two separate ones: if a connection fails, its sender connects again and is ready, which is not a message
static std::counting_semaphore<> ready_senders{0}; // one permit for each ready sender
static std::counting_semaphore<> received{0};      // one permit for each message
static std::counting_semaphore<> reported{0}; // one permit for each report

// The current round. `lock` protects everything here.
static std::mutex lock;
static int count;                // messages per round
static Clock::time_point start;  // of the current round
static std::vector<double> done; // completion times
static long bytes;
static bool keep_open;
static double min_rtt = 1e9;
static measurements sum; // of the reports
static int reports;      // how many of them contain measurements

// Thrift calls these functions in the thread of each connection
struct Handler : MessageIf {
    void ready() override
    {
        ready_senders.release();
        round_start.acquire();
    }

    bool put(const std::string &data) override
    {
        {
            Lock l(lock);

            done.push_back(std::chrono::duration<double, std::micro>(Clock::now() - start).count());
            bytes += data.size();
        }
        received.release();
        round_end.acquire(); // senders may connect again after the answer, which must not disturb the round
        return keep_open;
    }

    void report(double gro, double tso, double cpu) override
    {
        {
            Lock l(lock);

            if (gro > 0) { // this one has measured
                sum.gro += gro;
                sum.tso += tso;
                sum.cpu += cpu;
                reports++;
            }
        }
        reported.release();
    }
};

// Thrift closes a connection after 100 MiB (maxMessageSize). This should limit each message, but Thrift starts to count
// again only when a transport sends. A server has one transport to receive and another one to send, so the first counts
// all messages of the connection together: 209 of 500 KB. So we start again after each message.
struct IncomingTransport : transport::TFramedTransport {
    using TFramedTransport::TFramedTransport;

    uint32_t readEnd() override // the whole message has been read
    {
        uint32_t size = TFramedTransport::readEnd();

        resetConsumedMessageSize();
        return size;
    }
};

struct IncomingTransportFactory : transport::TTransportFactory {
    std::shared_ptr<transport::TTransport> getTransport(std::shared_ptr<transport::TTransport> socket) override
    {
        return std::make_shared<IncomingTransport>(socket);
    }
};

struct NewConnection : server::TServerEventHandler {
    void *createContext(std::shared_ptr<protocol::TProtocol> input, std::shared_ptr<protocol::TProtocol>) override
    {
        auto framed = std::dynamic_pointer_cast<transport::TFramedTransport>(input->getTransport());
        auto socket = std::dynamic_pointer_cast<transport::TSocket>(framed->getUnderlyingTransport());
        tcp_info info = {};
        socklen_t size = sizeof(info);

        socket->setNoDelay(true); // TCP_NODELAY: send our short answers at once
        if (!getsockopt(socket->getSocketFD(), IPPROTO_TCP, TCP_INFO, &info, &size) && info.tcpi_rtt) {
            Lock l(lock);

            min_rtt = std::min(min_rtt, (double)info.tcpi_rtt);
        }
        return nullptr;
    }
};

// Wait until all senders have done something: each one releases a permit of `done_by`. Gives up after `seconds` without
// any progress, 0: never.
static bool wait_for_all(std::counting_semaphore<> &done_by, int seconds)
{
    auto last = Clock::now();

    for (int n = 0; n < count;) {
        bool one_more = done_by.try_acquire_for(std::chrono::milliseconds(100));

        if (stop)
            return false;
        if (one_more) {
            n++;
            last = Clock::now();
        } else if (seconds && Clock::now() - last > std::chrono::seconds(seconds)) {
            return false;
        }
    }
    return true;
}

bool server_start(int port, int messages)
{
    auto socket = std::make_shared<transport::TServerSocket>("0.0.0.0", port);
    auto server = new server::TThreadedServer( // runs until the program ends
        std::make_shared<MessageProcessor>(std::make_shared<Handler>()), socket,
        std::make_shared<IncomingTransportFactory>(), std::make_shared<protocol::TBinaryProtocolFactory>());

    count = messages;
    GlobalOutput.setOutputFunction([](const char *) {}); // no message for each closed connection
    socket->setTcpRecvBuffer(4 << 20);
    socket->setAcceptBacklog(SOMAXCONN);
    server->setServerEventHandler(std::make_shared<NewConnection>());
    try { // only to report an error here, because serve() cannot
        socket->listen();
        socket->close();
    } catch (const TException &e) {
        fprintf(stderr, "%s\n", e.what());
        return false;
    }
    std::thread([server] { server->serve(); }).detach();
    return true;
}

bool server_wait(void)
{
    return wait_for_all(ready_senders, 0);
}

long server_run(double *times, bool keep)
{
    {
        Lock l(lock);

        done.clear();
        bytes = 0;
        sum = {};
        reports = 0;
        keep_open = keep;
        start = Clock::now();
    }
    round_start.release(count);

    bool ok = wait_for_all(received, 5);

    if (ok)
        std::copy(done.begin(), done.end(), times);
    else
        fprintf(stderr, "Interrupted, or no message for 5 seconds: has a connection failed?\n");
    return ok ? bytes : 0;
}

bool server_finish_round(struct measurements *average)
{
    round_end.release(count);
    if (!wait_for_all(reported, 5))
        return false;

    Lock l(lock);

    if (!reports)
        return false;
    *average = {sum.gro / reports, sum.tso / reports, sum.cpu / reports};
    return true;
}

double server_min_rtt(void)
{
    Lock l(lock);

    return min_rtt;
}
