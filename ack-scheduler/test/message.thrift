// The RPC service of the test
service Message {
    // Returns when all senders have called it: then all start together
    void ready(),
    // Send one message. Returns when all messages of the round have arrived.
    // True: keep the connection for the next one
    bool put(1: binary data),
    // After each message: what the sending node has measured during the round, see counters.h. Only one connection of
    // each node measures it. The others report 0.
    void report(1: double gro, 2: double tso, 3: double cpu),
}
