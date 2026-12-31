// The RPC service of the test
service Message {
    // Returns when all senders have called it: then all start together
    void ready(),
    // Send one message. Returns when all messages of the round have arrived.
    // True: keep the connection for the next one
    bool put(1: binary data),
}
