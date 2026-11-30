
# How agent code is made

It's a fingerprint of the agent's identity, service_account:<AGENT_UUID>:

1. Take the identity string, e.g. service_account:0196f3a2-....
2. Hash it with SHA-256.
3. Keep the first 16 bytes.
4. Encode those bytes as lower-case base32 with no padding.

The result is always 26 characters of a–z and 2–7. The code is in pkg/messaging/tenancy/wire.go:63:

func IdentityCode(identity string) string {
    sum := sha256.Sum256([]byte(identity))
    return LowerBase32(sum[:16])
}

Same agent, same code, every time. It never changes. A test vector to check your own implementation: user:alice gives 3k6r3ogtlkytcbrhj5q7dp4xpa.

# NATS Subject
subject = agent-code + ".backup.events"

# Message
msg := nats.NewMsg(code + ".backup.events")
Make a new message and address it. The address is your agent's code plus .backup.events, for example 3k6r3ogt...pa.backup.events. The code is your agent's ID badge. Without it, the server rejects the message.

msg.Header.Set("schema-name", "backup.session")
Say what kind of event this is: a backup run (backup.session), a restore (backup.restore) or a snapshot (backup.snapshot). The platform needs this to know how to read the message body.

msg.Header.Set("schema-version", "v1")
Say which version of that format you're using. Today it's always v1.

msg.Header.Set("Nats-Msg-Id", uuidV7)
Give the event a unique ID. If you send the same event twice, say because of a retry, the platform sees the same ID and stores it only once. So reuse the same ID when you retry, and use a new ID for each new event.

msg.Data = protojsonBytes
The body: in this format
{
    backupSessionName:   
    backupSessionNamespace:  
    backupConfigurationName:  
    message:  
    phase:  
    kind:  
    uuid:  
    time:  
}

reply, err := nc.RequestMsg(msg, 5*time.Second)
Send it and wait up to 5 seconds for an answer. 

retry based on this response code:

| You get back| Meaning| What to do|
|----|----|----|
| A reply with no error headers| Saved| Done |
| Error 400 or 422| Your message is wrong (bad format, missing field)| Fix the agent's code. Retrying won't help. |
|Error 429|Sending too fast|Wait a bit, then retry|
|Error 503, a timeout, or "no responders"|The platform can't save it right now|Retry later with the same Nats-Msg-Id|