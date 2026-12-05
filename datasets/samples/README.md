# Synthetic log samples

These records were written for LogBridge. They use fictional hostnames and documentation IP ranges.

- `ufw.log` includes IPv4 TCP and ICMP, IPv6 UDP and ICMPv6, and an incomplete record. It includes ISO timestamps with offsets, a legacy syslog timestamp, and a relative kernel timestamp.
- `ufw-malformed.log` includes a record without a UFW marker, a UFW record without packet fields, and a record with invalid IP and port values. The last record still produces an event with warnings.
- `ssh.log` covers accepted and failed password and public-key authentication, IPv4 and IPv6 clients, and an invalid-user attempt. The fingerprint text is fictional.
- `nginx.log` covers the combined-format acceptance record, a successful IPv6 request with response bytes, a missing request, and Nginx hexadecimal escapes in a user agent.
- `mixed.log` contains UFW, an unrecognized synthetic message, OpenSSH, Nginx with a UFW marker inside the user agent, and another UFW record. Auto mode emits four events and reports line 2.
