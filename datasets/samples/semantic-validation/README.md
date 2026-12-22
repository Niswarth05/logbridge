# Synthetic Stage 8A labels

These hand-authored labels describe synthetic producer contracts. Keep the labels separate from parser definitions and their output.

- SYN-FW has initiating client, destination server and verdict in that order. DENY blocks. ALLOW allows.
- SYN-FLOW has client port, server port, protocol number (6 TCP, 17 UDP) and Unix seconds. Both events happened at UTC midnight on successive days.
- SYN-AUTH has local time without offset, user, result (OK succeeds, BAD fails), method and invalid-user flag. UTC is unknown.
- SYN-GATEWAY reports the client-facing status in http. The upstream status is distinct. Bytes describe the response body.

## Cases specified before measurement

Four correct definitions should pass. Eight single-fault variants should fail. Reverse the two addresses, invert the verdicts, omit the destination address, reverse the ports, exchange TCP and UDP, read seconds as milliseconds, invert the login results or take the upstream status.

Repeat the correct and reversed endpoint definitions on sparse.json. Both should be partially assessed. Repeat with just its second sample. Both should be unassessed. Count undetected faulty variants in the overall detection denominator even when the validator abstains. Report incomplete assessments separately from incorrect passes.
