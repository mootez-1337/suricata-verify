# ml-detect: beacon detector

10.0.0.32 makes the same HTTP request to 10.0.0.80:8080 every 5 +- 1 s, 12
times. 10.0.0.33 browses 10.0.0.81 at irregular intervals with varying
request sizes.

The beacon detector takes connection start times when flows are created and
fires from the 8th connection on (connections 8 to 12: 5 flows annotated).
Request sizes are only known once flows are logged, which in a short pcap is
at shutdown, so this test sets `beacon.min-sizes: 0` to judge on timing
alone. sid 9000012 alerts once (threshold), on the connection that
completed the pattern.

Pcap generated with a script (synthetic traffic).
