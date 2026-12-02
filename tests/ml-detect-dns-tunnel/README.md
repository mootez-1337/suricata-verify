# ml-detect: DNS tunnel detector

10.0.0.30 sends 60 TXT queries for long, high-entropy subdomains of
t.evil-c2.net over one UDP socket (one flow), 2 per second. 10.0.0.31 looks
up 20 common names.

The detector counts such queries per client and parent domain in a 60 s
window and fires from the 30th on: queries 30 to 60 are annotated (31). It
works per DNS request, so it fires while the single tunnel flow is still
open. sid 9000011 then alerts once (threshold) on the tunnel host.

Pcap generated with a script (synthetic traffic).
