# ml-detect: DGA detector

10.0.0.30 (a DGA client) looks up 15 distinct random-looking domains, one A
query each over one UDP socket, 1 per second. Each second-level label is 12-16
characters of high-entropy base32, e.g. `kq3v9z7xw1m8.com`: the shape a domain
generation algorithm produces. 10.0.0.31 looks up 15 ordinary names.

The detector counts distinct registrable domains (last two labels) per client
and 60 s window whose second-level label is >= 10 chars and entropy >= 3.2, and
fires from the 10th distinct one on: domains 10 to 15 from .30 are annotated
(6 of 15), the first carrying `domains_in_window` 10. sid 9000013 then alerts
once (threshold) on the DGA host. The benign client shares no random label and
is never annotated.

This is the complement of the dns_tunnel detector, which counts repeated
high-entropy subdomains of one parent domain; DGA is many distinct parents.

Pcap generated with `gen.py` (synthetic traffic).
