# ml-detect: flow scoring

10.0.0.66 SYN-scans 300 ports of 10.0.0.2 (10 per second, RST back).
10.0.0.10 makes 3 normal HTTP requests.

Every flow record gets an "ml" object with the model name, a score and a
label. The host-context features depend on the order in which flows are
logged, which the flow manager does not guarantee, so the scanner checks
use ranges: nearly all scanner flows score at least "suspicious" and some
"anomalous"; the HTTP client is never "anomalous".

The ranges depend on the model compiled into the plugin
(plugins/ml-detect/ml_model.c): revisit them after retraining.

Pcap generated with a script (synthetic traffic).
