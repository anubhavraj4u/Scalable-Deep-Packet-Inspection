# Tests

- `unit_tests.cpp`: parsers (TLS SNI, HTTP Host, DNS, Ethernet/VLAN/IPv4/TCP/UDP), domain matching, five-tuple hashing, load-balancer spread, rules, queue shutdown, and a 200,000-input fuzz loop.
- `e2e_test.py`: generates traffic, runs the engine in single-threaded and multi-threaded modes, and verifies the output pcap.

Run them with `ctest --test-dir build --output-on-failure`.
