# Security

Please report a vulnerability privately through GitHub's
[private vulnerability reporting](https://github.com/mxlei01/homekit-thread-debugger/security/advisories/new) rather
than in a public issue. Say which version you used and how to reproduce the problem.

The PCAP reader, mDNS wire parser, and PCAP anonymizer all parse binary input that may come from untrusted network
captures. A crash, infinite loop (such as a DNS name compression pointer cycle), out-of-bounds read, or privacy leak in
the anonymizer is worth reporting.
