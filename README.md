# pcap-report

Plain-text analysis of tcpdump/libpcap/pcapng captures. Python standard
library only (no scapy, no EPEL).

    tcpdump -i any -w capture.pcap
    pcap-report capture.pcap
    pcap-report --host 10.0.0.5 --proto tcp -v capture.pcap

Self-test with synthetic captures:

    python3 tests/make_test_pcap.py /tmp/t
    ./pcap-report -v /tmp/t/test.pcap
