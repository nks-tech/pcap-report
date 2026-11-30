# pcap-report

Plain-text analysis of tcpdump/libpcap/pcapng captures. Python standard
library only (no scapy, no EPEL).

    tcpdump -i any -w capture.pcap
    pcap-report capture.pcap
    pcap-report --host 10.0.0.5 --proto tcp -v capture.pcap

Self-test with synthetic captures:

    python3 tests/make_test_pcap.py /tmp/t
    ./pcap-report -v /tmp/t/test.pcap

## Install (RHEL / Fedora)

Download the RPM and `RPM-GPG-KEY-pcap-report` from the
[latest release](https://github.com/nks-tech/pcap-report/releases/latest), then:

    sudo rpm --import RPM-GPG-KEY-pcap-report
    rpm -K pcap-report-*.noarch.rpm
    sudo dnf install ./pcap-report-*.noarch.rpm

Signing key fingerprint:

    A562 3211 C702 54CE D1C1  E6F3 A492 EA75 B339 A7D9

Verify with `gpg --show-keys RPM-GPG-KEY-pcap-report` before importing.
