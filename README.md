# Network intrusion detection system (Tripline)

A network intrusion detection engine that decodes packet captures, reassembles TCP streams and combines Snort-compatible signatures with behavioural detection.

[Case study](https://abdelrahman-alkhatib-production.up.railway.app/project-network-ids.html) | [Article](https://abdelrahman-alkhatib-production.up.railway.app/article-network-ids.html)

![Tripline overview with 4,853 packets, 707 conversations, 13 alerts, a traffic chart and a comparison with TShark and Suricata.](docs/network-ids-1.webp)

![Alert list beside the details of a web server that returned an account file, with the matching bytes highlighted.](docs/network-ids-2.webp)

*The bytes that matched are highlighted, so the alert can be checked by eye.*

![Network map with office machines on the left, outside addresses on the right and orange lines between machines in alerts.](docs/network-ids-3.webp)

*Who talked to whom. Orange lines join machines that appear in alerts.*

## Problem statement

Signatures inspect one pattern at a time. Port scans, DNS tunnelling and command-and-control beaconing only become visible across many packets, and attackers deliberately split patterns to avoid inspection.

## Objectives

- Decode network protocols without a packet library.
- Reassemble TCP streams to defeat segmentation evasion.
- Support a practical subset of the Snort 2 rule language.
- Validate the results against established tools.

## Key features

- Reader for pcap and pcapng captures
- Decoding of Ethernet, ARP, IPv4, TCP, UDP, ICMP, DNS, HTTP and TLS server names
- TCP reassembly for out-of-order, duplicated and delayed segments
- 10 signatures with content, offset, regular expression and rate conditions
- Behavioural detection of scans, DNS tunnelling, ARP spoofing and beaconing
- Network map and a rule editor with immediate testing

## Technical architecture

1. **Capture.** A pcap or pcapng file is read packet by packet. Damaged packets are counted, not trusted.
2. **Decode.** Addresses, ports and protocols are read from the bytes.
3. **Rebuild.** TCP data is put back in order, so each conversation reads as it was sent.
4. **Rules and behaviour.** Rules look inside the data. Detectors look at how machines behave over time.
5. **Alert.** Each alert shows the exact bytes or numbers that caused it.

**Built with:** Python, TCP/IP, Snort rule language, TShark, Suricata

## Installation and usage

Python 3.12 or newer. Nothing else has to be installed.

```
# Build the sample capture and open the interface
python app.py

# Inspect your own capture
python app.py inspect FILE

# Compare with TShark and Suricata, if they are installed
python tools/cross_check.py
```

On Windows, double-click `start.bat`. The interface opens at http://127.0.0.1:8102 and is not reachable from other machines. `demo/index.html` shows recorded results without running anything.

Run the tests with `python -m unittest discover -s tests`.

## Results and testing

Agreed with TShark and Suricata in 20 of 20 validation checks, including 126 reassembled streams. 19 automated tests.

### Validation against industry tools

The engine was validated against TShark and Suricata. Packet counts, conversations, DNS lookups and reassembled streams matched, and Suricata triggered the same nine signatures.

### Reducing false positives

The first SQL injection signature also flagged a legitimate page named /union/select-committee. The rule was refined to detect the attack without the false positive, and the page remains in the capture as a regression test.

## Scope and limitations

- It inspects saved captures and does not listen to a live network.
- The rule language is a subset, listed in the source.
- Encrypted content stays unread. Only the server name is used.

## What I learned

- Stream reassembly is essential. A signature split across two packets is invisible without it.
- Independent validation finds errors that a project’s own tests can miss.
- Detection rules must be tested on legitimate traffic as thoroughly as on attacks.

## Origin

A personal project. It was not made for a client, an employer or a course. All names, addresses and data in the examples are fictional.
