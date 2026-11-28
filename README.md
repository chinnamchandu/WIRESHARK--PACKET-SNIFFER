# WIRESHARK--PACKET-SNIFFER
A network packet sniffing project using Wireshark to capture and analyze live traffic, inspect protocols, and identify suspicious activity.
Status: Training / educational project. No malicious activity confirmed. The capture is a short baseline of ordinary host activity.
Overview
Wireshark is a widely used network protocol analyzer that lets analysts capture and inspect traffic across hundreds of protocols. This project applies it to a 149-packet, 15.8-second capture (0 packets dropped) and documents a complete first-pass investigation: capture, filtering, protocol inspection, conversation analysis, indicator tracking and cautious classification.
Objectives
• Capture authorized local network traffic and inspect it in Wireshark
• Analyze DNS queries and responses, TCP connection setup, ports and flags
• Review TLS handshake metadata (SNI, version) and check for HTTP requests
• Identify communicating endpoints and conversations
• Record only findings supported by packet evidence, and state limitations plainly
Environment and Tools
Item
Detail
Operating system
Windows desktop
Capture interface
Wi-Fi (Npcap device)
Analysis tool
Wireshark 4.6.9
Capture file
wireshark_Wi-FiBWHPW3.pcapng
Reputation checks
AbuseIPDB and VirusTotal (public indicators only)
Methodology
1.  Select the Wi-Fi interface in Wireshark and start the capture
2.  Let normal host activity run, then stop and save as a .pcapng file
3.  Apply display filters for DNS, TCP, TLS and HTTP and inspect packet details and bytes
4.  Open Statistics → Conversations to review endpoints, counts and timing
5.  Record exact values, check public indicators only, and document limitations
Display Filters Used
Filter
Purpose
Packets
dns
All DNS packets
8 (5.4%)
dns.flags.response == 0
DNS queries only
4 (2.7%)
udp.port==53
DNS by transport port
8 (5.4%)
tcp
All TCP packets
90 (60.4%)
tcp.flags.syn == 1 && tcp.flags.ack == 0
Initial connection attempts
2 (1.3%)
tls
All TLS packets
35 (23.5%)
tls.handshake.extensions_server_name
Client Hellos with a visible SNI
2 (1.3%)
tcp.flags.reset == 1
TCP resets
1 (0.7%)
http.request
HTTP requests
None
Key Findings
DNS
Two names were resolved, easylist-downloads.adblockplus.org and storeedgefd.dsx.mp.microsoft.com, each with an A and an AAAA query. All four answers arrived in about 5 ms with status No error, through CDN CNAME chains (edgesuite.net, akadns.net, edgekey.net, akamaiedge.net). No failed lookups and no unusual query volume.
TCP and TLS
Each name was followed within milliseconds by an HTTPS connection to port 443. The TLS SNI matched the name just resolved: TLS 1.3 for the Adblock Plus server and TLS 1.2 for the Microsoft Store edge server.
HTTP
No http.request packets were observed, which is consistent with HTTPS. Payloads were not decrypted, and no claim is made about their content.
Conversations
Statistics → Conversations showed 7 IPv4 conversations: 2 local broadcast and 5 public remote hosts.
Verdict
No malicious activity confirmed. The evidence shows normal DNS → TCP → TLS behavior, with no failed lookups, scans, unexpected ports, cleartext credentials or HTTP requests.
Open Leads
Five low-priority leads remain open, each with an innocent explanation at least as likely:
ID
Observation
Likely benign explanation
L1
3 outbound packets (570 bytes) to one cloud host, no reply captured
Telemetry or sync traffic, or an uncaptured reply
L2
One inbound 93-byte TLS 1.2 packet at the end, no handshake seen
Long-lived session opened before capture
L3
Three parallel TLS 1.2 flows with identical bursts about 9.85 s apart
Browser or web-app keep-alive
L4
One client-sent RST/ACK to the Microsoft Store server
Application closed or aborted the connection
L5
11 one-way broadcasts and one 869-byte broadcast on the LAN
Normal LAN discovery traffic
Indicator Discipline
• Domains, IPs, SNI values and ports are treated as candidate indicators until corroborated by multiple independent signals
• Reputation lookups are for public addresses only; private addresses (RFC 1918) cannot be assessed by public services
• Zero reputation detections are not proof of safety
• Escalate only after correlating with DHCP/ARP records, firewall logs and endpoint (EDR) data
Follow-up Filters
Filters for closing the open leads:
Filter
Use
ip.addr == <host>
Lead L1 and L2: transport, ports and direction
tcp.port == <port1> || tcp.port == <port2>
Lead L3: the parallel flows, then Statistics → I/O Graphs
tls.alert_message
TLS alerts that could explain the reset
tcp.analysis.retransmission
Packet loss or congestion
tcp.analysis.keep_alive
Confirm keep-alive-like segments
dns.flags.rcode != 0
Any failed DNS lookups
eth.dst == ff:ff:ff:ff:ff:ff
Broadcast traffic (Lead L5)
Limitations
• The capture is only about 15.8 seconds long, so it cannot establish baselines or periodicity
• TLS encryption limits visibility; SNI is unavailable for sessions that began before the capture
• Public address ownership was not verified
• No endpoint, firewall or EDR logs were reviewed, so processes are not attributed
• The absence of HTTP requests here does not prove HTTP is absent elsewhere
Recommendations
1.  Preserve the capture and record its SHA-256 hash
2.  Complete the indicator register from the pcapng for any truncated values
3.  Close the leads with the follow-up filters and a longer 5–10 minute capture
4.  Validate public indicators with WHOIS and reputation checks, logging date, source and result
5.  Correlate ports with processes using netstat -ano or Resource Monitor
6.  Practice on a legally shareable malicious training capture, clearly labeled
Privacy Note
Before publishing captures or screenshots, remove or mask private IP addresses, hostnames and your full IPv6 address. This repository intentionally omits the raw capture file.
