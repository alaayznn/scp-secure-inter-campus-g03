# Wireshark packet evidence

These packet indexes were generated from the PCAP files in evidence/pcaps/ on the same repository revision. Open the original PCAP in Wireshark for full dissection.

| Index | Capture | What it shows | Wireshark display filter |
|---|---|---|---|
| M1_baseline_packet_index.csv | M1_baseline_wan.pcap | Clear baseline TCP/HTTP request and response | tcp.port == 80 or http |
| T7_packet_index.csv | M3_tunnel_wan.pcap | The recorded IKE and ESP packets on the WAN | esp || udp.port == 500 || udp.port == 4500 |

T7's index describes only its saved capture and interval. Other acceptance checks have log/report evidence and no separate PCAP in this folder.
