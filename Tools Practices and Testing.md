# Nmap Arguments/Flags practice.

- Attacker/Source: Kali Linux on WAN zone, 10.10.1.10 as external threat.

- Defense/Destination: LAN zone behind pfSense 192.168.200.0/24 and the machines on it, Windows 11 192.168.200.40 and Windows Server 2025 192.168.200.10.


|Argument/Flag|Command|Description|
|-|-|-|
|`-sn`|`nmap -sn 192.168.200.0/24`|This send a request on an IP range to discover live hosts.|
  
<img src="images/001.png" alt="001" width="70%">

**Finding Summary:** During a cross-zone host discovery scan (nmap -sn 192.168.200.0/24) from Kali Linux (10.10.0.10) through pfSense, Windows 11 (192.168.200.40) was reported as up while Windows Server 2025 (192.168.200.10) did not respond, despite both residing in the same LAN subnet and 192.168.200.10 responding to pings originated locally from pfSense (10.10.0.1) with 0.0% packet loss

<img src="images/003.png" alt="003" width="70%">

**Gateway / WAN Rule Differences:** Traffic from Kali traverses the pfSense WAN interface, where an explicit IPv4 ICMP Echo Request pass rule exists for 192.168.200.40, whereas no matching ICMP pass rule was configured for 192.168.200.10 during the test (causing Kali's ping -c 4 192.168.200.10 to experience 100% packet loss)

<img src="images/002.png" alt="002" width="70%">

**Local Router Origin vs. Routed Ingress:** Pinging from pfSense's Diagnostics tool (WAN source 10.10.0.1) originates directly on the firewall rather than arriving as routed WAN ingress traffic from Kali, bypassing WAN ingress filtering and confirming basic Layer 3 reachability to 192.168.200.10

**Host Firewall Posture:** Even on the same subnet, Windows Server 2025 and Windows 11 evaluate inbound discovery probes independently under host firewall rules and network profiles, so a silent response does not prove a host is powered off.

- **Analyst & GRC Takeaway:** Do not treat non-response in nmap -sn as proof that an asset is offline—especially across segmented zones or hardened servers. Pair active discovery with firewall/flow logs, asset inventory, and host-level checks, and verify that perimeter/host firewall rules match intended segmentation and monitoring policies.
