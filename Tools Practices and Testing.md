# Nmap Arguments/Flags practice.

- Attacker/Source: Kali Linux on WAN zone, 10.10.1.10 as external threat.

- Defense/Destination: LAN zone behind pfSense 192.168.200.0/24 and the machines on it, Windows 11 192.168.200.40 and Windows Server 2025 192.168.200.10.


|Argument/Flag|Command|Description|
|-|-|-|
|-sn|nmap -sn 192.168.200.0/24|This send a request on an IP range to discover live hosts.|

<img src="images/001.png" alt="001" width="70%">

<img src="images/002.png" alt="002" width="70%">

<img src="images/003.png" alt="003" width="70%">
