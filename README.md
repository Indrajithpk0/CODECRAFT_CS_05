# CODECRAFT_CS_05 — Network Packet Analyzer

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![Platform](https://img.shields.io/badge/Platform-Linux-green)
![License](https://img.shields.io/badge/License-MIT-yellow)
![Use](https://img.shields.io/badge/Use-Educational%20Only-red)

## 📌 Task Description

> Develop a packet sniffer tool that captures and analyzes network packets. Display relevant information such as source and destination IP addresses, protocols, and payload data. Ensure the ethical use of the tool for educational purposes.

---

## 🛠️ Features

- Captures live network packets using raw sockets
- Parses and displays **Ethernet frame** details (MAC addresses)
- Decodes **IPv4 packet** headers (source/destination IP, TTL, protocol)
- Supports **TCP**, **UDP**, and **ICMP** protocol parsing
- Displays **TCP flags** (SYN, ACK, FIN, RST, PSH, URG)
- Shows **payload/data** in readable hex format
- Filter packets by protocol (TCP / UDP / ICMP)
- Limit capture by packet count
- Save output to a log file
- Ethical use notice displayed on every run

---

## 📂 Project Structure

```
CODECRAFT_CS_05/
│
├── packet_sniffer.py      # Main packet sniffer script
├── requirements.txt       # Dependencies (standard library only)
├── sample_output.txt      # Sample captured output for reference
└── README.md              # Project documentation
```

---

## ⚙️ Requirements

- Python 3.8+
- Linux OS (uses `AF_PACKET` raw sockets)
- Root/sudo privileges

---

## 🚀 Installation & Usage

### 1. Clone the repository
```bash
git clone https://github.com/<your-username>/CODECRAFT_CS_05.git
cd CODECRAFT_CS_05
```

### 2. Run the sniffer (requires sudo)
```bash
sudo python3 packet_sniffer.py
```

### 3. Capture a specific number of packets
```bash
sudo python3 packet_sniffer.py -c 20
```

### 4. Filter by protocol
```bash
sudo python3 packet_sniffer.py -f TCP
sudo python3 packet_sniffer.py -f UDP
sudo python3 packet_sniffer.py -f ICMP
```

### 5. Save output to a log file
```bash
sudo python3 packet_sniffer.py -c 50 -o capture.log
```

---

## 🖥️ Sample Output

```
======================================================================
       CODECRAFT_CS_05 — Network Packet Analyzer
       For Educational Use Only | Authorized Networks Only
======================================================================
  Capture started at: 2026-02-22 20:30:00
======================================================================

[+] Ethernet Frame:
	 Destination MAC : FF:FF:FF:FF:FF:FF
	 Source MAC      : A4:C3:F0:12:34:56
	 Protocol        : 8
	 IPv4 Packet:
		 Version        : 4
		 Header Length  : 20
		 TTL            : 64
		 Protocol       : TCP
		 Source IP      : 192.168.1.10
		 Destination IP : 142.250.182.14
		 TCP Segment:
			 Source Port      : 54321
			 Destination Port : 443
			 Sequence         : 3849201034
			 Acknowledgement  : 2910384756
			 Flags → URG:0 ACK:1 PSH:1 RST:0 SYN:0 FIN:0
```

---

## ⚠️ Ethical Use Notice

This tool is developed **strictly for educational purposes**.

- ✅ Use only on networks you **own or have explicit permission** to monitor
- ✅ Use in **controlled lab environments** or virtual machines
- ❌ Do **NOT** use on public or corporate networks without authorization
- ❌ Unauthorized packet sniffing is **illegal** under the Computer Fraud and Abuse Act (CFAA) and equivalent laws worldwide

---

## 🔧 How It Works

1. A raw socket (`AF_PACKET`) is opened to capture all incoming Ethernet frames
2. Each frame is parsed to extract MAC addresses and determine the protocol
3. For IPv4 packets, the IP header is decoded to get source/destination IPs and the inner protocol
4. Based on the inner protocol (TCP/UDP/ICMP), the appropriate parser extracts port numbers, flags, and payload
5. All information is printed in a structured, readable format

---

## 📚 Concepts Demonstrated

| Concept | Description |
|---|---|
| Raw Sockets | Low-level network access using `socket.AF_PACKET` |
| Struct Unpacking | Binary data parsing with Python's `struct` module |
| Protocol Layering | Understanding OSI layers 2–4 |
| TCP Flags | Bitwise operations to extract individual flags |
| Payload Analysis | Hex representation of application-layer data |

---

## 👤 Author

**CodeCraft Internship – Task 05**
Submitted for trainer review.

---

## 📄 License

MIT License — For educational use only.
