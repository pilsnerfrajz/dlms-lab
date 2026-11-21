# DLMS/COSEM SURICATA DETECTION PROJECT PLAN

## Detection Opportunity
In production Advanced Metering Infrastructure (AMI), routine traffic consists almost exclusively of small, periodic `GET` requests for meter readings. Firmware updates—handled via COSEM Image Transfer (Interface Class `18`, OBIS `0.0.44.0.0.255`)—occur rarely and only during scheduled maintenance windows. Combining function-code inspection with payload-volume burst detection on TCP/UDP port `4059` covers both unencrypted and encrypted deployments.

## Detection Targets (Suricata Rules on Port 4059)
- Cleartext / Auth-Only APDUs:
  - Image Transfer (Class `18` / `0x0012`, OBIS `0.0.44.0.0.255` / hex `00 00 2C 00 00 FF`): Match `ACTION-Request` (`0xC3`) for Method `0x01` (`image_transfer_initiate`) or Method `0x04` (`image_activate`), plus Method `0x04` occurring without a preceding Method `0x03` (`image_verify`) success response.
  - Disconnect Control (Class `70` / `0x0046`, OBIS `0.0.96.3.10.255` / hex `00 00 60 03 0A FF`): Remote breaker open/close `ACTION` commands (Methods `0x01` and `0x02`).
  - Weak Handshakes & Unauthorized Sources: Plaintext Low-Level Security (LLS) passwords in `AARQ` (`0x60`) frames, or any `SET`/`ACTION` command originating outside the Head-End System (HES) allowlist.
- Encrypted APDUs (AES-GCM, tags `0xCB` or `0xDB`):
  - Function Tag Inspection: Match outer `glo-action-request` (`0xCB`) tags to separate `ACTION` commands from routine `glo-get-request` (`0xC8`) polling.
  - Payload Burst & Size Anomalies: Use `dsize` paired with `threshold`/`detection_filter` rules to flag sustained bursts of large, uniform packets (`image_block_transfer`) from a single source IP.

## Docker Lab Architecture & Tools per Container
Run an isolated three-service Docker Compose setup (plus Wireshark on the host):

- Container 1: `meter` (Virtual Smart Meter)
  - Base Image: `mcr.microsoft.com/dotnet/sdk:9.0`
  - Tool to Run: `Gurux.DLMS.Simulator.Net` (built from https://github.com/gurux/gurux.dlms.net)
  - Role: Listens on TCP/UDP port `4059` (`-p 4059 -x simulator_template.xml`) serving COSEM objects including Class `18` `ImageTransfer`, with configurable security (`None`, `LLS`, `HLS`, `AES-GCM`).

- Container 2: `client` (Baseline & Attack Traffic Generator)
  - Base Image: `python:3.12-slim`
  - Tools to Run: Custom Python scripts using `gurux-dlms` (`pip install gurux-dlms`) or `dlms-cosem` (`pip install dlms-cosem`)
  - Role: Connects to `meter:4059` to generate automated `GET` polling baselines and execute Class `18` firmware-transfer `ACTION` sequences (both valid updates and verification-bypass attacks).

- Container 3: `suricata` (IDS Sensor & Packet Capture)
  - Base Image: `jasonish/suricata:latest` (configured with `network_mode: "service:meter"` and `NET_ADMIN` / `NET_RAW` capabilities)
  - Tools to Run:
    - `suricata -i eth0 -S /var/lib/suricata/rules/custom.rules` (live detection, outputting alerts to `/var/log/suricata/eve.json`)
    - `suricata -r /pcaps/capture.pcap -S /var/lib/suricata/rules/custom.rules` (offline PCAP rule validation)
    - `tcpdump -i eth0 port 4059 -w /pcaps/capture.pcap` (or Suricata `pcap-log` output to save baseline and attack captures)

- Host Machine (Offline Protocol Inspection)
  - Tools to Run:
    - Wireshark (https://www.wireshark.org/) with its built-in DLMS/COSEM dissector (configure encryption keys in protocol preferences to verify AES-GCM captures).
    - `GXDLMSDirector` (https://github.com/Gurux/GXDLMSDirector) (optional Windows GUI client if exposing port `4059` to the host for manual ad-hoc testing).

## Reference Documentation & Research
- Protocol Specs: DLMS UA Core Specifications (https://www.dlms.com/core-specifications/) - Blue Book (COSEM Interface Classes/OBIS codes) and Green Book (xDLMS APDUs, cipher tags, and TCP/UDP Wrapper headers).
- Threat Research & Incident Reports:
  - CERT Polska Incident Report (29 December 2025): Energy Sector Incident Report (https://cert.pl/en/posts/2026/01/incident-report-energy-sector-2025/)
  - PHOENi2X EU Project Blog: The Hidden Cyber Threats in Smart Meters: Inside DLMS/COSEM (https://phoeni2x.eu/2025/07/01/the-hidden-cyber-threats-in-smart-meters-inside-dlms-cosem-attacks/)
  - PHOENi2X Paper on Zenodo: Attacking the DLMS/COSEM Advanced Metering Infrastructure (https://zenodo.org/records/16994928)
  - DLMS UA Webinar: Overcoming DLMS Smart Metering Challenges (https://www.youtube.com/watch?v=3RMb-alHTHY)

## Step-by-Step Execution Plan
1. Containerize Lab: Build `docker-compose.yml` with `meter`, `client`, and `suricata` services on an isolated Docker bridge network to eliminate host OS background noise.
2. Capture Baselines: Run Python `GET` polling scripts in the `client` container (cleartext and AES-GCM modes) while recording baseline PCAPs in the `suricata` container.
3. Simulate Firmware Attacks: Trigger Class `18` Image Transfer sequences (normal updates and verification-bypass attempts) from the `client` container in both security modes; save attack PCAPs.
4. Analyze & Write Rules: Open the PCAPs in Wireshark on the host to map cleartext hex offsets (Wrapper + `0xC3` + Class `0x0012` + OBIS) and measure encrypted block-transfer packet sizes/rates; write Suricata rules for both.
5. Validate & Publish: Replay PCAPs in the `suricata` container to verify zero false positives on baselines, optionally scale `meter` replicas to test multi-device bursts, and publish the repo (`/simulator`, `/attacks`, `/rules`, `/pcaps`, and `README`).

## Real-World Precedent (Polish Energy Sector Attack, Dec 2025)
Detecting unauthorized firmware uploads is directly grounded in real-world OT threat activity. During the coordinated 29 December 2025 cyberattacks against at least 30 wind and solar farms in Poland (documented by CERT Polska), threat actors abused default credentials on Hitachi RTU560 controllers to upload corrupted ELF firmware (patched with `0xFF` bytes at the entry point). This forced the controllers into an infinite reboot loop and severed Distribution System Operator (DSO) monitoring and control (MITRE ATT&CK for ICS `T0857` / `T0892`). While that incident used the RTUs' web management interface rather than DLMS/COSEM, it demonstrates that adversaries actively weaponize malicious firmware updates to brick distributed grid equipment—making Class `18` Image Transfer monitoring a high-value detection for AMI environments.
