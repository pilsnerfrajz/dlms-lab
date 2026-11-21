DLMS/COSEM SURICATA DETECTION PROJECT SUMMARY & PLAN

1. Detection Opportunity
In production Advanced Metering Infrastructure (AMI), routine traffic consists almost exclusively of small, periodic GET requests for meter readings. Firmware updates—handled via COSEM Image Transfer (Interface Class 18, OBIS 0.0.44.0.0.255)—occur rarely and only during scheduled maintenance windows. Combining function-code inspection with payload-volume burst detection on TCP/UDP port 4059 provides reliable coverage across both unencrypted and encrypted deployments.

2. Detection Targets (What to Match in Suricata)
Because Suricata lacks a native DLMS/COSEM application-layer parser, rules inspect raw TCP/UDP payloads on port 4059:

- Cleartext / Auth-Only Function & Object Matching (Unencrypted APDUs):
  - Match the ACTION-Request tag (0xC3) paired with Class ID 0x0012 (18) and OBIS hex 00 00 2C 00 00 FF (0.0.44.0.0.255), targeting Method 0x01 (image_transfer_initiate) or Method 0x04 (image_activate).
  - Integrity Verification Bypasses: Flag Method 0x04 (image_activate) occurring without a preceding Method 0x03 (image_verify) success response, or repeated verification failures.
- Encrypted Traffic Detection (Ciphered APDUs, tags 0xCB or 0xDB):
  - Function Code Visibility: When service-specific ciphering is used, match the outer glo-action-request tag (0xCB) to distinguish ACTION commands from routine glo-get-request polling (0xC8).
  - Payload Burst & Size Anomalies: Even when general-glo-ciphering (0xDB) hides the command type, firmware block transfers (image_block_transfer) generate sustained bursts of large, uniform packets. Use Suricata payload size checks (dsize) combined with threshold or detection_filter rules to alert on high packet counts/byte volumes from a single source IP over short intervals.
- Secondary High-Risk Targets:
  - Disconnect Control (Class 70 / 0x0046, OBIS 0.0.96.3.10.255 / hex 00 00 60 03 0A FF): Remote breaker open/close ACTION commands (Methods 0x01 and 0x02).
  - Weak Association Handshakes (AARQ, tag 0x60): Plaintext Low-Level Security (LLS) passwords or unauthenticated sessions.
  - Unauthorized Source IPs: Any ACTION (0xC3 / 0xCB) or SET (0xC1 / 0xC9) command originating outside your designated Head-End System (HES) allowlist.

3. Software and Testing Stack
- IDS Engine: Suricata (https://suricata.io/) - Custom payload and threshold rules on tcp/udp any any -> any 4059.
- Packet Analysis: Wireshark (https://www.wireshark.org/) - Built-in DLMS/COSEM dissector (supports configuring decryption keys to verify encrypted test captures).
- Simulators and Traffic Generators:
  - Gurux.DLMS.Net (https://github.com/gurux/gurux.dlms.net) - Contains Gurux.DLMS.Simulator (includes default ImageTransfer object and AES-GCM security support).
  - GXDLMSDirector (https://github.com/Gurux/GXDLMSDirector) - GUI client supporting Image Transfer file uploads and configurable Security Policies (None, Authentication, Encryption, AuthenticationEncryption).
  - Gurux.DLMS.Python (https://github.com/Gurux/Gurux.DLMS.Python) and u9n/dlms-cosem (https://github.com/u9n/dlms-cosem) - Python libraries for scripting custom ACTION commands and malformed APDUs.
  - nyctophile-1/Meter-Simulator (https://github.com/nyctophile-1/Meter-Simulator) - Lightweight C# proof-of-concept meter endpoint.

4. Documentation, Research, and Existing Rules
- Existing Suricata Rules: No major public Suricata ruleset exists specifically for DLMS/COSEM; custom byte-level and threshold rule writing is the standard approach.
- Protocol Specifications: DLMS User Association Core Specifications (https://www.dlms.com/core-specifications/) - Blue Book (COSEM Interface Classes/OBIS codes) and Green Book (xDLMS APDUs, ciphered tags, and TCP/UDP Wrapper headers).
- Threat Research and Talks:
  - PHOENi2X EU Project Blog: The Hidden Cyber Threats in Smart Meters: Inside DLMS/COSEM (https://phoeni2x.eu/2025/07/01/the-hidden-cyber-threats-in-smart-meters-inside-dlms-cosem-attacks/)
  - PHOENi2X Paper on Zenodo: Attacking the DLMS/COSEM Advanced Metering Infrastructure (https://zenodo.org/records/16994928)
  - DLMS UA Webinar: Overcoming DLMS Smart Metering Challenges (https://www.youtube.com/watch?v=3RMb-alHTHY)

5. Updated Project Plan
1. Baseline Capture (Unencrypted & Encrypted): Run Gurux.DLMS.Simulator on TCP port 4059. Connect GXDLMSDirector to capture two clean baseline PCAPs of routine GET polling: one without encryption and one with AuthenticationEncryption (AES-GCM) enabled.
2. Firmware Transfer Capture: Using GXDLMSDirector's Image Transfer feature, push a test binary to the simulator under both security modes and save the resulting PCAPs.
3. Traffic & Byte Comparison: Open all four PCAPs in Wireshark to compare:
   - Exact byte offsets for the 8-byte TCP Wrapper, ACTION-Request (0xC3), Class 0x0012, and OBIS 00 00 2C 00 00 FF in unencrypted traffic.
   - Outer cipher tags (0xCB / 0xDB), packet sizes (dsize), and packet-per-second rates during encrypted block transfers vs. baseline GET polling.
4. Write Suricata Rules:
   - Rule Set A: Exact hex/offset signatures for cleartext Class 18 ACTION requests and Disconnect Control commands.
   - Rule Set B: Function-tag (0xCB) and threshold/dsize burst rules for encrypted firmware transfer anomalies.
5. Validate & Tune: Run "suricata -r capture.pcap -S custom.rules" across all four PCAPs to verify that attack captures trigger alerts while baseline captures produce zero false positives.
