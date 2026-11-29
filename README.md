# DLMS/COSEM Firmware Transfer Detection Lab

A containerized testbed for simulating DLMS/COSEM firmware transfer attacks (Class 18 `ImageTransfer`) and validating Suricata IDS detection rules across plaintext and encrypted traffic.

For protocol analysis, packet structures, and rule design rationale, see the accompanying [technical report](Detecting-DLMS-COSEM-Firmware-Attacks-with-Suricata.pdf).

## Requirements
- Docker

Optional host tools:
- Wireshark 
- Suricata (for offline replay)
- jq

## Architecture

![images/docker-setup.svg](images/docker-setup.svg)

The lab runs three services via Docker Compose, defined in `docker-compose.yaml`:

* **`dlms-meter`:** Gurux DLMS/COSEM simulator listening on TCP port `4059`.
* **`dlms-client`:** Python environment with `gurux-dlms` installed for executing benign and malicious client scripts from `attacks/`.
* **`dlms-suricata`:** Suricata IDS inspecting traffic on port `4059` using `rules/dlms.rules` and writing alerts to `logs/eve.json`.

### Running the Lab
1. Clone the repo:
```bash
git clone https://github.com/pilsnerfrajz/dlms-lab.git

cd dlms-lab
```
2. Start the containers:
```bash
docker compose up -d
```
3. Execute an attack script:
```bash
docker exec dlms-client python3 -u /attacks/fw_plain_transfer.py
```
4. Display triggered alerts:
```bash
jq -r 'select(.event_type=="alert") | "\(.alert.signature_id): \(.alert.signature)"' logs/eve.json
```
5. Reload rules in Suricata container if they are modified:
```bash
docker exec dlms-suricata suricatasc -c reload-rules
```
6. Stop the lab:
```bash
docker compose down
```

#### OPTIONAL 
- Clear Suricata `eve.json`:
```bash
> logs/eve.json
```
- PCAP save:
```bash
# 1. Start capture in the background inside Suricata container
docker exec -d dlms-suricata tcpdump -U -i eth0 port 4059 -w /pcaps/fw-plain-transfer.pcap && sleep 1

# 2. Run client script
docker exec dlms-client python3 -u /attacks/fw_plain_transfer.py

# 3. Flush and stop tcpdump cleanly
sleep 0.5 && docker exec dlms-suricata pkill -INT tcpdump
```
- Run Suricata against a PCAP and display result:
```bash
suricata -r pcaps/fw-plain-transfer.pcap -k none -l logs -S rules/dlms.rules

jq -r 'select(.event_type=="alert") | "\(.alert.signature_id): \(.alert.signature)"' logs/eve.json
```

## Suricata Rules (`rules/dlms.rules`)

* **Plaintext Stage Detection (`sid:1000001`, `sid:1000002`):** Matches cleartext `ACTION-Request` (`0xC3`) frames targeting Class 18 (`0x0012`), OBIS `0.0.44.0.0.255`, on `image_transfer_initiate` (Method `0x01`) and `image_activate` (Method `0x04`). Initiating a transfer resets the `dlms_image_verify` flowbit.
* **Verification State Tracking (`sid:1000003`, `sid:1000004`):** Silently sets the `dlms_image_verify` flowbit when `image_transfer_verify` (Method `0x03`) is observed (`sid:1000003`) and triggers an additional alert if `image_activate` occurs without prior verification (`sid:1000004`).
* **Encrypted Transfer Detection (`sid:1000005`):** Matches consecutive client-to-server `glo-action-request` (`0xCB`) frames with `APDU Length > 100` bytes across the reassembled TCP stream, rate-limited to one alert per destination every 10 seconds.
* **Stream Reassembly Test (`sid:1000099`):** Fixed-offset variant of the `initiate` signature used with `plain_split_packets.py` to demonstrate why `offset`/`depth` rules fail on segmented TCP traffic compared to relative matching.

## Scripts (`attacks/`)

Scripts are mounted at `/attacks/` inside `dlms-client`:

* **`plain_get.py`:** Benign baseline check that reads the Logical Device Name in plaintext.
* **`plain_transfer_init.py`:** Sends a standalone plaintext `image_transfer_initiate` request to test stage-isolated detection (`sid:1000001`).
* **`fw_plain_transfer.py`:** Executes a full plaintext firmware transfer lifecycle (`initiate`, `block_transfer`, `verify`, `activate`) to test `sid:1000001`–`1000004`.
* **`plain_alt_req_type.py`:** Tests plaintext rules against alternative `ACTION` request types (`ACTION-Request-With-First-Pblock`).
* **`plain_split_packets.py`:** Fragments a plaintext transfer into 3-byte TCP segments to test stream reassembly on relative rules versus fixed-offset rule `sid:1000099`.
* **`enc_benign_traffic_test.py`:** Simulates routine encrypted traffic (`GET`, `SET`, and small `ACTION` frames) to verify `sid:1000005` avoids false positives.
* **`fw_enc_transfer.py`:** Simulates a small (512-byte) encrypted firmware transfer to test `sid:1000005`.
* **`fw_enc_large_transfer.py`:** Simulates a large (10 KB) encrypted firmware transfer to test `sid:1000005` with larger block sizes.

## PCAPs (`pcaps/`)
Packet captures for the different scripts are available. The names follow the same structure as the scripts or are self-explanatory.

## License

- **Scripts and Docker environment (`attacks/`, `client/`, `docker-compose.yaml`):** Licensed under [GPL-2.0-only](LICENSE) (due to Gurux dependencies).
- **Suricata rules, PCAPs, and report (`rules/`, `pcaps/`, `*.pdf`):** Licensed under [MIT](rules/LICENSE).
