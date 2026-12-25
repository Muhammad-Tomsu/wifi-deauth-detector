# 802.11 Wi-Fi Deauthentication & Evil Twin Detector

A lightweight Python wireless intrusion detection system (WIDS) built with `scapy` to detect Layer-2 Denial-of-Service (Deauthentication floods) and Rogue Access Point (Evil Twin) attacks on IEEE 802.11 networks.

## Threat Model & Detection Logic
1. **Deauthentication Flood Detection:** Tracks IEEE 802.11 management frames (`subtype 12`) using a per-BSSID sliding time window (`DEAUTH_THRESHOLD` over `TIME_WINDOW_SECONDS`) to flag automated client disconnection attacks.
2. **Evil Twin / Rogue AP Profiling:** Builds a baseline mapping of legitimate SSIDs to their BSSID (MAC) identifiers from beacon frames (`subtype 8`) and alerts when an existing SSID appears from an unrecognized BSSID.
3. **Offline Simulation Mode:** Includes a built-in synthetic frame generator (`--simulate`) to validate detection rules without requiring a monitor-mode wireless NIC.

## Quick Start
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Test detection engine using built-in synthetic 802.11 frames
python3 detector.py --simulate

# Run live capture on a monitor-mode interface (requires root)
sudo ./venv/bin/python3 detector.py -i wlan0mon

```
