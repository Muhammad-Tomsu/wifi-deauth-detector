import sys
import time
import argparse
from collections import defaultdict
from scapy.all import sniff, Dot11, Dot11Deauth, Dot11Beacon, Dot11Elt

# Detection thresholds
DEAUTH_THRESHOLD = 10      # Max deauth frames before raising alert
TIME_WINDOW_SECONDS = 5    # Sliding window duration

deauth_history = defaultdict(list)
known_aps = {}  # Maps SSID -> set of known BSSIDs (MAC addresses)


def log_alert(alert_type: str, details: str) -> None:
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] [ALERT - {alert_type}] {details}")


def inspect_packet(pkt) -> None:
    if not pkt.haslayer(Dot11):
        return

    now = time.time()

    # 1. Detect 802.11 Deauthentication Floods (Subtype 12)
    if pkt.haslayer(Dot11Deauth):
        src_mac = pkt[Dot11].addr2 or "Unknown"
        dst_mac = pkt[Dot11].addr1 or "Broadcast"
        bssid = pkt[Dot11].addr3 or "Unknown"
        reason = getattr(pkt[Dot11Deauth], "reason", "N/A")

        key = (src_mac, bssid)
        deauth_history[key].append(now)

        # Prune timestamps outside the sliding window
        deauth_history[key] = [
            t for t in deauth_history[key] if (now - t) <= TIME_WINDOW_SECONDS
        ]

        if len(deauth_history[key]) >= DEAUTH_THRESHOLD:
            log_alert(
                "DEAUTH_FLOOD",
                f"High-velocity deauth frames ({len(deauth_history[key])} in {TIME_WINDOW_SECONDS}s) | "
                f"Source: {src_mac} -> Target: {dst_mac} | BSSID: {bssid} | Reason: {reason}"
            )
            deauth_history[key].clear()

    # 2. Detect Potential Evil Twin Access Points (Duplicate SSID with new BSSID)
    elif pkt.haslayer(Dot11Beacon):
        bssid = pkt[Dot11].addr2
        ssid_elt = pkt.getlayer(Dot11Elt, ID=0)
        if ssid_elt and ssid_elt.info:
            try:
                ssid = ssid_elt.info.decode("utf-8", errors="ignore").strip()
            except Exception:
                ssid = ""

            if ssid and bssid:
                if ssid not in known_aps:
                    known_aps[ssid] = {bssid}
                elif bssid not in known_aps[ssid]:
                    known_aps[ssid].add(bssid)
                    log_alert(
                        "EVIL_TWIN_CANDIDATE",
                        f"SSID '{ssid}' broadcast from new BSSID {bssid} "
                        f"(Previously seen BSSIDs: {', '.join(sorted(known_aps[ssid] - {bssid}))})"
                    )


def run_simulation() -> None:
    print("[*] Running synthetic 802.11 attack simulation...")
    # Simulate legitimate AP beacon
    legit_beacon = (
        Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2="aa:bb:cc:11:22:33", addr3="aa:bb:cc:11:22:33")
        / Dot11Beacon(cap="ESS")
        / Dot11Elt(ID="SSID", info="Campus_Secure_WLAN")
    )
    inspect_packet(legit_beacon)
    print("[+] Registered baseline AP: Campus_Secure_WLAN (aa:bb:cc:11:22:33)")

    # Simulate rogue Evil Twin beacon with same SSID but spoofed BSSID
    rogue_beacon = (
        Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2="de:ad:be:ef:00:99", addr3="de:ad:be:ef:00:99")
        / Dot11Beacon(cap="ESS")
        / Dot11Elt(ID="SSID", info="Campus_Secure_WLAN")
    )
    inspect_packet(rogue_beacon)

    # Simulate rapid deauthentication flood
    deauth_pkt = (
        Dot11(type=0, subtype=12, addr1="ff:ff:ff:ff:ff:ff", addr2="aa:bb:cc:11:22:33", addr3="aa:bb:cc:11:22:33")
        / Dot11Deauth(reason=7)
    )
    for _ in range(DEAUTH_THRESHOLD):
        inspect_packet(deauth_pkt)
    print("[*] Simulation complete.")


def main():
    parser = argparse.ArgumentParser(description="802.11 Deauthentication & Evil Twin IDS")
    parser.add_argument("-i", "--interface", help="Wireless interface in monitor mode (e.g., wlan0mon)")
    parser.add_argument("--simulate", action="store_true", help="Run synthetic 802.11 frame simulation")
    args = parser.parse_args()

    if args.simulate:
        run_simulation()
        return

    if not args.interface:
        print("Error: Specify a monitor-mode interface with -i (e.g., sudo python3 detector.py -i wlan0mon) or use --simulate")
        sys.exit(1)

    print(f"[*] Monitoring 802.11 management frames on {args.interface} (Ctrl+C to stop)...")
    sniff(iface=args.interface, prn=inspect_packet, store=False)


if __name__ == "__main__":
    main()
