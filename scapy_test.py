from scapy.all import sniff, conf
import time

def test_scapy():
    print("--- Scapy Minimal Test ---")
    print("This script will try to capture 10 packets from the default interface.")
    print("The test will run for a maximum of 30 seconds.")
    print("If it hangs and prints nothing, it means Scapy cannot capture traffic.")
    print("Press Ctrl+C to stop the script if needed.\n")

    # Display available interfaces
    print("--- Available Interfaces ---")
    conf.ifaces.show()
    print("\nWill use interface:", conf.iface)
    
    packets = []
    def packet_callback(packet):
        packets.append(packet)
        print(f"{len(packets)-1:04d} {packet.summary()}")
        if len(packets) >= 10:
            return True

    # Try to sniff with a timeout
    try:
        sniff(count=10, timeout=30, prn=packet_callback, store=False)
    except Exception as e:
        print(f"\nError during sniffing: {e}")
        return

    if len(packets) > 0:
        print("\n--- Capture Successful! ---")
        print(f"Captured {len(packets)} packets.")
    else:
        print("\n--- No packets captured in 30 seconds ---")
        print("This might indicate a permission issue or interface problem.")

    print("\nTest complete.")
    input("Press Enter to exit this window.")

if __name__ == "__main__":
    test_scapy()