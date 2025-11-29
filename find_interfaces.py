from scapy.all import show_interfaces

print("--- Available Network Interfaces (from Scapy) ---")
print("INDEX  NAME        DESCRIPTION                               IP")
print("--------------------------------------------------------------------")

try:
    # This function prints the interfaces directly to the console in a table format.
    show_interfaces()

    print("\n--- Instructions ---")
    print("1. Look at the table printed above.")
    print("2. Find the interface you are using for internet (e.g., 'Wi-Fi', 'Ethernet').")
    print("3. Look for the 'NAME' column in the output.")
    print("4. Copy the value from the 'NAME' column for your active connection (e.g., Wi-Fi, Ethernet).")

except Exception as e:
    print(f"\nAn error occurred: {e}")
    print("This might indicate an issue with your Scapy or Npcap installation.")

print("\n>>> The script is now paused. Copy your interface name, then press Enter to close this window.")
input() # Pause until user presses Enter