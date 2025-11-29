from scapy.all import conf, get_working_ifaces

# Print all interfaces in a way that helps identify working ones
print("Available interfaces:")
for i, iface in enumerate(get_working_ifaces()):
    print(f"{i}: {iface.name} - {iface.description}")

# Use iface name instead of index number
# Example:
# sniff(iface="Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter", ...)