from scapy.all import get_if_list, get_if_addr

print("\nAvailable interfaces:\n")
for iface in get_if_list():
    try:
        ip = get_if_addr(iface)
    except Exception:
        ip = "N/A"
    print(f"  Name: {iface}")
    print(f"  IP  : {ip}")
    print("-" * 50)