"""
Capture on a Windows Mobile Hotspot instead of ARP-spoofing the LAN.

When this PC hosts the hotspot it *is* the devices' gateway, so every packet
crosses the hotspot adapter and no spoofing is needed. libinspector assumes the
spoofing topology, so this patches it at runtime:
  - capture on the hotspot adapter, with this PC as the gateway;
  - remote IPs map to this PC's MAC (the gateway) instead of dropping the flow;
  - DNS to the hotspot's resolver (this PC) is no longer filtered out.

INSPECTOR_HOTSPOT_IP picks the adapter (default: Windows ICS 192.168.137.1);
set it to "off" to force normal ARP-spoofing mode.
"""
import logging
import os
import time

import scapy.all as sc
import libinspector.global_state as global_state
import libinspector.networking as networking

logger = logging.getLogger(__name__)


def enable() -> bool:
    hotspot_ip = os.environ.get("INSPECTOR_HOTSPOT_IP", "192.168.137.1")
    if hotspot_ip == "off":
        return False
    iface = next((i for i in sc.conf.ifaces.values() if i.ip == hotspot_ip), None)
    if iface is None:
        return False

    orig_lookup = networking.get_mac_address_from_ip
    orig_update = networking.update_network_info

    def get_default_route():
        sc.conf.iface = iface
        return hotspot_ip, iface, hotspot_ip

    def get_mac_address_from_ip(ip_addr):
        try:
            return orig_lookup(ip_addr)
        except KeyError:
            if ip_addr == hotspot_ip or not networking.is_private_ip_addr(ip_addr):
                return iface.mac  # this PC is the gateway for everything off-link
            raise

    def update_network_info():
        orig_update()
        conn, rw_lock = global_state.db_conn_and_lock
        with rw_lock:
            conn.execute(
                "INSERT INTO devices (mac_address, ip_address, updated_ts, is_gateway) VALUES (?, ?, ?, 1) "
                "ON CONFLICT(mac_address) DO UPDATE SET ip_address=excluded.ip_address, is_gateway=1",
                (iface.mac, hotspot_ip, int(time.time())))
        with global_state.global_state_lock:
            # Sniff filter and processor drop host_ip traffic; keep DNS/DHCP to this PC.
            global_state.host_ip_addr = "0.0.0.0"

    networking.get_default_route = get_default_route
    networking.get_my_mac = lambda: iface.mac
    networking.get_mac_address_from_ip = get_mac_address_from_ip
    networking.update_network_info = update_network_info
    logger.warning(f"[hotspot_mode] Capturing on {iface.name} ({hotspot_ip}); ARP spoofing not needed.")
    return True
