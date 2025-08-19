"""
tcp_packet_processor.py

The following function is used to process a tcp packet.
"""
from network_state import NetworkState
from otex_packet_processor import is_otex_type_packet, process_otex_packet
import dpkt


def process_tcp_packet(net_state: NetworkState, eth_packet: dpkt.ethernet.Ethernet) -> None:
    """Process a single TCP segment encapsulated in an IPv4 packet.

    Validates the protocol layers, then routes OTEX traffic to the OTEX handler.

    Args:
        net_state: The global network state to update.
        eth_packet: The parsed Ethernet frame containing an IP/TCP packet.
    """
    if not isinstance(eth_packet.data, dpkt.ip.IP):
        raise TypeError(f"eth_packet must hold an ip packet as its data")
    ip_packet = eth_packet.data

    if not isinstance(ip_packet.data, dpkt.tcp.TCP):
        raise TypeError(f"ip_packet must hold a tcp packet as its data")
    tcp_packet = ip_packet.data

    if is_otex_type_packet(eth_packet):
        process_otex_packet(net_state, eth_packet)
    else:
        # TODO: Handle other types of tcp packets
        raise NotImplementedError(
            f"Processing of packets which are not otex packets has not been implemented."
            f"The tcp packet: {tcp_packet}")