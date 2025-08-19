"""
eth_packet_processor.py

The following function is used to process an eth packet.
"""
import dpkt
from ip_packet_processor import process_ip_packet
from network_state import NetworkState, NetworkEntity


def process_eth_packet(net_state: NetworkState, eth_packet: dpkt.ethernet.Ethernet) -> None:
    """Process a single Ethernet frame at the Ethernet layer.

    If the frame contains an IPv4 payload, delegates processing to the IP layer.

    Args:
        net_state: The global network state to update.
        eth_packet: The parsed Ethernet frame.
    """
    if eth_packet.type == dpkt.ethernet.ETH_TYPE_IP:
        process_ip_packet(net_state, eth_packet)
    else:
        # TODO: Handle other types of eth packets
        raise NotImplementedError(
            f"Processing of packets which are not ip packets has not been implemented."
            f"The etherent packet: {eth_packet}")