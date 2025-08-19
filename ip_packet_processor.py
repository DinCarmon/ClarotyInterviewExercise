"""
ip_packet_processor.py

The following function is used to process an ip packet.
"""
import dpkt
from tcp_packet_processor import process_tcp_packet
from network_state import NetworkState, NetworkEntity

def process_ip_packet(net_state: NetworkState, eth_packet: dpkt.ethernet.Ethernet) -> None:
    """Process a single IPv4 packet encapsulated in an Ethernet frame.

    Ensures the Ethernet payload is IPv4, registers the source entity if needed,
    and delegates TCP packets to the TCP layer.

    Args:
        net_state: The global network state to update.
        eth_packet: The parsed Ethernet frame containing an IP packet.
    """
    if not isinstance(eth_packet.data, dpkt.ip.IP):
        raise TypeError(f"eth_packet must hold an ip packet as its data")

    ip_packet = eth_packet.data

    if not net_state.is_entity_in_network(ip_packet.src):
        net_state.network_entities.append(NetworkEntity(ip_packet.src))

    if ip_packet.p == dpkt.ip.IP_PROTO_TCP:
        source_entity = net_state.get_entity(ip_packet.src)
        if source_entity is None:
            raise RuntimeError(f"Expecting entity to be in the network")
        source_entity.ip = ip_packet.src

        process_tcp_packet(net_state, eth_packet)
    else:
        # TODO: Handle other types of ip packets
        raise NotImplementedError(
            f"Processing of packets which are not tcp packets has not been implemented."
            f"The ip packet: {ip_packet}")

