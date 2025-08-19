"""
pcap_processor.py

The following function is used to go over a given pcap and
simulate a state of the network after given network traffic.
"""
import logging

import dpkt

from network_state import NetworkState
from eth_packet_processor import process_eth_packet



def process_new_packet(net_state: NetworkState, timestamp: float, eth_packet: dpkt.ethernet.Ethernet) -> None:
    """Handle a single captured packet from the pcap stream.

    Increments traffic count and delegates processing to the Ethernet layer.

    Args:
        net_state: The global network state to update.
        timestamp: The packet capture timestamp (seconds since epoch).
        eth_packet: The parsed Ethernet frame.
    """
    net_state.traffic_count += 1
    process_eth_packet(net_state, eth_packet)


def process_pcap(file_path: str) -> NetworkState:
    """Process a pcap file and build the resulting `NetworkState`.

    Args:
        file_path: Path to the `.pcap` file on disk.

    Returns:
        The populated `NetworkState` after replaying the capture.
    """
    net_state : NetworkState = NetworkState()

    try:
        with open(file_path, 'rb') as f:
            pcap: dpkt.pcap.Reader = dpkt.pcap.Reader(f)
            for timestamp, buf in pcap:
                eth_packet: dpkt.ethernet.Ethernet = dpkt.ethernet.Ethernet(buf)
                process_new_packet(net_state, timestamp, eth_packet)
            return net_state

    except FileNotFoundError or PermissionError:
        logging.error(f"Error opening the file {file_path}: e")
        raise
    except Exception as e:
        logging.error(f"Unexpected error in pcap processing: {e}")
        raise
