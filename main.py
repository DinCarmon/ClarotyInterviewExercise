"""
main.py

The following script is used to go over a given pcap and
simulate a state of the network after given network traffic.
"""
import json
import sys
from typing import Any
from pcap_processor import process_pcap
from network_state import NetworkState

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python main.py <pcap_file_path>")
        sys.exit(1)

    pcap_file_path = sys.argv[1]
    net_state: NetworkState = process_pcap(pcap_file_path)
    device_mapping: dict[int, dict[str, Any]] = net_state.generate_current_device_map_of_network()
    with open("output.json", "w") as f:
        json.dump(device_mapping, f)