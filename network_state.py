"""
network_state.py

The following page is used to describe and manage a network state.
"""
import dpkt
import socket
import zlib
from enum import Enum
import xml.etree.ElementTree as ET
from typing import Any



class NetworkEntityType(Enum):
    WORKSTATION = 1
    DEVICE = 2


class NetworkEntity:
    """Represents a network entity (workstation or device) tracked in the network state."""
    def __init__(self, ip: bytes):
        self.ip: bytes = ip

    def generate_entity_metadata(self) -> dict[str, Any]:
        """Generate a dictionary with metadata describing this entity.

        Returns:
            A mapping with keys such as ip_address, model, firmware_version, serial_number, vendor,
            device_ip, device_mask, device_gateway, and more when available.
        """
        # TODO: We really need to use subclasses...
        metadata: dict[str, Any] = {}
        metadata["ip_address"] = socket.inet_ntop(socket.AF_INET, self.ip)
        metadata["vlan"] = 0x800 # TODO: Extract from packet
        if hasattr(self, "device_type"):
            metadata["model"] = int(self.device_type)
            metadata["firmware_version"] = str(self.device_firmware_version).replace("\'", "")[1:]
            metadata["serial_number"] = str(self.device_serial_number).replace("\'", "")[1:]
            metadata["vendor"] = str(self.device_name).replace("\'", "")[1:]
            metadata["device_ip"] = str(self.device_ip)
            metadata["device_mask"] = str(self.device_mask)
            metadata["device_gateway"] = str(self.device_gateway)
            metadata["netwprk ID"] = str(self.device_label).replace("\'", "")[1:]
            metadata["device_hardware"] = str(self.device_hardware_data)
            programs_dict_list = [] # TODO: It really should have its own class
            for program_id, zlib_data in self.programs.items():
                program_dict: dict[str, Any] = {}
                program_dict["program_id"] = program_id
                msg = zlib.decompress(bytes(zlib_data))
                xml_tree = ET.fromstring(msg.decode("utf-8"))
                program_dict["Program Version"] = xml_tree.get("ProgramVersion")
                program_dict["name"] = xml_tree.find(".//Controller/Programs/Program").get("Name")
                program_dict["size"] = len(xml_tree.find(".//Controller/Programs/Program/Routines/Routine/RLLContent/Rung/Text").text)
                programs_dict_list.append(program_dict)
            metadata["programs"] = programs_dict_list
        return metadata

class NetworkState:
    """In-memory representation of the observed network and its entities."""
    def __init__(self):
        self.network_entities: list[NetworkEntity] = []
        self.traffic_count = 0

    def is_entity_in_network(self, ip: bytes) -> bool:
        for entity in self.network_entities:
            if ip == entity.ip:
                return True
        return False

    def get_entity(self, ip: bytes) -> NetworkEntity | None:
        for entity in self.network_entities:
            if entity.ip == ip:
                return entity
        return None

    def generate_current_device_map_of_network(self) -> dict[int, dict[str, Any]]:
        """Create a snapshot mapping of all tracked entities to their metadata."""
        mapping: dict[int, dict[str, Any]] = {}
        for idx, entity in enumerate(self.network_entities):
            mapping[idx] = entity.generate_entity_metadata()
        return mapping
