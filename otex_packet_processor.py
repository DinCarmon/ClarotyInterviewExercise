"""
OTEX protocol packet processing utilities.

This module provides tools to:
- Detect whether a TCP payload carries an OTEX protocol message
- Parse OTEX packets into a structured `OtexPacket` object with rich, typed fields
- Update a `NetworkState` instance with information extracted from device/client OTEX messages

Only OTEX protocol version 1 is supported.
"""
from os import putenv

from network_state import NetworkState
import dpkt
import socket
import copy
import logging
from typing import Any, List, Optional, Tuple

OTEX_PACKET_PREFIX: bytes = b'OTEX'
OTEX_PACKET_MIN_SIZE: int = 36
OTEX_VERSION_OFFSET: int = len(OTEX_PACKET_PREFIX)
OTEX_VERSION_FIELD_LENGTH: int = 2
OTEX_MESSAGE_TYPE_OFFSET: int = OTEX_VERSION_OFFSET + OTEX_VERSION_FIELD_LENGTH
OTEX_MESSAGE_TYPE_FIELD_LENGTH: int = 1
MESSAGE_TYPE_COMMAND_FROM_CLIENT: int = 0
MESSAGE_TYPE_METADATA_RESPONSE: int = 1
MESSAGE_TYPE_OPERATION_RESULT: int = 3
VALID_OTEX_MESSAGE_TYPE_FROM_DEVICE: List[int] = [MESSAGE_TYPE_METADATA_RESPONSE,
                                       MESSAGE_TYPE_OPERATION_RESULT]  # TODO: Perhaps there are more valid types
VALID_OTEX_MESSAGE_TYPE_FROM_CLIENT: List[int] = [MESSAGE_TYPE_COMMAND_FROM_CLIENT]  # TODO: Perhaps there are more valid types
OTEX_UNKNOWN1_OFFSET: int = OTEX_MESSAGE_TYPE_OFFSET + OTEX_MESSAGE_TYPE_FIELD_LENGTH
OTEX_UNKNOWN1_LENGTH: int = 4
OTEX_UNKNOWN1_VALID_VALUES: List[bytes] = [b'\x08\x00\x40\x01']  # TODO: What is that field?
OTEX_SESSION_ID_OFFSET: int = OTEX_UNKNOWN1_OFFSET + OTEX_UNKNOWN1_LENGTH
OTEX_SESSION_ID_LENGTH: int = 4
OTEX_CHUNK_OFFSET: int = OTEX_SESSION_ID_OFFSET + OTEX_SESSION_ID_LENGTH
OTEX_CHUNK_LENGTH: int = 1
OTEX_DEVICE_TYPE_OFFSET: int = OTEX_CHUNK_OFFSET + OTEX_CHUNK_LENGTH
OTEX_DEVICE_TYPE_LENGTH: int = 3
OTEX_UNKNOWN2_OFFSET: int = OTEX_DEVICE_TYPE_OFFSET + OTEX_DEVICE_TYPE_LENGTH
OTEX_UNKNOWN2_LENGTH: int = 9
OTEX_UNKNOWN2_VALID_VALUES: List[bytes] = [b'\x08\x00\x00\x05T\x00\x00\x00\x95']  # TODO: What is that field?
OTEX_MESSAGE_LENGTH_FIELD_OFFSET: int = OTEX_UNKNOWN2_OFFSET + OTEX_UNKNOWN2_LENGTH
OTEX_MESSAGE_LENGTH_FIELD_LENGTH: int = 4
OTEX_MESSAGE_SUBTYPE_OFFSET: int = OTEX_MESSAGE_LENGTH_FIELD_OFFSET + OTEX_MESSAGE_LENGTH_FIELD_LENGTH
OTEX_MESSAGE_SUBTYPE_LENGTH: int = 1

# Sub types options
COMMAND_GET_STATUS: int = 0
COMMAND_GET_DEVICE_IDENTITY: int = 2
COMMAND_GET_IP_AND_LABEL: int = 3
COMMAND_GET_HARDWARE_METADATA: int = 4
COMMAND_CONNECT_USER_AND_PASSWORD_HASH: int = 6
COMMAND_CHANGE_IP_ADDRESS: int = 7
COMMAND_IP_RESET: int = 8
COMMAND_CREATE_NEW_SESSION: int = 9
COMMAND_GET_RUNNING_PROGRAMS: int = 16
COMMAND_ASK_FOR_PROGRAM_ZLIB: int = 17
VALID_SUBTYPES_FOR_COMMAND_OPERATION: List[int] = [COMMAND_GET_STATUS, COMMAND_GET_DEVICE_IDENTITY, COMMAND_GET_IP_AND_LABEL,
                                        COMMAND_GET_HARDWARE_METADATA,
                                        COMMAND_CONNECT_USER_AND_PASSWORD_HASH, COMMAND_CHANGE_IP_ADDRESS,
                                        COMMAND_IP_RESET,
                                        COMMAND_CREATE_NEW_SESSION, COMMAND_GET_RUNNING_PROGRAMS,
                                        COMMAND_ASK_FOR_PROGRAM_ZLIB]

OPERATION_RESULT_SUCCESS: int = 0
OPERATION_RESULT_FAILURE: int = 5
VALID_SUBTYPES_FOR_OPERATION_RESPONSE: List[int] = [OPERATION_RESULT_SUCCESS, OPERATION_RESULT_FAILURE]

DEVICE_METADATA_STATUS_NOTIFICATION: int = 128
DEVICE_METADATA_IDENTITY_RESPONSE: int = 130
DEVICE_METADATA_IP_AND_LABEL_RESPONSE: int = 131
DEVICE_METADATA_HARDWARE_METADATA_RESPONSE: int = 132
DEVICE_METADATA_NEW_SESSION: int = 134
DEVICE_METADATA_RUNNING_PROGRAMS: int = 135
DEVICE_METADATA_RESPONSE_ZLIB_DATA: int = 136
VALID_METADATA_SUBTYPES: List[int] = [DEVICE_METADATA_STATUS_NOTIFICATION, DEVICE_METADATA_IDENTITY_RESPONSE,
                           DEVICE_METADATA_IP_AND_LABEL_RESPONSE,
                           DEVICE_METADATA_HARDWARE_METADATA_RESPONSE, DEVICE_METADATA_NEW_SESSION,
                           DEVICE_METADATA_RUNNING_PROGRAMS,
                           DEVICE_METADATA_RESPONSE_ZLIB_DATA]

OTEX_MESSAGE_LENGTH_FIELD2_OFFSET: int = OTEX_MESSAGE_SUBTYPE_OFFSET + OTEX_MESSAGE_SUBTYPE_LENGTH
OTEX_MESSAGE_LENGTH_FIELD2_LENGTH: int = 2

OTEX_AUXILLARY_DATA_OFFSET: int = OTEX_MESSAGE_LENGTH_FIELD2_OFFSET + OTEX_MESSAGE_LENGTH_FIELD2_LENGTH
OTEX_NEW_SESSION_ID_OFFSET: int = OTEX_AUXILLARY_DATA_OFFSET
OTEX_NEW_SESSION_ID_LENGTH: int = OTEX_SESSION_ID_LENGTH

OTEX_SUFFIX_LENGTH: int = 4  # TODO: I think it is a checksum. I am not sure


def is_otex_type_packet(eth_packet: dpkt.ethernet.Ethernet) -> bool:
    """Return whether the given Ethernet frame contains an OTEX protocol packet.

    This checks for IPv4/TCP encapsulation and verifies that the TCP payload starts
    with the OTEX magic prefix.

    Args:
        eth_packet: A parsed `dpkt.ethernet.Ethernet` frame.

    Returns:
        True if the packet contains a TCP payload that starts with the OTEX prefix, otherwise False.
    """
    if not isinstance(eth_packet.data, dpkt.ip.IP):
        return False
    ip_packet = eth_packet.data
    if not isinstance(ip_packet.data, dpkt.tcp.TCP):
        return False
    tcp_packet = ip_packet.data
    data = tcp_packet.data
    return data.startswith(OTEX_PACKET_PREFIX)


class OtexPacket:
    """Parser and typed container for a single OTEX packet.

    Upon initialization, the object parses the provided Ethernet frame and extracts
    OTEX fields into typed attributes. If the packet does not conform to expected
    structure, `is_valid_otex_packet` is set to False and parsing stops early.

    Only OTEX protocol version 1 is supported.
    """
    def __init__(self, eth_packet: dpkt.ethernet.Ethernet):
        self.is_valid_otex_packet: bool = True

        self.src_mac: bytes = eth_packet.src
        self.dst_mac: bytes = eth_packet.dst

        ip_packet = eth_packet.data
        self.src_ip: bytes = ip_packet.src
        self.dst_ip: bytes = ip_packet.dst

        tcp_packet = ip_packet.data
        self.src_port: int = tcp_packet.dport
        self.dst_port: int = tcp_packet.dport

        data = tcp_packet.data
        if len(data) < OTEX_PACKET_MIN_SIZE:
            self.is_valid_otex_packet = False
            return

        self.otex_version: int = int.from_bytes(data[OTEX_VERSION_OFFSET: OTEX_VERSION_OFFSET + OTEX_VERSION_FIELD_LENGTH],
                                           byteorder='little')

        self.message_type: Optional[int] = None
        self.is_device_message: Optional[bool] = None
        self.session_id: Optional[bytes] = None
        self.chunk_counter: Optional[int] = None
        self.device_type: Optional[int] = None
        self.message_subtype: Optional[int] = None
        self.new_session_id: Optional[bytes] = None
        self.device_status: Optional[str] = None
        self.requested_new_device_ip: Optional[str] = None
        self.requested_new_mask: Optional[str] = None
        self.requested_new_gateway: Optional[str] = None
        self.requested_new_device_label: Optional[bytes] = None
        self.username: Optional[bytes] = None
        self.password_hash: Optional[bytes] = None
        self.requested_program_id: Optional[int] = None
        self.requested_program_zlib_offset: Optional[int] = None
        self.requested_program_zlib_length: Optional[int] = None
        self.device_name: Optional[str] = None
        self.device_serial_number: Optional[str] = None
        self.device_firmware_version: Optional[str] = None
        self.device_ip: Optional[str] = None
        self.device_mask: Optional[str] = None
        self.device_gateway: Optional[str] = None
        self.device_label: Optional[bytes] = None
        self.num_of_programs: Optional[int] = None
        self.programs_metadata: List[Tuple[int, int]] = []  # Tuples: (program_id, size)
        self.device_hardware_data: List[str] = []
        self.error_code: Optional[int] = None
        self.zlib_data: Optional[bytes] = None
        if self.otex_version == 1:
            self.message_type = int.from_bytes(
                data[OTEX_MESSAGE_TYPE_OFFSET: OTEX_MESSAGE_TYPE_OFFSET + OTEX_MESSAGE_TYPE_FIELD_LENGTH],
                byteorder='little')
            if self.message_type in VALID_OTEX_MESSAGE_TYPE_FROM_DEVICE:
                self.is_device_message = True
            elif self.message_type in VALID_OTEX_MESSAGE_TYPE_FROM_CLIENT:
                self.is_device_message = False
            else:
                self.is_valid_otex_packet = False
                return

            if data[
               OTEX_UNKNOWN1_OFFSET: OTEX_UNKNOWN1_OFFSET + OTEX_UNKNOWN1_LENGTH] not in OTEX_UNKNOWN1_VALID_VALUES:
                self.is_valid_otex_packet = False
                return

            self.session_id = data[OTEX_SESSION_ID_OFFSET: OTEX_SESSION_ID_OFFSET + OTEX_SESSION_ID_LENGTH]

            if self.is_device_message:
                self.chunk_counter = int.from_bytes(data[OTEX_CHUNK_OFFSET: OTEX_CHUNK_OFFSET + OTEX_CHUNK_LENGTH])
                self.device_type = int.from_bytes(
                    data[OTEX_DEVICE_TYPE_OFFSET: OTEX_DEVICE_TYPE_OFFSET + OTEX_DEVICE_TYPE_LENGTH],
                    byteorder='little')
            elif int.from_bytes(data[OTEX_DEVICE_TYPE_OFFSET: OTEX_DEVICE_TYPE_OFFSET + OTEX_DEVICE_TYPE_LENGTH],
                                byteorder='little') != 0 or \
                    int.from_bytes(data[OTEX_CHUNK_OFFSET: OTEX_CHUNK_OFFSET + OTEX_CHUNK_LENGTH],
                                   byteorder='little') != 0:
                self.is_valid_otex_packet = False
                return

            if data[
               OTEX_UNKNOWN2_OFFSET: OTEX_UNKNOWN2_OFFSET + OTEX_UNKNOWN2_LENGTH] not in OTEX_UNKNOWN2_VALID_VALUES:
                self.is_valid_otex_packet = False
                return

            message_length = int.from_bytes(data[
                                            OTEX_MESSAGE_LENGTH_FIELD_OFFSET: OTEX_MESSAGE_LENGTH_FIELD_OFFSET + OTEX_MESSAGE_LENGTH_FIELD_LENGTH],
                                            byteorder='little')
            if message_length != len(data) - OTEX_PACKET_MIN_SIZE:
                self.is_valid_otex_packet = False
                return

            self.message_subtype = int.from_bytes(
                data[OTEX_MESSAGE_SUBTYPE_OFFSET: OTEX_MESSAGE_SUBTYPE_OFFSET + OTEX_MESSAGE_SUBTYPE_LENGTH],
                byteorder='little')
            if (
                    self.message_type == MESSAGE_TYPE_COMMAND_FROM_CLIENT and self.message_subtype not in VALID_SUBTYPES_FOR_COMMAND_OPERATION) or \
                    (
                            self.message_type == MESSAGE_TYPE_METADATA_RESPONSE and self.message_subtype not in VALID_METADATA_SUBTYPES) or \
                    (
                            self.message_type == MESSAGE_TYPE_OPERATION_RESULT and self.message_subtype not in VALID_SUBTYPES_FOR_OPERATION_RESPONSE):
                self.is_valid_otex_packet = False
                return

            if (
                    self.message_subtype == COMMAND_CREATE_NEW_SESSION or self.message_subtype == DEVICE_METADATA_NEW_SESSION) and \
                    int.from_bytes(self.session_id, byteorder='little') != 0:
                self.is_valid_otex_packet = False
                return

            if self.message_type == MESSAGE_TYPE_COMMAND_FROM_CLIENT or self.message_type == MESSAGE_TYPE_METADATA_RESPONSE:
                message_length2 = int.from_bytes(data[
                                                 OTEX_MESSAGE_LENGTH_FIELD2_OFFSET: OTEX_MESSAGE_LENGTH_FIELD2_OFFSET + OTEX_MESSAGE_LENGTH_FIELD2_LENGTH],
                                                 byteorder='little')
                if message_length2 != message_length - 3:
                    self.is_valid_otex_packet = False
                    return
            elif self.message_type == MESSAGE_TYPE_OPERATION_RESULT:
                # TODO: I have no idea what this field represents in such case...
                pass

            if self.message_type == MESSAGE_TYPE_METADATA_RESPONSE:
                if self.message_subtype == DEVICE_METADATA_NEW_SESSION:
                    if len(data) != OTEX_NEW_SESSION_ID_OFFSET + OTEX_NEW_SESSION_ID_LENGTH + OTEX_SUFFIX_LENGTH:
                        self.is_valid_otex_packet = False
                        return
                    self.new_session_id = data[
                                          OTEX_NEW_SESSION_ID_OFFSET: OTEX_NEW_SESSION_ID_OFFSET + OTEX_NEW_SESSION_ID_LENGTH]
                elif self.message_subtype == DEVICE_METADATA_STATUS_NOTIFICATION:
                    self.device_status = str(data[OTEX_AUXILLARY_DATA_OFFSET:])
                elif self.message_subtype == DEVICE_METADATA_IDENTITY_RESPONSE:
                    device_name_end_index = OTEX_AUXILLARY_DATA_OFFSET + data[OTEX_AUXILLARY_DATA_OFFSET:].find(b'\x00')
                    self.device_name = str(data[OTEX_AUXILLARY_DATA_OFFSET:device_name_end_index])
                    device_serial_id_end_index = device_name_end_index + data[device_name_end_index + 1:].find(
                        b'\x00') + 1
                    self.device_serial_number = str(data[device_name_end_index + 1:device_serial_id_end_index])
                    device_firmware_version_end_index = device_serial_id_end_index + data[
                                                                                     device_serial_id_end_index + 1:].find(
                        b'\x00') + 1
                    self.device_firmware_version = str(
                        data[device_serial_id_end_index + 1:device_firmware_version_end_index])
                elif self.message_subtype == DEVICE_METADATA_IP_AND_LABEL_RESPONSE:
                    if len(data) < OTEX_AUXILLARY_DATA_OFFSET + 12:
                        self.is_valid_otex_packet = False
                        return
                    self.device_ip = socket.inet_ntop(socket.AF_INET, data[
                                                                      OTEX_AUXILLARY_DATA_OFFSET: OTEX_AUXILLARY_DATA_OFFSET + 4])
                    self.device_mask = socket.inet_ntop(socket.AF_INET, data[
                                                                        OTEX_AUXILLARY_DATA_OFFSET + 4: OTEX_AUXILLARY_DATA_OFFSET + 8])
                    self.device_gateway = socket.inet_ntop(socket.AF_INET, data[
                                                                           OTEX_AUXILLARY_DATA_OFFSET + 8: OTEX_AUXILLARY_DATA_OFFSET + 12])
                    self.device_label = data[
                                        OTEX_AUXILLARY_DATA_OFFSET + 12: len(data) - OTEX_SUFFIX_LENGTH]
                elif self.message_subtype == DEVICE_METADATA_RUNNING_PROGRAMS:
                    self.num_of_programs = int.from_bytes(
                        data[OTEX_AUXILLARY_DATA_OFFSET: OTEX_AUXILLARY_DATA_OFFSET + 1])
                    tmp_offset = OTEX_AUXILLARY_DATA_OFFSET + 2
                    for i in range(0, self.num_of_programs):
                        program_id = int.from_bytes(data[tmp_offset: tmp_offset + 2], byteorder='little')
                        program_size = int.from_bytes(data[tmp_offset + 2: tmp_offset + 6], byteorder='little')
                        self.programs_metadata.append((program_id, program_size))
                        tmp_offset += 6
                elif self.message_subtype == DEVICE_METADATA_HARDWARE_METADATA_RESPONSE:
                    index = OTEX_AUXILLARY_DATA_OFFSET
                    while (index < len(data) - OTEX_SUFFIX_LENGTH):
                        end_index = index + data[index:].find(b'\x00')
                        self.device_hardware_data.append(str(data[index:end_index]))
                        index = end_index + 1
                elif self.message_subtype == DEVICE_METADATA_RESPONSE_ZLIB_DATA:
                    self.zlib_data = data[OTEX_AUXILLARY_DATA_OFFSET:len(data) - OTEX_SUFFIX_LENGTH]
            elif self.message_type == MESSAGE_TYPE_OPERATION_RESULT:
                if self.message_subtype == OPERATION_RESULT_SUCCESS:
                    self.error_code = int.from_bytes(data[OTEX_AUXILLARY_DATA_OFFSET: OTEX_AUXILLARY_DATA_OFFSET + 1],
                                                     byteorder='little')
                elif self.message_subtype == OPERATION_RESULT_FAILURE:
                    self.error_code = int.from_bytes(data[OTEX_AUXILLARY_DATA_OFFSET: OTEX_AUXILLARY_DATA_OFFSET + 1],
                                                     byteorder='little')

            elif self.message_type == MESSAGE_TYPE_COMMAND_FROM_CLIENT:
                if self.message_subtype == COMMAND_GET_STATUS or \
                        self.message_subtype == COMMAND_CREATE_NEW_SESSION or \
                        self.message_subtype == COMMAND_GET_HARDWARE_METADATA or \
                        self.message_subtype == COMMAND_GET_IP_AND_LABEL or \
                        self.message_subtype == COMMAND_GET_DEVICE_IDENTITY or \
                        self.message_subtype == COMMAND_IP_RESET or \
                        self.message_subtype == COMMAND_GET_RUNNING_PROGRAMS:
                    if len(data) != OTEX_AUXILLARY_DATA_OFFSET + OTEX_SUFFIX_LENGTH:
                        self.is_valid_otex_packet = False
                        return
                elif self.message_subtype == COMMAND_CHANGE_IP_ADDRESS:
                    if len(data) < OTEX_AUXILLARY_DATA_OFFSET + 12:
                        self.is_valid_otex_packet = False
                        return
                    self.requested_new_device_ip = socket.inet_ntop(socket.AF_INET, data[
                                                                                    OTEX_AUXILLARY_DATA_OFFSET: OTEX_AUXILLARY_DATA_OFFSET + 4])
                    self.requested_new_mask = socket.inet_ntop(socket.AF_INET, data[
                                                                               OTEX_AUXILLARY_DATA_OFFSET + 4: OTEX_AUXILLARY_DATA_OFFSET + 8])
                    self.requested_new_gateway = socket.inet_ntop(socket.AF_INET, data[
                                                                                  OTEX_AUXILLARY_DATA_OFFSET + 8: OTEX_AUXILLARY_DATA_OFFSET + 12])
                    self.requested_new_device_label = data[
                                                      OTEX_AUXILLARY_DATA_OFFSET + 12: len(data) - OTEX_SUFFIX_LENGTH]
                elif self.message_subtype == COMMAND_CONNECT_USER_AND_PASSWORD_HASH:
                    self.username = data[OTEX_AUXILLARY_DATA_OFFSET: OTEX_AUXILLARY_DATA_OFFSET + data[
                                                                                                  OTEX_AUXILLARY_DATA_OFFSET:].find(
                        b'\x00')]
                    self.password_hash = data[OTEX_AUXILLARY_DATA_OFFSET + data[OTEX_AUXILLARY_DATA_OFFSET:].find(
                        b'\x00'): len(data) - OTEX_SUFFIX_LENGTH]
                elif self.message_subtype == COMMAND_ASK_FOR_PROGRAM_ZLIB:
                    if len(data) < OTEX_AUXILLARY_DATA_OFFSET + OTEX_SUFFIX_LENGTH + 8:
                        self.is_valid_otex_packet = False
                        return

                    self.requested_program_id = int.from_bytes(
                        data[OTEX_AUXILLARY_DATA_OFFSET:OTEX_AUXILLARY_DATA_OFFSET + 2], byteorder='little')
                    self.requested_program_zlib_offset = int.from_bytes(
                        data[OTEX_AUXILLARY_DATA_OFFSET + 2: OTEX_AUXILLARY_DATA_OFFSET + 6], byteorder='little')
                    self.requested_program_zlib_length = int.from_bytes(
                        data[OTEX_AUXILLARY_DATA_OFFSET + 6: OTEX_AUXILLARY_DATA_OFFSET + 8], byteorder='little')
        else:
            raise NotImplementedError("OTEX packet of version not 1 is not supported")

    def extract_relvant_unhandled_command(self, entity: Any, net_state: NetworkState) -> Optional['OtexPacket']:
        """Extract the most recent unprocessed OTEX command matching this packet's session.

        The search first checks the provided `entity` (if it has `unprocessed_otex_commands`),
        then falls back to `net_state.unprocessed_otex_commands`.

        Args:
            entity: The device/client entity object that may hold pending OTEX commands.
            net_state: The global network state instance.

        Returns:
            The matching `OtexPacket` command if found, otherwise None.
        """
        unprocessed_otex_relevant_command: Optional[OtexPacket] = None
        if hasattr(entity, "unprocessed_otex_commands"):
            for i in range(len(entity.unprocessed_otex_commands) - 1, -1, -1):  # Go over from last to first
                possible_unprocessed_otex_command = entity.unprocessed_otex_commands[i]
                index = -1
                if possible_unprocessed_otex_command.session_id == self.session_id:
                    unprocessed_otex_relevant_command = possible_unprocessed_otex_command
                    index = i
                    break
            entity.unprocessed_otex_commands.pop(i)
        if unprocessed_otex_relevant_command is None and hasattr(net_state,
                                                                 "unprocessed_otex_commands"):  # Try the unprocessed ones in the network which were documented before the device revealed itself.
            for i in range(len(net_state.unprocessed_otex_commands) - 1, -1, -1):  # Go over from last to first
                possible_unprocessed_otex_command = net_state.unprocessed_otex_commands[i]
                index = -1
                if possible_unprocessed_otex_command.session_id == self.session_id and \
                        possible_unprocessed_otex_command.message_type == MESSAGE_TYPE_COMMAND_FROM_CLIENT and \
                        possible_unprocessed_otex_command.message_subtype == COMMAND_ASK_FOR_PROGRAM_ZLIB:
                    unprocessed_otex_relevant_command = possible_unprocessed_otex_command.copy
                    index = i
                    break
            net_state.unprocessed_otex_commands.pop(i)
        if unprocessed_otex_relevant_command is None:
            logging.warning(
                f"Unexpected otex device initiating communication without any client asking for it")

        return unprocessed_otex_relevant_command

    def update_network_state(self, net_state: NetworkState, eth_packet: dpkt.ethernet.Ethernet) -> None:
        """Update the provided `NetworkState` with information from this packet.

        Depending on whether the packet originates from a device or a client, this will
        update entity attributes (e.g., identity, IP/label, running programs, hardware data),
        record operation results, or queue up client commands to be reconciled later.

        Args:
            net_state: The network-wide state store to update.
            eth_packet: The source Ethernet frame from which this OTEX packet was parsed.
        """
        if not self.is_valid_otex_packet:
            return

        if self.is_device_message:
            entity = net_state.get_entity(eth_packet.data.src)
            entity.session_id = self.session_id
            entity.chunk_count = self.chunk_counter
            entity.device_type = self.device_type
            if self.message_type == MESSAGE_TYPE_METADATA_RESPONSE:
                if self.message_subtype == DEVICE_METADATA_STATUS_NOTIFICATION:
                    entity.device_status = self.device_status
                elif self.message_subtype == DEVICE_METADATA_NEW_SESSION:
                    entity.session_id = self.new_session_id
                elif self.message_subtype == DEVICE_METADATA_IDENTITY_RESPONSE:
                    entity.device_name = self.device_name
                    entity.device_serial_number = self.device_serial_number
                    entity.device_firmware_version = self.device_firmware_version
                elif self.message_subtype == DEVICE_METADATA_IP_AND_LABEL_RESPONSE:
                    entity.device_ip = self.device_ip
                    entity.device_mask = self.device_mask
                    entity.device_gateway = self.device_gateway
                    entity.device_label = self.device_label
                elif self.message_subtype == DEVICE_METADATA_HARDWARE_METADATA_RESPONSE:
                    entity.device_hardware_data = self.device_hardware_data
                elif self.message_subtype == DEVICE_METADATA_RUNNING_PROGRAMS:
                    entity.programs_metadata = self.programs_metadata
                    entity.num_of_programs = self.num_of_programs
                    if not hasattr(entity, "programs"):
                        entity.programs = {}
                    new_programs = {program[0]:program[1] for program in entity.programs_metadata}
                    programs_ids_to_delete = set()
                    for program_id, program_data in entity.programs.items():
                        if program_id not in new_programs.keys or len(program_data) != new_programs[program_id]:
                            programs_ids_to_delete.add(program_id)
                    for program_id, program_size in new_programs.items():
                        if program_id not in entity.programs or len(entity.programs[program_id]) != program_size:
                            entity.programs[program_id] = [b'\x00'] * new_programs[program_id]
                    for id in programs_ids_to_delete:
                        del entity.programs[id]

                elif self.message_subtype == DEVICE_METADATA_RESPONSE_ZLIB_DATA:
                    # We need to find the request and from it to extract the metadata on the data in the packet.
                    unprocessed_otex_relevant_command = self.extract_relvant_unhandled_command(entity, net_state)
                    entity.programs[unprocessed_otex_relevant_command.requested_program_id][unprocessed_otex_relevant_command.requested_program_zlib_offset: unprocessed_otex_relevant_command.requested_program_zlib_offset + unprocessed_otex_relevant_command.requested_program_zlib_length] = self.zlib_data
            elif self.message_type == MESSAGE_TYPE_OPERATION_RESULT:
                # We need to extract the operation the client attempted. it shall be the last one probably...
                unprocessed_otex_relevant_command : OtexPacket = self.extract_relvant_unhandled_command(entity, net_state)
                if self.message_subtype == OPERATION_RESULT_SUCCESS:
                    if unprocessed_otex_relevant_command.message_type == MESSAGE_TYPE_COMMAND_FROM_CLIENT and \
                            unprocessed_otex_relevant_command.message_subtype == COMMAND_CHANGE_IP_ADDRESS:
                        entity.relevant_ip_after_reset = unprocessed_otex_relevant_command.requested_new_device_ip
                        entity.relevant_mask_after_reset = unprocessed_otex_relevant_command.requested_new_mask
                        entity.relevant_gateway_after_reset = unprocessed_otex_relevant_command.requested_new_gateway
                        entity.relevant_lavel_after_reset = unprocessed_otex_relevant_command.requested_new_device_label
                    elif unprocessed_otex_relevant_command.message_type == MESSAGE_TYPE_COMMAND_FROM_CLIENT and \
                            unprocessed_otex_relevant_command.message_subtype == COMMAND_IP_RESET:
                        entity.device_ip = entity.relevant_ip_after_reset
                        entity.device_mask = entity.relevant_mask_after_reset
                        entity.device_gateway = entity.relevant_gateway_after_reset
                        entity.device_label = entity.relevant_lavel_after_reset
        else:
            # Only these commands hold state we need to keep
            if self.message_subtype == COMMAND_CHANGE_IP_ADDRESS or \
                    self.message_subtype == COMMAND_IP_RESET or \
                    self.message_subtype == COMMAND_ASK_FOR_PROGRAM_ZLIB or \
                    self.message_subtype == COMMAND_CONNECT_USER_AND_PASSWORD_HASH:
                # We need to keep the different parameters for the next reset
                if not net_state.is_entity_in_network(
                        eth_packet.data.dst):  # Perhaps it does not exist or it did not communicate yet
                    if not hasattr(net_state, "unprocessed_otex_commands"):
                        net_state.unprocessed_otex_commands = []
                    net_state.unprocessed_otex_commands.append(self)
                else:
                    entity = net_state.get_entity(eth_packet.data.dst)
                    if not hasattr(entity, "unprocessed_otex_commands"):
                        entity.unprocessed_otex_commands = []
                    entity.unprocessed_otex_commands.append(self)


def process_otex_packet(net_state: NetworkState, eth_packet: dpkt.ethernet.Ethernet) -> None:
    """Parse and apply an OTEX packet to the provided `NetworkState`.

    This is a convenience wrapper that validates the packet as OTEX, parses it
    into an `OtexPacket`, and updates `net_state` accordingly.

    Args:
        net_state: The global network state to mutate based on packet contents.
        eth_packet: The Ethernet frame containing the TCP OTEX payload.
    """
    if not is_otex_type_packet(eth_packet):
        raise TypeError(f"eth_packet must hold an otex packet as its inner data")
    otex_packet = OtexPacket(eth_packet)
    if not otex_packet.is_valid_otex_packet:
        logging.warn("An invalid otex packet was received")
        return
    otex_packet.update_network_state(net_state, eth_packet)
