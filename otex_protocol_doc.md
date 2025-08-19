# OTEX Protocol Documentation

## Overview
The **OTEX protocol** is a custom protocol encapsulated within **TCP over IPv4**. This parser supports **OTEX protocol version 1**.  

Packets are structured with a fixed prefix (`OTEX`), followed by a sequence of typed fields. Messages are exchanged between **client applications** and otex supported **devices**.

---

## General Packet Structure

```
+------------------+-----------------+-----------------+-----------------+
| Field            | Size (bytes)    | Offset          | Notes           |
+==================+=================+=================+=================+
| Prefix           | 4               | 0               | Always "OTEX"   |
| Version          | 2               | 4               | Protocol ver.   |
| Message Type     | 1               | 6               | Command/resp.   |
| Unknown1         | 4               | 7               | Fixed value?    |
| Session ID       | 4               | 11              | Session context |
| Chunk ID         | 1               | 15              | Fragmentation   |
| Device Type      | 3               | 16              | Vendor/device   |
| Unknown2         | 9               | 19              | Fixed value?    |
| Msg Length #1    | 4               | 28              | Payload length  |
| Subtype          | 1               | 32              | Depends on type |
| Msg Length #2    | 2               | 33              | Secondary len   |
| Auxiliary Data   | Variable        | 35              | Depends subtype |
| Suffix           | 4               | end             | Likely checksum |
+------------------+-----------------+-----------------+-----------------+
```

---

## Message Types

| Code | Name                     | Direction | Notes |
|------|--------------------------|-----------|-------|
| `0`  | Command From Client      | Client→Device | Requests operations |
| `1`  | Metadata Response        | Device→Client | Sends metadata back |
| `3`  | Operation Result         | Device→Client | Reports success/failure |

---

## Subtypes

### Client Command Subtypes
- `0` – Get Status  
- `2` – Get Device Identity  
- `3` – Get IP and Label  
- `4` – Get Hardware Metadata  
- `6` – Connect With User & Password Hash  
- `7` – Change IP Address  
- `8` – IP Reset  
- `9` – Create New Session  
- `16` – Get Running Programs  
- `17` – Ask For Program (zlib-compressed)  

### Operation Result Subtypes
- `0` – Success  
- `5` – Failure  

### Metadata Response Subtypes
- `128` – Status Notification  
- `130` – Identity Response  
- `131` – IP and Label Response  
- `132` – Hardware Metadata Response  
- `134` – New Session Established  
- `135` – Running Programs Report  
- `136` – Program Data (zlib-compressed)  

---

## Field Notes & Assumptions

- **Unknown1 (4 bytes)**: Observed valid value `0x08 00 40 01`. Likely a fixed protocol marker.  
- **Unknown2 (9 bytes)**: Observed valid value `0x08 00 00 05 54 00 00 00 95`. Purpose unclear, possibly capability flags or vendor signature.  
- **Suffix (4 bytes)**: Believed to be a **checksum** or integrity field, but not confirmed.  
- **Two Message Length Fields**: One (`4 bytes`) before subtype, another (`2 bytes`) after subtype. Could be redundancy or layered encapsulation.  
- **Chunk ID (1 byte)**: Increasing value for each packet sent from the device
- **Auxiliary Data**: Optional and subtype-dependent
  - new session ID in session-creation flows.
  - ip, mask, gateway and label in network configuration relevant packets
  - zlib compressed data
  - program report (num of programs, their ids, and sizes)
  - username, and password hash in connection packets

---

## Development Notes
- Only **version 1** is implemented. Future versions may shift field offsets.  
- Several fields (`Unknown1`, `Unknown2`, `Suffix`) need reverse-engineering. Developers should log deviations.  
- Zlib-compressed payloads must be handled and saved due to fragmentation when subtype = `17` (request) or `136` (response).  
- Session IDs appear central to communication flow; ensure consistent tracking across messages.
- Numbers are encoded as little endian across protocol.

---

## Example Workflow
1. **Client** sends `COMMAND_GET_RUNNING_PROGRAMS (16)`.  
2. **Device** responds with `METADATA_RUNNING_PROGRAMS (135)` containing a list of active programs.  
3. **Client** requests compressed data noting offset, size, and program id.

---

✅ This documentation should serve as the **reference point** for future parser development and debugging.  
