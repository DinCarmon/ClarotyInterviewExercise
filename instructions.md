# Protocol Research Instructions

## Introduction
A customer requested us to add support for a proprietary protocol used in their environment. A PCAP file containing network traffic between an engineering workstation and the target device has been provided for analysis.

## Objectives
1.  **Develop a Protocol Parser:** Extend the provided skeleton code to accurately parse the proprietary protocol. The parser should iterate through the PCAP data, extract relevant information about the device, and output the gathered information based on the provided schema. Aim to parse as much of the protocol and device information as possible.
2.  **Create Protocol Documentation:** Produce a concise and comprehensive document (Markdown or plain text) detailing the protocol. Consider this document as a technical reference for future development and maintenance of the parser. Include:
    * A clear description of the protocol's structure and behavior.
    * Explanations of any assumptions that might have been made during the analysis.
    * Any other information that may be relevant to future developers.

## Evaluation
Your submission will be evaluated based on the following criteria:
1. **Parser Completeness:** The extent to which the parser successfully identifies and extracts the protocol fields.
2. **Parser Correctness:** how accurate is the parser in identifying the protocol's fields.
3. **Code Quality:** how clear and readable is the code, how well would it handle edge cases, and how well designed and easy to maintained it is. We encourage you to write tests for your solution. You are welcome, but not required, to submit them.
4. **Document Quality**- The clarity, thoroughness, and usefulness of the protocol documentation.

## Expected Output Schema
> please note that the values for some of the fields might not be available in the provider PCAP.
```json
{
    "ip_address": "",
    "mac_address": "",
    "vlan": null,
    "host_name": "",
    "model": "",
    "firmware": "",
    "serial_number": "",
    "vendor": "",
    "description": "",
    "slots": [
        {
            "slot_number": null,
            "model": "",
            "module_description": "",
            "serial_number": "",
            "firmware": "",
            "vendor": "",
            "mode": ""
        }
    ],
    "mode": "",
    "default_gateway": "",
    "subnet_mask": "",
    "location": "",
    "network ID": null,
    "programs": [
        {
            "name": "",
            "description": "",
            "type": "",
            "size": null,
            "status": ""
        }
    ]
}
```
