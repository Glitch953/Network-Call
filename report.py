
from datetime import datetime, timezone
import json
import os

from investigation import generate_findings
from overview import render_overview
from timeline import build_timeline, render_timeline

DNS_TYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    29: "LOC",
    33: "SRV",
    255: "ALL"
}

DNS_RESPONSE_CODES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED"
}


def get_value(item, *keys, default="Unknown"):
    if isinstance(item, dict):
        for key in keys:
            if key in item:
                return item[key]
    return default


def get_dns_type_label(value):
    if isinstance(value, str):
        return value.upper()

    return DNS_TYPE_NAMES.get(value, f"Unknown ({value})")


def get_dns_response_code_label(value):
    if isinstance(value, str):
        normalized = value.lower()

        textual_codes = {
            "ok": "NOERROR",
            "noerror": "NOERROR",
            "formerr": "FORMERR",
            "servfail": "SERVFAIL",
            "nxdomain": "NXDOMAIN",
            "notimp": "NOTIMP",
            "refused": "REFUSED",
            "yxdomain": "YXDOMAIN",
            "xrrset": "YXRRSET",
            "notauth": "NOTAUTH",
            "notzone": "NOTZONE"
        }

        return textual_codes.get(normalized, value.upper())

    return DNS_RESPONSE_CODES.get(
        value,
        f"Unknown ({value})"
    )


def format_timestamp(timestamp):
    if timestamp is None:
        return "Unknown"

    try:
        return datetime.fromtimestamp(
            timestamp,
            tz=timezone.utc
        ).strftime("%Y-%m-%d %H:%M:%S.%f UTC")
    except (TypeError, ValueError, OSError, OverflowError):
        return str(timestamp)


def generate_report(results, output_path):

    protocol_stats = results["protocol_stats"]

    dns_queries = results["dns_queries"]
    dns_query_types = results["dns_query_types"]
    dns_response_types = results["dns_response_types"]
    dns_response_code_stats = results["dns_response_code_stats"]
    dns_answers = results["dns_answers"]
    dns_ip_mapping = results["dns_ip_mapping"]
    dns_transactions = results["dns_transactions"]
    dns_transaction_stats = results["dns_transaction_stats"]

    tcp_connections = results.get("tcp_connections", {})
    tcp_connection_stats = results.get("tcp_connection_stats", {})
    tcp_flag_counts = results.get("tcp_flag_counts", {})

    # ==========================================
    # HTTP DATA
    # ==========================================

    http_requests = results.get("http_requests", [])
    http_method_counts = results.get("http_method_counts", {})
    http_host_counts = results.get("http_host_counts", {})
    http_request_count = results.get(
        "http_request_count",
        len(http_requests)
    )

    http_transactions = results.get("http_transactions", [])

    http_responses = results.get("http_responses", [])

    http_response_count = results.get(
       "http_response_count",
        len(http_responses)
    )

    report_content = ""

    # ==========================================
    # REPORT HEADER
    # ==========================================

    report_content += "==========================================\n"
    report_content += "       Network-Call - Network Analyzer\n"
    report_content += "==========================================\n\n"

    # ==========================================
    # TRAFFIC OVERVIEW
    # ==========================================

    report_content += "========== Traffic Overview ==========\n"
    report_content += render_overview(results.get("traffic_stats"))
    report_content += "\n"

    # ==========================================
    # INVESTIGATION FINDINGS
    # ==========================================

    report_content += "========== Investigation Findings ==========\n"

    findings = generate_findings(results)

    if findings:

        for number, finding in enumerate(findings, start=1):

            report_content += (
                f"[{finding['severity']}] {number}. {finding['title']}\n"
            )

            report_content += f"    {finding['details']}\n"

            if finding.get("why"):
                report_content += f"    Why: {finding['why']}\n"

            if finding.get("packets"):
                shown = finding["packets"][:15]
                more = len(finding["packets"]) - len(shown)
                report_content += (
                    "    Packets: "
                    + ", ".join(str(p) for p in shown)
                    + (f" (+{more} more)" if more > 0 else "")
                    + "\n"
                )

    else:
        report_content += "Nothing notable was found.\n"

    report_content += (
        "\nFindings are leads to verify in the packets, "
        "not final conclusions.\n\n"
    )

    # ==========================================
    # INVESTIGATION TIMELINE
    # ==========================================

    report_content += "========== Investigation Timeline ==========\n"
    report_content += render_timeline(build_timeline(results), limit=200)
    report_content += (
        "\nPacket numbers match the \"No.\" column in Wireshark. "
        "Use --timeline to save the full timeline.\n\n"
    )

    # ==========================================
    # PROTOCOL STATISTICS
    # ==========================================

    report_content += "========== Protocol Statistics ==========\n"

    for protocol, count in protocol_stats.items():
        report_content += f"{protocol}: {count}\n"

    report_content += "\n"

    # ==========================================
    # TCP SUMMARY
    # ==========================================

    report_content += "========== TCP Summary ==========\n"

    report_content += (
        f"Total TCP Connections: "
        f"{tcp_connection_stats.get('total_connections', 0)}\n"
    )

    report_content += (
        f"Total TCP Packets: "
        f"{tcp_connection_stats.get('total_packets', 0)}\n"
    )

    report_content += (
        f"Total TCP Bytes: "
        f"{tcp_connection_stats.get('total_bytes', 0)}\n"
    )

    report_content += "\n"

    # ==========================================
    # TCP GLOBAL FLAG STATISTICS
    # ==========================================

    report_content += "========== TCP Flag Statistics ==========\n"

    if tcp_flag_counts:

        for flag_name, count in tcp_flag_counts.items():
            report_content += f"{flag_name}: {count}\n"

    else:
        report_content += "No TCP flags found.\n"

    report_content += "\n"

    # ==========================================
    # TCP RETRANSMISSIONS
    # ==========================================

    sequence_stats = results.get("tcp_sequence_stats", {})
    sequence_events = results.get("tcp_sequence_events", [])

    report_content += "========== TCP Retransmissions ==========\n"

    report_content += (
        f"Data Segments: {sequence_stats.get('total_segments', 0)}\n"
        f"Full Retransmissions: "
        f"{sequence_stats.get('full_retransmissions', 0)}\n"
        f"Partial Retransmissions: "
        f"{sequence_stats.get('partial_retransmissions', 0)}\n"
        f"Out-of-Order Segments: "
        f"{sequence_stats.get('out_of_order_segments', 0)}\n"
        f"Retransmitted Bytes: "
        f"{sequence_stats.get('retransmitted_bytes', 0)}\n"
    )

    if sequence_events:

        report_content += "\nEvents:\n"

        for event in sequence_events:

            source_ip, source_port = event["direction"][0:2]

            report_content += (
                f"  Packet {event['packet']}: {event['type']} "
                f"from {source_ip}:{source_port} "
                f"(SEQ {event['seq']}, {event['length']} bytes)\n"
            )

    report_content += "\n"

    # ==========================================
    # TCP CONNECTION DETAILS
    # ==========================================

    report_content += "========== TCP Connection Details ==========\n"

    if tcp_connections:

        for connection_number, (connection_key, connection) in enumerate(
            tcp_connections.items(),
            start=1
        ):

            endpoints = connection.get("endpoints", {})
            states = connection.get("states", {})
            flags = connection.get("flags", {})

            report_content += (
                f"\n---------- Connection {connection_number} ----------\n"
            )

            report_content += (
                f"Connection Generation: "
                f"{connection_key[1] if isinstance(connection_key, tuple) else 'Unknown'}\n"
            )

            report_content += (
                f"Client IP: "
                f"{endpoints.get('client_ip', 'Unknown')}\n"
            )

            report_content += (
                f"Client Port: "
                f"{endpoints.get('client_port', 'Unknown')}\n"
            )

            report_content += (
                f"Server IP: "
                f"{endpoints.get('server_ip', 'Unknown')}\n"
            )

            report_content += (
                f"Server Port: "
                f"{endpoints.get('server_port', 'Unknown')}\n"
            )

            report_content += (
                f"Protocol: "
                f"{connection.get('protocol', 'TCP')}\n"
            )

            report_content += (
                f"Packets: "
                f"{connection.get('packets', 0)}\n"
            )

            report_content += (
                f"Bytes: "
                f"{connection.get('bytes', 0)}\n"
            )

            report_content += (
                f"First Seen: "
                f"{format_timestamp(connection.get('first_seen'))}\n"
            )

            report_content += (
                f"Last Seen: "
                f"{format_timestamp(connection.get('last_seen'))}\n"
            )

            report_content += (
                f"Duration: "
                f"{connection.get('duration', 0.0):.6f} seconds\n"
            )

            report_content += "\nTCP States:\n"

            report_content += (
                f"  Client: {states.get('client', 'UNKNOWN')}\n"
            )

            report_content += (
                f"  Server: {states.get('server', 'UNKNOWN')}\n"
            )

            report_content += "\nConnection Flags:\n"

            if flags:

                for flag_name, count in flags.items():
                    report_content += f"  {flag_name}: {count}\n"

            else:
                report_content += "  No flags found.\n"

            report_content += (
                f"\nSimultaneous Open: "
                f"{connection.get('simultaneous_open', False)}\n"
            )

            report_content += (
                f"Capture Started Mid-Connection: "
                f"{connection.get('midstream', False)}\n"
            )

            report_content += (
                f"Termination Reason: "
                f"{connection.get('termination') or 'Not terminated'}\n"
            )

            report_content += (
                "------------------------------------------\n"
            )

    else:
        report_content += "No TCP connections found.\n"

    report_content += "\n"

    # ==========================================
    # HTTP SUMMARY
    # ==========================================

    report_content += "========== HTTP Summary ==========\n"

    report_content += (
        f"Total HTTP Requests: {http_request_count}\n"
    )
    report_content += (
         f"Total HTTP Responses: {http_response_count}\n"
    )

    report_content += "\n"

    # ==========================================
    # HTTP METHOD STATISTICS
    # ==========================================

    report_content += "========== HTTP Method Statistics ==========\n"

    if http_method_counts:

        for method, count in http_method_counts.items():
            report_content += f"{method}: {count}\n"

    else:
        report_content += "No HTTP methods found.\n"

    report_content += "\n"

    # ==========================================
    # HTTP HOST STATISTICS
    # ==========================================

    report_content += "========== HTTP Host Statistics ==========\n"

    if http_host_counts:

        for host, count in http_host_counts.items():
            report_content += f"{host}: {count}\n"

    else:
        report_content += "No HTTP hosts found.\n"

    report_content += "\n"

    # ==========================================
    # HTTP REQUEST DETAILS
    # ==========================================

    report_content += "========== HTTP Request Details ==========\n"

    if http_requests:

        for request_number, request in enumerate(
            http_requests,
            start=1
        ):

            report_content += (
                f"\n---------- HTTP Request {request_number} ----------\n"
            )

            report_content += (
                f"Method: {get_value(request, 'method')}\n"
            )

            report_content += (
                f"Path: {get_value(request, 'path')}\n"
            )

            report_content += (
                f"Version: {get_value(request, 'version')}\n"
            )

            report_content += (
                f"Host: {get_value(request, 'host')}\n"
            )

            report_content += (
                f"User-Agent: {get_value(request, 'user_agent')}\n"
            )

            report_content += (
                f"Content-Length: {get_value(request, 'content_length')}\n"
            )

            report_content += (
                f"Body: {get_value(request, 'body', default='No Body')}\n"
            )

            report_content += (
                f"Body length: {get_value(request, 'body_length', default=0)} bytes\n"
            )

            report_content += (
                f"Time: "
                f"{format_timestamp(request.get('timestamp'))}\n"
            )

            report_content += (
                f"Packet Number: "
                f"{get_value(request, 'packet_number')}\n"
            )

            report_content += (
                f"Source IP: {get_value(request, 'source_ip')}\n"
            )

            report_content += (
                f"Source Port: {get_value(request, 'source_port')}\n"
            )

            report_content += (
                f"Destination IP: "
                f"{get_value(request, 'destination_ip')}\n"
            )

            report_content += (
                f"Destination Port: "
                f"{get_value(request, 'destination_port')}\n"
            )

            report_content += (
                "------------------------------------------\n"
            )

    else:
        report_content += "No HTTP requests found.\n"

    report_content += "\n"

    # ==========================================
    # HTTP RESPONSES
    # ==========================================

    report_content += "========== HTTP Responses ==========\n"

    if http_responses:

     for response_number, response in enumerate(
        http_responses,
        start=1
     ):

        report_content += (
            f"\n---------- HTTP Response {response_number} ----------\n"
        )

        report_content += (
            f"Status Code: {get_value(response, 'status_code')}\n"
        )

        report_content += (
            f"Reason: {get_value(response, 'reason')}\n"
        )

        report_content += (
            f"Version: {get_value(response, 'version')}\n"
        )

        report_content += (
            f"Time: {format_timestamp(response.get('timestamp'))}\n"
        )

        report_content += (
            f"Packet Number: {get_value(response, 'packet_number')}\n"
        )

        report_content += (
            f"Source IP: {get_value(response, 'source_ip')}\n"
        )

        report_content += (
            f"Source Port: {get_value(response, 'source_port')}\n"
        )

        report_content += (
            f"Destination IP: {get_value(response, 'destination_ip')}\n"
        )

        report_content += (
            f"Destination Port: {get_value(response, 'destination_port')}\n"
        )

        report_content += "Headers:\n"

        headers = response.get("headers", {})

        if headers:
            for header_name, header_value in headers.items():
                report_content += (
                    f"    {header_name}: {header_value}\n"
                )
        else:
            report_content += "    No headers found.\n"

        report_content += "------------------------------------------\n"

    else:
       report_content += "No HTTP responses found.\n"
    
    
    report_content += "\n"


    # ==========================================
    # HTTP TRANSACTIONS
    # ==========================================

    report_content += "========== HTTP Transactions ==========\n"

    report_content += (
        f"Total HTTP Transactions: {len(http_transactions)}\n"
    )

    if http_transactions:

        for transaction_number, transaction in enumerate(
            http_transactions,
            start=1
        ):

            request = transaction.get("request")
            response = transaction.get("response")

            informational_responses = transaction.get(
                "informational_responses",
                []
            )

            connection_key = transaction.get("connection_key")

            report_content += (
                f"\n---------- HTTP Transaction {transaction_number} ----------\n"
            )

            report_content += (
                f"Status: {transaction.get('status', 'Unknown')}\n"
            )

            # Request Details
            report_content += "\nRequest:\n"

            if request:
                report_content += (
                    f"  Method: {get_value(request, 'method')}\n"
                )
                report_content += (
                    f"  Path: {get_value(request, 'path')}\n"
                )
                report_content += (
                    f"  Host: {get_value(request, 'host')}\n"
                )
                report_content += (
                    f"  Version: {get_value(request, 'version')}\n"
                )
                report_content += (
                    f"  Packet Number: {get_value(request, 'packet_number')}\n"
                )
                report_content += (
                    f"  Packet Numbers: "
                    f"{', '.join(map(str, request.get('packet_numbers', [])))}\n"
                )
                report_content += (
                    f"  Time: {format_timestamp(request.get('timestamp'))}\n"
                )
            else:
                report_content += "  No matching request found.\n"

            # Response Details
            report_content += "\nResponse:\n"

            if response:
                report_content += (
                    f"  Status Code: {get_value(response, 'status_code')}\n"
                )
                report_content += (
                    f"  Reason: {get_value(response, 'reason')}\n"
                )
                report_content += (
                    f"  Version: {get_value(response, 'version')}\n"
                )
                report_content += (
                    f"  Packet Number: {get_value(response, 'packet_number')}\n"
                )
                report_content += (
                    f"  Packet Numbers: "
                    f"{', '.join(map(str, response.get('packet_numbers', [])))}\n"
                )
                report_content += (
                    f"  Time: {format_timestamp(response.get('timestamp'))}\n"
                )
            else:
                report_content += "  No matching response found.\n"

            # Informational Responses
            report_content += "\nInformational Responses:\n"

            if informational_responses:
                for info_number, info_response in enumerate(
                    informational_responses,
                    start=1
                ):
                    report_content += (
                        f"  {info_number}. "
                        f"{get_value(info_response, 'status_code')} "
                        f"{get_value(info_response, 'reason')}\n"
                    )
                    report_content += (
                        f"     Packet Number: "
                        f"{get_value(info_response, 'packet_number')}\n"
                    )
            else:
                report_content += "  None\n"

            # Connection Information
            report_content += "\nConnection Information:\n"

            if request:
                report_content += (
                    f"  Client: {get_value(request, 'source_ip')}:"
                    f"{get_value(request, 'source_port')}\n"
                )
                report_content += (
                    f"  Server: {get_value(request, 'destination_ip')}:"
                    f"{get_value(request, 'destination_port')}\n"
                )
            elif response:
                report_content += (
                    f"  Client: {get_value(response, 'destination_ip')}:"
                    f"{get_value(response, 'destination_port')}\n"
                )
                report_content += (
                    f"  Server: {get_value(response, 'source_ip')}:"
                    f"{get_value(response, 'source_port')}\n"
                )
            else:
                report_content += "  Connection endpoints unavailable.\n"

            if (
                isinstance(connection_key, tuple)
                and len(connection_key) > 1
            ):
                report_content += (
                    f"  Connection Generation: {connection_key[1]}\n"
                )

            report_content += (
                "------------------------------------------\n"
            )

    else:
        report_content += "No HTTP transactions found.\n"

    report_content += "\n"


    # ==========================================
    # DNS SUMMARY
    # ==========================================

    report_content += "========== DNS Summary ==========\n"

    report_content += (
        f"Total DNS Queries: {results.get('dns_query_count', 0)}\n"
    )

    report_content += (
        f"Total DNS Responses: {results.get('dns_response_count', 0)}\n"
    )

    report_content += f"Unique Domains: {len(dns_queries)}\n"

    report_content += (
        f"Successful Transactions: "
        f"{dns_transaction_stats.get('successful', 0)}\n"
    )

    report_content += (
        f"Failed Transactions: "
        f"{dns_transaction_stats.get('failed', 0)}\n"
    )

    report_content += (
        f"No Response Transactions: "
        f"{dns_transaction_stats.get('no_response', 0)}\n"
    )

    if dns_queries:

        max_count = max(dns_queries.values())

        most_queried = [
            domain
            for domain, count in dns_queries.items()
            if count == max_count
        ]

        report_content += (
            f"Most Queried Domain: {', '.join(most_queried)} "
            f"({max_count} queries)\n"
        )

    if dns_query_types:

        max_count = max(dns_query_types.values())

        most_used_types = [
            get_dns_type_label(query_type)
            for query_type, count in dns_query_types.items()
            if count == max_count
        ]

        report_content += (
            f"Most Used Query Type: {', '.join(most_used_types)} "
            f"({max_count} queries)\n"
        )

    report_content += "\n"

    # ==========================================
    # DNS BASIC STATISTICS
    # ==========================================

    report_content += "========== DNS Basic Statistics ==========\n"

    report_content += (
        f"Total DNS Packets: {results.get('total_dns_packets', 0)}\n"
    )

    report_content += f"Unique Domains: {len(dns_queries)}\n"
    report_content += f"DNS Answer Records: {len(dns_answers)}\n"
    report_content += f"DNS IP Mappings: {len(dns_ip_mapping)}\n"

    report_content += "\n"

    # ==========================================
    # DNS QUERY ANALYSIS
    # ==========================================

    report_content += "========== DNS Query Analysis ==========\n"
    report_content += "\n--- Top 3 DNS Queries ---\n"

    if dns_queries:

        sorted_queries = sorted(
            dns_queries.items(),
            key=lambda item: item[1],
            reverse=True
        )

        for domain, count in sorted_queries[:3]:
            report_content += f"{domain}: {count}\n"

    else:
        report_content += "No DNS queries found.\n"

    report_content += "\n--- DNS Query Types ---\n"

    if dns_query_types:

        for query_type, count in dns_query_types.items():
            type_name = get_dns_type_label(query_type)
            report_content += f"{type_name}: {count}\n"

    else:
        report_content += "No DNS query types found.\n"

    report_content += "\n"

    # ==========================================
    # DNS RESPONSE ANALYSIS
    # ==========================================

    report_content += "========== DNS Response Analysis ==========\n"
    report_content += "\n--- DNS Response Types ---\n"

    if dns_response_types:

        for response_type, count in dns_response_types.items():
            type_name = get_dns_type_label(response_type)
            report_content += f"{type_name}: {count}\n"

    else:
        report_content += "No DNS response types found.\n"

    report_content += "\n--- DNS Response Code Statistics ---\n"

    if dns_response_code_stats:

        for response_code, count in dns_response_code_stats.items():
            code_name = get_dns_response_code_label(response_code)
            report_content += f"{code_name}: {count}\n"

    else:
        report_content += "No DNS response codes found.\n"

    report_content += "\n"

    # ==========================================
    # DNS ANSWER RECORDS
    # ==========================================

    report_content += "========== DNS Answer Records ==========\n"

    if dns_answers:

        for answer in dns_answers:

            domain = get_value(
                answer,
                "name",
                "domain",
                "Domain"
            )

            record_type = get_value(
                answer,
                "type",
                "Type"
            )

            data = get_value(
                answer,
                "data",
                "Data"
            )

            report_content += f"Domain: {domain}\n"
            report_content += f"Type: {record_type}\n"
            report_content += f"Data: {data}\n"
            report_content += "------------------------------------------\n"

    else:
        report_content += "No DNS answer records found.\n"

    report_content += "\n"

    # ==========================================
    # DNS IP MAPPING
    # ==========================================

    report_content += "========== DNS IP Mapping ==========\n"

    if dns_ip_mapping:

        for domain, ip_addresses in dns_ip_mapping.items():

            report_content += f"Domain: {domain}\n"

            if isinstance(ip_addresses, (list, tuple, set)):

                for ip_address in ip_addresses:
                    report_content += f"  IP: {ip_address}\n"

            else:
                report_content += f"  IP: {ip_addresses}\n"

            report_content += "\n"

    else:
        report_content += "No DNS IP mappings found.\n"

    report_content += "\n"

    # ==========================================
    # DNS TRANSACTIONS
    # ==========================================

    report_content += "========== DNS Transactions ==========\n"

    if dns_transactions:

        for transaction_key, transaction in dns_transactions.items():

            transaction_id = transaction.get(
                "transaction_id",
                transaction_key[0]
                if isinstance(transaction_key, tuple)
                else transaction_key
            )

            domain = transaction["domain"]
            query_type = transaction["query_type"]
            response = transaction["response"]

            query_type_name = get_dns_type_label(query_type)

            report_content += f"Transaction ID: {transaction_id}\n"
            report_content += f"Domain: {domain}\n"

            report_content += (
                f"Query Type: {query_type_name} ({query_type})\n"
            )

            if response is not None:

                report_content += "Response: Matched\n"

                response_code = response["response_code"]

                response_code_name = get_dns_response_code_label(
                    response_code
                )

                report_content += (
                    f"Response Code: {response_code_name}\n"
                )

                report_content += "Answers:\n"

                if response["answers"]:

                    for answer in response["answers"]:

                        domain = get_value(
                            answer,
                            "name",
                            "domain",
                            "Domain"
                        )

                        record_type = get_value(
                            answer,
                            "type",
                            "Type"
                        )

                        data = get_value(
                            answer,
                            "data",
                            "Data"
                        )

                        report_content += (
                            f"  {domain} | "
                            f"{record_type} | "
                            f"{data}\n"
                        )

                else:
                    report_content += "  No Answer Records\n"

            else:

                report_content += "Response: Not Found\n"
                report_content += "Answers: None\n"

            report_content += "------------------------------------------\n"

    else:
        report_content += "No DNS transactions found.\n"

    report_content += "\n"

    # ==========================================
    # DNS TRANSACTION STATISTICS
    # ==========================================

    report_content += "========== DNS Transaction Statistics ==========\n"

    for stat_name, count in dns_transaction_stats.items():

        readable_name = stat_name.replace("_", " ").title()

        report_content += f"{readable_name}: {count}\n"

    report_content += "\n"

    # ==========================================
    # SAVE REPORT WITHOUT OVERWRITING
    # ==========================================

    output_directory = os.path.dirname(output_path)

    if output_directory:
        os.makedirs(output_directory, exist_ok=True)

    base_path, extension = os.path.splitext(output_path)

    final_path = output_path
    counter = 2

    while os.path.exists(final_path):
        final_path = f"{base_path}_{counter}{extension}"
        counter += 1

    with open(final_path, "w", encoding="utf-8") as report_file:
        report_file.write(report_content)

    print(f"Report saved successfully: {final_path}")

    return final_path


# ==========================================
# JSON EXPORT
# ==========================================

def _json_safe(value):
    """Convert analysis results into something json.dump accepts."""

    if isinstance(value, dict):
        return {
            (
                key if isinstance(key, (str, int, float, bool))
                or key is None
                else str(key)
            ): _json_safe(item)
            for key, item in value.items()
        }

    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]

    if isinstance(value, (str, int, float, bool)) or value is None:
        return value

    # Scapy time values (EDecimal), bytes, etc.
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")

    try:
        return float(value)
    except (TypeError, ValueError):
        return str(value)


def save_json_report(results, output_path):
    """
    Save the full analysis (plus findings) as JSON.
    Existing files are never overwritten (same rule as the text report).
    """

    data = _json_safe(results)

    data["findings"] = generate_findings(results)

    data["timeline"] = _json_safe(build_timeline(results))

    # Tuple keys of connections / transactions become readable lists
    data["tcp_connections"] = [
        {"id": str(key), **_json_safe(connection)}
        for key, connection in results.get("tcp_connections", {}).items()
    ]

    data["dns_transactions"] = [
        _json_safe(transaction)
        for transaction in results.get("dns_transactions", {}).values()
    ]

    data["tcp_sequence_stats"] = _json_safe(
        results.get("tcp_sequence_stats", {})
    )

    data["tcp_sequence_events"] = [
        _json_safe(event)
        for event in results.get("tcp_sequence_events", [])
    ]

    output_directory = os.path.dirname(output_path)

    if output_directory:
        os.makedirs(output_directory, exist_ok=True)

    base_path, extension = os.path.splitext(output_path)

    final_path = output_path
    counter = 2

    while os.path.exists(final_path):
        final_path = f"{base_path}_{counter}{extension}"
        counter += 1

    with open(final_path, "w", encoding="utf-8") as json_file:
        json.dump(data, json_file, indent=2, ensure_ascii=False)

    print(f"JSON report saved successfully: {final_path}")

    return final_path
