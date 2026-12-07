
from analyzer import analyze_packets
from scapy.all import IP, UDP, DNS, DNSQR, DNSRR


# Create DNS Query
query_g = (
    IP(src="192.168.1.10", dst="192.168.1.1") /
    UDP(sport=50000, dport=53) /
    DNS(
        id=5555,
        qr=0,
        qd=DNSQR(qname="multi.test.", qtype="A")
    )
)


# Create three DNS Answer Records
answer_1 = DNSRR(
    rrname="multi.test.",
    type="A",
    ttl=300,
    rdata="10.0.0.1"
)

answer_2 = DNSRR(
    rrname="multi.test.",
    type="A",
    ttl=300,
    rdata="10.0.0.2"
)

answer_3 = DNSRR(
    rrname="multi.test.",
    type="A",
    ttl=300,
    rdata="10.0.0.3"
)


# Link the three Answer Records
answers = answer_1 / answer_2 / answer_3


# Create one DNS Response containing three Answers
response_g = (
    IP(src="192.168.1.1", dst="192.168.1.10") /
    UDP(sport=53, dport=50000) /
    DNS(
        id=5555,
        qr=1,
        qd=DNSQR(qname="multi.test.", qtype="A"),
        ancount=3,
        an=answers
    )
)


# Debug DNS Answers
print("\n========== MULTI-ANSWER DEBUG ==========")

response_g[DNS].an.show()


# Prepare packets
packets = [
    query_g,
    response_g
]


# Analyze packets
results = analyze_packets(packets)


# Display transaction details
print("\n========== DNS TRANSACTION DETAILS ==========")

for key, transaction in results["dns_transactions"].items():

    print("\nTransaction ID:", transaction["transaction_id"])
    print("Domain:", transaction["domain"])
    print("Query Type:", transaction["query_type"])

    response = transaction["response"]

    if response is None:
        print("Response: No Response")

    else:
        print("Response Code:", response["response_code"])

        answers = response["answers"]

        print("Total Answers:", len(answers))

        for answer in answers:
            print("Answer IP:", answer["data"])
