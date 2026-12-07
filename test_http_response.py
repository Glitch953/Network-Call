from http_analyzer import analyze_http_response
from analyzer import analyze_packets
from scapy.all import IP,TCP, Raw

def test_http_200():
 response = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: application/json\r\n"
    b"Server: nginx\r\n"
    b"\r\n"
 )
 result= analyze_http_response(response)

 assert result["status_code"] == 200
 assert result["reason"] == "OK"
 assert result["headers"]["content-type"] == "application/json"


def test_http_500():
 response = b"HTTP/1.1 500 Internal Server Error\r\n\r\n"

 result =analyze_http_response(response)

 assert result["status_code"] == 500
 assert result["reason"] == "Internal Server Error"


def test_response_without_reason():
 response = b"HTTP/2 204\r\n\r\n"

 result = analyze_http_response(response)

 assert result["status_code"] == 204
 assert result["reason"] == ""

def test_invalid_response():
 response = b"Hello World"

 assert analyze_http_response(response) is None

def test_string_payload():
 response = "HTTP/1.1 200 OK \r\nServer: Apache\r\n\r\n"

 result = analyze_http_response(response)

 assert result["status_code"] == 200
 assert result["headers"]["server"] == "Apache"

def test_http_request_and_response_are_stored_separately():
 request = (
  b"GET /login HTTP/1.1\r\n"
  b"Host: example.com\r\n"
  b"\r\n"
 )

 response = (
  b"HTTP/1.1 200 OK\r\n"
  b"Content-Length: 0\r\n"
  b"Server: nginx\r\n"
  b"\r\n"
 )

 packets = [
    (
        IP(src="192.168.1.10", dst="93.184.216.34") /
        TCP(sport=50000, dport=80, seq=1000, flags="PA") /
        Raw(load=request)
    ),
    (
        IP(src="93.184.216.34", dst="192.168.1.10") /
        TCP(sport=80, dport=50000, seq=5000, flags="PA") /
        Raw(load=response)
    ),
 ]

 results = analyze_packets(packets)

 assert results["http_request_count"] == 1
 assert results["http_response_count"] == 1

 assert len(results["http_requests"]) == 1
 assert len(results["http_responses"]) == 1

 http_request = results["http_requests"][0]
 http_response = results["http_responses"][0]
 print("\nHTTP RESPONSE DATA:")
 print(http_response)

 assert http_request["method"] == "GET"
 assert http_request["path"] == "/login"
 assert http_request["host"] == "example.com"

 assert http_response["status_code"] == 200
 assert http_response["reason"] == "OK"

 assert (
        http_request["connection_key"]
        == http_response["connection_key"]
    )

def test_http_requests_and_responses_are_matched_fifo():
 requests = (
    b"GET /login HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"\r\n"
    b"GET /admin HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"\r\n"
 )

 responses = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Length: 0\r\n"
    b"\r\n"
    b"HTTP/1.1 403 Forbidden\r\n"
    b"Content-Length: 0\r\n"
    b"\r\n"
 )

 packets = [
  (
   IP(src="192.168.1.10", dst="93.184.216.34") /
   TCP(sport=50000, dport=80, seq=1000, flags="PA") /
   Raw(load=requests)
  ),
  (
   IP(src="93.184.216.34", dst="192.168.1.10") / 
   TCP(sport=80, dport=50000, seq=5000, flags="PA") /
   Raw(load=responses)
  )
 ]
 results = analyze_packets(packets)

 transactions = results["http_transactions"]

 assert len(transactions) == 2

 assert transactions[0]["request"]["path"] == "/login"
 assert transactions[0]["response"]["status_code"] == 200

 assert transactions[1]["request"]["path"] == "/admin"
 assert transactions[1]["response"]["status_code"] == 403

 assert transactions[0]["status"] == "matched"
 assert transactions[1]["status"] == "matched"


def test_http_requests_and_responses_are_matched_fifo():
    requests = (
        b"GET /login HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"\r\n"
        b"GET /admin HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"\r\n"
    )

    responses = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 0\r\n"
        b"\r\n"
        b"HTTP/1.1 403 Forbidden\r\n"
        b"Content-Length: 0\r\n"
        b"\r\n"
    )

    packets = [
        (
            IP(src="192.168.1.10", dst="93.184.216.34") /
            TCP(sport=50000, dport=80, seq=1000, flags="PA") /
            Raw(load=requests)
        ),
        (
            IP(src="93.184.216.34", dst="192.168.1.10") /
            TCP(sport=80, dport=50000, seq=5000, flags="PA") /
            Raw(load=responses)
        ),
    ]

    results = analyze_packets(packets)
    print(results["http_requests"][0])
    print(results["http_responses"][0])
    print("\nHTTP TRANSACTIONS:")
    from pprint import pprint
    pprint(results["http_transactions"])

    transactions = results["http_transactions"]

    assert len(transactions) == 2

    assert transactions[0]["request"]["path"] == "/login"
    assert transactions[0]["response"]["status_code"] == 200

    assert transactions[1]["request"]["path"] == "/admin"
    assert transactions[1]["response"]["status_code"] == 403

    assert transactions[0]["status"] == "matched"
    assert transactions[1]["status"] == "matched"


def test_http_transactions_are_isolated_between_connections():
    request_one = (
        b"GET /one HTTP/1.1\r\n"
        b"Host: example.com\r\n\r\n"
    )

    request_two = (
        b"GET /two HTTP/1.1\r\n"
        b"Host: example.com\r\n\r\n"
    )

    response_one = (
        b"HTTP/1.1 404 Not Found\r\n"
        b"Content-Length: 0\r\n\r\n"
    )

    response_two = (
        b"HTTP/1.1 202 Accepted\r\n"
        b"Content-Length: 0\r\n\r\n"
    )

    packets = [
        (
            IP(src="192.168.1.10", dst="93.184.216.34") /
            TCP(sport=50000, dport=80, seq=1000, flags="PA") /
            Raw(load=request_one)
        ),
        (
            IP(src="192.168.1.20", dst="93.184.216.34") /
            TCP(sport=50001, dport=80, seq=2000, flags="PA") /
            Raw(load=request_two)
        ),
        (
            IP(src="93.184.216.34", dst="192.168.1.20") /
            TCP(sport=80, dport=50001, seq=3000, flags="PA") /
            Raw(load=response_two)
        ),
        (
            IP(src="93.184.216.34", dst="192.168.1.10") /
            TCP(sport=80, dport=50000, seq=4000, flags="PA") /
            Raw(load=response_one)
        ),
    ]

    results = analyze_packets(packets)

    transactions = results["http_transactions"]

    transactions_by_path = {
        item["request"]["path"]: item
        for item in transactions
    }

    assert len(transactions) == 2

    assert transactions_by_path["/one"]["response"]["status_code"] == 404
    assert transactions_by_path["/two"]["response"]["status_code"] == 202

def test_http_request_without_response():
    request = (
        b"GET /login HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"\r\n"
    )

    packets = [
        (
            IP(src="192.168.1.10", dst="93.184.216.34") /
            TCP(sport=50000, dport=80, seq=1000, flags="PA") /
            Raw(load=request)
        ),
    ]

    results = analyze_packets(packets)

    transactions = results["http_transactions"]

    assert len(transactions) == 1

    assert transactions[0]["request"]["method"] == "GET"
    assert transactions[0]["request"]["path"] == "/login"

    assert transactions[0]["response"] is None
    assert transactions[0]["status"] == "unmatched_request"

def test_http_response_without_request():
  response = (
    b"HTTP/1.1 404 Not Found\r\n"
    b"Content-Length: 0\r\n"
    b"\r\n"
  )

  packets = [
    (
      IP(src="93.184.216.34", dst="192.168.1.10") /
      TCP(sport=80, dport=50000, seq=5000, flags="PA") /
      Raw(load=response)
    ),
  ]

  results = analyze_packets(packets)

  transactions = results["http_transactions"]

  assert len(transactions) == 1
  
  assert transactions[0]["request"] is None 
  assert transactions[0]["response"]["status_code"] == 404
  assert transactions[0]["status"] == "unmatched_response"

def test_http_100_continue_does_not_finish_transaction():
  request = (
    b"POST /upload HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"Content-Length: 4\r\n"
    b"\r\n"
    b"DATA"
  )

  responses = (
        b"HTTP/1.1 100 Continue\r\n"
        b"\r\n"
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 0\r\n"
        b"\r\n"
    )

  packets = [
        (
            IP(src="192.168.1.10", dst="93.184.216.34") /
            TCP(sport=50000, dport=80, seq=1000, flags="PA") /
            Raw(load=request)
        ),
        (
            IP(src="93.184.216.34", dst="192.168.1.10") /
            TCP(sport=80, dport=50000, seq=5000, flags="PA") /
            Raw(load=responses)
        ),
    ]

  results = analyze_packets(packets)

  transactions = results["http_transactions"]

  assert len(transactions) == 1
  assert transactions[0]["request"]["path"] == "/upload"
  assert transactions[0]["response"]["status_code"] == 200
  assert transactions[0]["status"] == "matched"

def test_http_103_early_hints_does_not_finish_transaction():
    request = (
        b"GET /page HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"\r\n"
    )

    responses = (
        b"HTTP/1.1 103 Early Hints\r\n"
        b"Link: </style.css>; rel=preload\r\n"
        b"\r\n"
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 0\r\n"
        b"\r\n"
    )

    packets = [
        (
            IP(src="192.168.1.10", dst="93.184.216.34") /
            TCP(sport=50000, dport=80, seq=1000, flags="PA") /
            Raw(load=request)
        ),
        (
            IP(src="93.184.216.34", dst="192.168.1.10") /
            TCP(sport=80, dport=50000, seq=5000, flags="PA") /
            Raw(load=responses)
        ),
    ]

    results = analyze_packets(packets)
    transactions = results["http_transactions"]

    assert len(transactions) == 1
    assert transactions[0]["request"]["path"] == "/page"
    assert transactions[0]["response"]["status_code"] == 200
    assert transactions[0]["status"] == "matched"

def test_http_204_no_content_matches_request():
    request = (
        b"GET /resource HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"\r\n"
    )

    response = (
        b"HTTP/1.1 204 No Content\r\n"
        b"\r\n"
    )

    packets = [
        (
            IP(src="192.168.1.10", dst="93.184.216.34") /
            TCP(sport=50000, dport=80, seq=1000, flags="PA") /
            Raw(load=request)
        ),
        (
            IP(src="93.184.216.34", dst="192.168.1.10") /
            TCP(sport=80, dport=50000, seq=5000, flags="PA") /
            Raw(load=response)
        ),
    ]

    results = analyze_packets(packets)
    transactions = results["http_transactions"]

    assert len(transactions) == 1
    assert transactions[0]["request"]["path"] == "/resource"
    assert transactions[0]["response"]["status_code"] == 204 
    assert transactions[0]["response"]["reason"] == "No Content"
    assert transactions[0]["status"] == "matched"

def test_http_304_not_modified_matches_request():
    request = (
        b"GET /cached-page HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"If-None-Match: \"abc123\"\r\n"
        b"\r\n"
    )

    response = (
        b"HTTP/1.1 304 Not Modified\r\n"
        b"ETag: \"abc123\"\r\n"
        b"\r\n"
    )

    packets = [
        (
            IP(src="192.168.1.10", dst="93.184.216.34") /
            TCP(sport=50000, dport=80, seq=1000, flags="PA") /
            Raw(load=request)
        ),
        (
            IP(src="93.184.216.34", dst="192.168.1.10") /
            TCP(sport=80, dport=50000, seq=5000, flags="PA") /
            Raw(load=response)
        ),
    ]

    results = analyze_packets(packets)
    transactions = results["http_transactions"]

    assert len(transactions) == 1
    assert transactions[0]["request"]["path"] == "/cached-page"
    assert transactions[0]["response"]["status_code"] == 304
    assert transactions[0]["response"]["reason"] == "Not Modified"
    assert transactions[0]["status"] == "matched"

def test_http_205_reset_content_matches_request():
    request = (
        b"POST /form HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Content-Length: 0\r\n"
        b"\r\n"
    )

    response = (
        b"HTTP/1.1 205 Reset Content\r\n"
        b"Content-Length: 0\r\n"
        b"\r\n"
    )

    packets = [
        (
            IP(src="192.168.1.10", dst="93.184.216.34") /
            TCP(sport=50000, dport=80, seq=1000, flags="PA") /
            Raw(load=request)
        ),
        (
            IP(src="93.184.216.34", dst="192.168.1.10") /
            TCP(sport=80, dport=50000, seq=5000, flags="PA") /
            Raw(load=response)
        ),
    ]

    results = analyze_packets(packets)
    transactions = results["http_transactions"]

    assert len(transactions) == 1
    assert transactions[0]["request"]["path"] == "/form"
    assert transactions[0]["response"]["status_code"] == 205
    assert transactions[0]["response"]["reason"] == "Reset Content"
    assert transactions[0]["status"] == "matched"
def test_http_keep_alive_matches_multiple_requests_on_same_connection():
    requests = (
        b"GET /page1 HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Connection: keep-alive\r\n"
        b"\r\n"
        b"GET /page2 HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Connection: keep-alive\r\n"
        b"\r\n"
    )

    responses = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 0\r\n"
        b"Connection: keep-alive\r\n"
        b"\r\n"
        b"HTTP/1.1 404 Not Found\r\n"
        b"Content-Length: 0\r\n"
        b"Connection: keep-alive\r\n"
        b"\r\n"
    )

    packets = [
        (
            IP(src="192.168.1.10", dst="93.184.216.34") /
            TCP(sport=50000, dport=80, seq=1000, flags="PA") /
            Raw(load=requests)
        ),
        (
            IP(src="93.184.216.34", dst="192.168.1.10") /
            TCP(sport=80, dport=50000, seq=5000, flags="PA") /
            Raw(load=responses)
        ),
    ]

    results = analyze_packets(packets)
    transactions = results["http_transactions"]

    assert len(transactions) == 2

    assert transactions[0]["request"]["path"] == "/page1"
    assert transactions[0]["response"]["status_code"] == 200
    assert transactions[0]["status"] == "matched"

    assert transactions[1]["request"]["path"] == "/page2"
    assert transactions[1]["response"]["status_code"] == 404
    assert transactions[1]["status"] == "matched"

    assert (
       transactions[0]["connection_key"]
        == transactions[1]["connection_key"]
    )


def test_http_connection_close_matches_request():
    request = (
        b"GET /logout HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"\r\n"
    )

    response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 0\r\n"
        b"Connection: close\r\n"
        b"\r\n"
    )

    packets = [
        (
            IP(src="192.168.1.10", dst="93.184.216.34") /
            TCP(sport=50000, dport=80, seq=1000, flags="PA") /
            Raw(load=request)
        ),
        (
            IP(src="93.184.216.34", dst="192.168.1.10") /
            TCP(sport=80, dport=50000, seq=5000, flags="PA") /
            Raw(load=response)
        ),
    ]

    results = analyze_packets(packets)
    transactions = results["http_transactions"]

    assert len(transactions) == 1

    transaction = transactions[0]

    assert transaction["request"]["path"] == "/logout"
    assert transaction["response"]["status_code"] == 200
    assert transaction["response"]["headers"]["connection"] == "close"
    assert transaction["status"] == "matched"

def test_http_connection_close_with_later_request():
   requests = (
      b"GET /page1 HTTP/1.1\r\n"
      b"Host: example.com\r\n"
      b"\r\n"
      b"GET /page2 HTTP/1.1\r\n"
      b"Host: example.com\r\n"
      b"\r\n"
   )

   response = (
      b"HTTP/1.1 200 OK\r\n"
      b"Content-Length: 0\r\n"
      b"Connection: close\r\n"
      b"\r\n"
   )

   packets = [
     (
         IP(src="192.168.1.10", dst="93.184.216.34") /
         TCP(sport=50000, dport=80, seq=1000, flags="PA") /
         Raw(load=requests)
      ),
      (
         IP(src="93.184.216.34", dst="192.168.1.10") /
         TCP(sport=80, dport=50000, seq=5000, flags="PA") /
         Raw(load=response)
      ),
   ]

   results = analyze_packets(packets)

   transactions = results["http_transactions"]

   assert len(transactions) == 2

   assert transactions[0]["request"]["path"] == "/page1"
   assert transactions[0]["response"]["status_code"] == 200
   assert transactions[0]["status"] == "matched"

   assert transactions[1]["request"]["path"] == "/page2"
   assert transactions[1]["response"] is None
   assert transactions[1]["status"] == "unmatched_request"

