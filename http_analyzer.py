
def analyze_http_payload(payload):
    """
    Analyze an HTTP request stored inside a TCP payload.

    Returns:
        dict: HTTP request information, or None if payload is not HTTP.
    """

    # 1. Convert bytes to string
    try:
        text = payload.decode("utf-8", errors="replace")
    except (AttributeError, UnicodeDecodeError):
        return None

    # 2. Split payload into lines
    lines = text.split("\r\n")

    if not lines:
        return None

    # 3. Find the separator between headers and body
    separator = payload.find(b"\r\n\r\n")

    if separator != -1:
        body_bytes = payload[separator + 4:]
        body = body_bytes.decode("utf-8", errors="replace")
        body_length = len(body_bytes)
    else:
        body = None
        body_length = None

    # 4. Analyze the HTTP request line
    request_line = lines[0].split()

    if len(request_line) != 3:
        return None

    method, path, version = request_line

    # 5. Check HTTP method
    allowed_methods = {
        "GET", "POST", "PUT", "DELETE",
        "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT"
    }

    if method not in allowed_methods:
        return None

    # 6. Check HTTP version
    if not version.startswith("HTTP/"):
        return None

    # 7. Extract Host, User-Agent, and Content-Length headers
    host = None
    user_agent = None
    content_length = None
    authorization_scheme = None

    for line in lines[1:]:
        if not line:
            break

        if ":" not in line:
            continue

        header_name, header_value = line.split(":", 1)

        header_name = header_name.strip().lower()

        if header_name == "host" and host is None:
            host = header_value.strip()

        elif header_name == "user-agent" and user_agent is None:
            user_agent = header_value.strip()

        elif header_name == "content-length" and content_length is None:
            try:
                content_length = int(header_value.strip())
            except ValueError:
                content_length = None

        elif header_name == "authorization" and authorization_scheme is None:
            # Only the scheme (Basic, Bearer, ...) is kept, never the secret.
            scheme = header_value.strip().split(" ", 1)[0]
            authorization_scheme = scheme or None

    return {
        "method": method,
        "path": path,
        "version": version,
        "host": host,
        "user_agent": user_agent,
        "content_length": content_length,
        "body": body,
        "body_length": body_length,
        "authorization_scheme": authorization_scheme
    }

def analyze_http_response(payload):
    """
    Analyze an HTTP response and extract its status line and headers.
    """

    if isinstance(payload, bytes):
        payload = payload.decode("utf-8", errors="replace")
    elif not isinstance(payload,str):
        return None

    lines = payload.split("\r\n")

    if not lines:
        return None

    # Parse the status line
    status_line = lines[0].split(" ", 2)

    if len(status_line) < 2:
        return None

    version = status_line[0]

    if not version.startswith("HTTP/"):
        return None

    try:
        status_code = int(status_line[1])
    except ValueError:
        return None

    reason = status_line[2] if len(status_line) > 2 else ""

    # Parse response headers
    headers = {}

    for line in lines[1:]:
        if not line:
            break

        if ":" not in line:
            continue

        name, value = line.split(":", 1)
        headers[name.strip().lower()] = value.strip()

    return {
        "version": version,
        "status_code": status_code,
        "reason": reason,
        "headers": headers
    }

def is_valid_http_token(value):
    """
    Validate an HTTP token according to RFC 9110.
    """

    if not isinstance(value, bytes) or not value:
        return False

    separators = b'()<>@,;:\\"/[]?={} \t'

    for byte in value:
        if byte <= 32 or byte >= 127:
            return False

        if byte in separators:
            return False

    return True

def is_valid_quoted_string(value):
    """
    Validate an HTTP quoted-string.
    """

    if len(value) < 2:
        return False

    if value[0] != 34 or value[-1] != 34:
        return False

    escaped = False

    for byte in value[1:-1]:

        if escaped:
            if byte < 32 and byte != 9:
                return False

            if byte == 127:
                return False

            escaped = False
            continue

        if byte == 92:
            escaped = True
            continue

        if byte == 34:
            return False

        if byte == 127:
            return False

        if byte < 32 and byte != 9:
            return False
          
    return not escaped

def parse_chunk_extensions(value):
    """
    Validate HTTP chunk extensions without modifying their raw bytes.
    """

    if not isinstance(value, bytes) or not value:
        return False

    cursor = 0
    length = len(value)

    while cursor < length:

        start = cursor

        while cursor < length and value[cursor] != 61:
            if value[cursor] == 59:
                break
            cursor += 1

        name = value[start:cursor].strip(b" \t")

        if not is_valid_http_token(name):
            return False

        if cursor < length and value[cursor] == 61:
            cursor += 1

            # Skip BWS before the extension value.
            while cursor < length and value[cursor] in b" \t":
              cursor += 1 
            if  cursor >= length:
                return False

            if value[cursor] == 34:
                start = cursor
                cursor += 1
                escaped = False

                while cursor < length:
                    byte = value[cursor]

                    if escaped:
                        escaped = False
                    elif byte == 92:
                        escaped = True
                    elif byte == 34:
                        cursor += 1
                        break

                    cursor += 1
                else:
                    return False
                
                quoted_value = value[start:cursor]

                if not is_valid_quoted_string(quoted_value):
                    return False
                
            else:
                    start = cursor

                    while cursor < length and value[cursor] != 59:
                        cursor += 1

                    token_value = value[start:cursor].strip(b" \t")

                    if not is_valid_http_token(token_value):
                       return False

        # Skip optional whitespace before the next separator.
        while cursor < length and value[cursor] in b" \t":
          cursor += 1

        if cursor == length and cursor > 0 and value[cursor - 1] in b" \t":
            return False

        # Check separator.
        if cursor < length:
            if value[cursor] != 59:
                return False

            cursor += 1

            if cursor >= length:
                return False

    return True


def decode_chunked_body(raw_body):
    """
    Decode an HTTP chunked body while preserving its original data.

    Returns:
        dict: Decoded body, raw body, chunks, and trailers.
        None: If the body is incomplete.
    
    Raises:
        ValueError: If the chunked body is malformed.
    """

    if not isinstance(raw_body, bytes):
        raise TypeError("raw_body must be bytes")

    cursor = 0
    decoded_body = bytearray()
    chunks = []

    while True:
        # Find the end of the chunk-size line.
        line_end = raw_body.find(b"\r\n", cursor)

        if line_end == -1:
            return None

        size_line = raw_body[cursor:line_end]
        cursor = line_end + 2

        # Separate chunk extensions from the hexadecimal size.
        size_parts = size_line.split(b";", 1)
        size_text = size_parts[0]

        if not size_text or any(
            byte not in b"0123456789abcdefABCDEF"
            for byte in size_text
        ):
            print("DEBUG:", repr(size_line), repr(size_text))
            raise ValueError("Invalid chunk size")

        chunk_size = int(size_text, 16)

        extension = (
            size_parts[1] if len(size_parts) > 1 else None
        )

        if extension is not None:
          if not parse_chunk_extensions(extension):
            raise ValueError("Invalid chunk extension")

        # The zero-size chunk marks the end of the body.
        if chunk_size == 0:

            trailers = {}

            # No trailer fields: the message ends with CRLF.
            if raw_body[cursor:cursor + 2] == b"\r\n":
                cursor += 2

            else:
                trailer_end = raw_body.find(b"\r\n\r\n", cursor)

                if trailer_end == -1:
                    return None

                trailer_lines = raw_body[cursor:trailer_end].split(
                    b"\r\n"
                )

                for trailer_line in trailer_lines:
                    if b":" not in trailer_line:
                        raise ValueError("Invalid trailer header")

                    name, value = trailer_line.split(b":", 1)

                    if not name.strip():
                        raise ValueError("Invalid trailer name")

                    trailers[
                        name.decode("latin-1").strip().lower()
                    ] = value.decode("latin-1").strip()

                cursor = trailer_end + 4

            return {
                "body": bytes(decoded_body),
                "raw_body": raw_body[:cursor],
                "chunks": chunks,
                "trailers": trailers,
            }

        # Check whether the complete chunk data is available.
        chunk_end = cursor + chunk_size

        if len(raw_body) < chunk_end + 2:
            return None

        chunk_data = raw_body[cursor:chunk_end]

        if raw_body[chunk_end:chunk_end + 2] != b"\r\n":
            raise ValueError("Invalid chunk terminator")

        decoded_body.extend(chunk_data)

        chunks.append({
            "size": chunk_size,
            "data": chunk_data,
            "extension": extension,
        })

        cursor = chunk_end + 2