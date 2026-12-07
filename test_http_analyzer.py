
from http_analyzer import analyze_http_payload

payload = b"Hello Network-Call! This is normal TCP data."

result = analyze_http_payload(payload)

print(result)
