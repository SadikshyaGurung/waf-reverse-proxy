import re
import requests
from flask import Flask, request, Response
from urllib.parse import unquote_plus
from urllib.parse import unquote_plus

def normalize_payload(data, max_decodings=3):
    for _ in range(max_decodings):
        decoded = unquote_plus(data)

        if decoded == data:
            break

        data = decoded

    return data

app = Flask(__name__)

# Target real web server destination
BACKEND_URL = "http://127.0.0.1:8000"

# Signature-based detection patterns (Regex)
SECURITY_RULES = {
    "SQL Injection (SQLi)": [
        r"(\%27)|(\')|(\-\-)|(\%23)|(#)",
        r"(?i)\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|OR|AND)\b",
    ],
    "Cross-Site Scripting (XSS)": [
        r"(?i)<script.*?>.*?</script>",
        r"(?i)javascript\s*:",
        r"(?i)onerror\s*=",
        r"(?i)onload\s*=",
    ]
}

def inspect_payload(data_str):
    """Scans input string against security rules."""
    if not data_str:
        return None
    
    for attack_type, patterns in SECURITY_RULES.items():
        for pattern in patterns:
            if re.search(pattern, data_str):
                return attack_type
    return None

@app.route('/', defaults={'path': ''},
           methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'],
           provide_automatic_options=False)

@app.route('/<path:path>',
           methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'],
           provide_automatic_options=False)
def waf_middleware(path):
    query_string = request.query_string.decode('utf-8', errors='ignore')
    body_data = request.get_data().decode('utf-8', errors='ignore')

    decoded_query = normalize_payload(query_string)
    decoded_body = normalize_payload(body_data)

    combined_payload = f"{decoded_query} {decoded_body}"

    detected_attack = inspect_payload(combined_payload) 
    
    if detected_attack:
        print(f"[!] [WAF BLOCK] Detected {detected_attack} attempt from {request.remote_addr}")
        return Response(
            f"<h1>403 Forbidden</h1><p>WAF Blocked Request: Potential {detected_attack} Detected.</p>",
            status=403
        )

    # 3. Forward clean traffic to Backend Server
    backend_req_url = f"{BACKEND_URL}/{path}"
    print(f"[DEBUG] Incoming query: {request.query_string}")
    print(f"[DEBUG] Backend URL: {backend_req_url}")

    if request.query_string:
     query_string = request.query_string.decode("latin-1")
     backend_req_url = f"{backend_req_url}?{query_string}"
     print(f"[+] [WAF PASS] Forwarding clean request to: {backend_req_url}")
    
    try:
        resp = requests.request(
            method=request.method,
            url=backend_req_url,
            headers={k: v for k, v in request.headers if k != 'Host'},
            data=request.get_data(),
            cookies=request.cookies,
            allow_redirects=False
        )
        excluded_headers = {
        'content-length',
        'transfer-encoding',
        'connection',
        'keep-alive',
        'proxy-authenticate',
        'proxy-authorization',
        'te',
        'trailers',
        'upgrade',
         'content-encoding'
         }

        response_headers = [
         (name, value)
         for name, value in resp.headers.items()
         if name.lower() not in excluded_headers
         ]

        return Response(
         resp.content,
         status=resp.status_code,
         headers=response_headers
         )   
    except requests.exceptions.ConnectionError:
        return Response("<h1>502 Bad Gateway</h1><p>Backend application unreachable.</p>", status=502)

if __name__ == '__main__':
    print("[*] WAF Reverse Proxy running on http://127.0.0.1:5000...")
    app.run(port=5000)