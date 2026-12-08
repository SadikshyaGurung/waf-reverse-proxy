import re
import requests
import logging
from logging.handlers import RotatingFileHandler
from flask import Flask, request, Response
from urllib.parse import unquote, unquote_plus
app = Flask(__name__)
import os

if not os.path.exists("logs"):
    os.makedirs("logs")

file_handler = RotatingFileHandler(
    "logs/waf_security.log",
    maxBytes=1024 * 1024,
    backupCount=3
)

file_handler.setFormatter(logging.Formatter(
    "%(asctime)s | %(levelname)s | %(message)s"
))

app.logger.addHandler(file_handler)
app.logger.setLevel(logging.INFO)


def normalize_payload(data, max_decodings=3, plus_as_space=False):
    decoder = unquote_plus if plus_as_space else unquote

    for _ in range(max_decodings):
        decoded = decoder(data)

        if decoded == data:
            break

        data = decoded

    return data

def get_inspectable_payload():
    query = request.query_string.decode(
        "utf-8", errors="replace"
    )

    decoded_query = normalize_payload(
        query, plus_as_space=True
    )

    content_type = request.mimetype or ""
    body_parts = []

    if content_type == "application/json":
        data = request.get_json(silent=True)

        def extract_strings(value):
            if isinstance(value, dict):
                for item in value.values():
                    extract_strings(item)

            elif isinstance(value, list):
                for item in value:
                    extract_strings(item)

            elif isinstance(value, str):
                body_parts.append(
                    normalize_payload(value)
                )

        if data is not None:
            extract_strings(data)

    elif content_type == "application/x-www-form-urlencoded":
        request.get_data()

        for key, value in request.form.items(multi=True):
         body_parts.append(
            normalize_payload(key, plus_as_space=True)
          )
        body_parts.append(
            normalize_payload(value, plus_as_space=True)
          )

    elif content_type == "multipart/form-data":
      request.get_data()

      for key, value in request.form.items(multi=True):
        body_parts.append(
            normalize_payload(key, plus_as_space=True)
        )
        body_parts.append(
            normalize_payload(value, plus_as_space=True)
        )

      for key, uploaded_file in request.files.items(multi=True):
        body_parts.append(
            normalize_payload(key, plus_as_space=True)
        )
        body_parts.append(
            normalize_payload(uploaded_file.filename or "")
        )
    else:
        raw_body = request.get_data().decode(
            "utf-8", errors="replace"
        )
        body_parts.append(normalize_payload(raw_body))

    return decoded_query + " " + " ".join(body_parts)


# Target real web server destination
BACKEND_URL = "http://127.0.0.1:8000"

# Signature-based detection patterns (Regex)
SECURITY_RULES = {
    "SQL Injection (SQLi)": [
    r"(\%27)|(\')|(\-\-)|(\%23)|(#)",
    r"(?i)\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION)\b",
    r"(?i)\b(OR|AND)\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?",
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
    combined_payload = get_inspectable_payload()

    detected_attack = inspect_payload(combined_payload) 
    
    if detected_attack:
        app.logger.warning(
     "BLOCKED | IP=%s | METHOD=%s | PATH=%s | ATTACK=%s",
     request.remote_addr,
     request.method,
     request.path,
     detected_attack
     )  
        return Response(
            f"<h1>403 Forbidden</h1><p>WAF Blocked Request: Potential {detected_attack} Detected.</p>",
            status=403
        )

    app.logger.info(
    "ALLOWED | IP=%s | METHOD=%s | PATH=%s",
    request.remote_addr,
    request.method,
    request.path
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
            allow_redirects=False,
            timeout=5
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
    except requests.exceptions.Timeout:
        app.logger.error(
            "BACKEND TIMEOUT | METHOD=%s | PATH=%s",
            request.method,
            request.path
        )
        return Response(
            "<h1>504 Gateway Timeout</h1>",
            status=504
        )

    except requests.exceptions.ConnectionError:
        app.logger.error(
            "BACKEND CONNECTION ERROR | METHOD=%s | PATH=%s",
            request.method,
            request.path
        )
        return Response(
            "<h1>502 Bad Gateway</h1>",
            status=502
        )

    except requests.exceptions.RequestException:
        app.logger.exception(
            "BACKEND REQUEST ERROR | METHOD=%s | PATH=%s",
            request.method,
            request.path
        )
        return Response(
            "<h1>502 Bad Gateway</h1>",
            status=502
        )
if __name__ == '__main__':
    print("[*] WAF Reverse Proxy running on http://127.0.0.1:5000...")
    app.run(port=5000)