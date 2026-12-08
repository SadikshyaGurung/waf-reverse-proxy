# Custom Web Application Firewall (WAF) & Reverse Proxy

A Python-based, signature-driven Web Application Firewall (WAF) that operates as an inline reverse proxy. It inspects incoming HTTP requests, detects selected SQL Injection (SQLi) and Cross-Site Scripting (XSS) patterns, blocks suspicious requests, and forwards permitted traffic to a backend Flask application.

This project was developed as a practical cybersecurity learning project to explore HTTP request inspection, attack detection, reverse proxy architecture, security logging, and automated testing.

## Architecture

```text
              [ Web Client / Attacker ]
                         |
                         v
              [ WAF Reverse Proxy ]
                    Port 5000
                         |
                Inspect HTTP Request
                         |
                 +-------+-------+
                 |               |
             Malicious         Clean
                 |               |
                 v               v
          [ 403 Forbidden ]  [ Backend App ]
                               Port 8000
                                    |
                                    v
                              [ HTTP Response ]
                                    |
                                    v
                              [ Web Client ]
```

## Features

- **Reverse Proxy:** Intercepts HTTP requests and forwards permitted traffic to a backend Flask application.
- **SQL Injection Detection:** Uses regular-expression signatures to identify selected SQL injection patterns.
- **XSS Detection:** Identifies selected script tags, JavaScript URLs, and suspicious event-handler attributes.
- **Request Normalization:** Decodes URL-encoded input, including repeated decoding up to a configurable limit.
- **Multiple Content Types:** Inspects query parameters, JSON bodies, URL-encoded forms, and multipart form fields.
- **Repeated Parameter Inspection:** Checks repeated form parameters rather than inspecting only one value per key.
- **HTTP Method Support:** Handles GET, POST, PUT, PATCH, DELETE, and OPTIONS requests.
- **Security Logging:** Records allowed requests, blocked requests, and backend errors.
- **Log Rotation:** Uses a rotating log handler to limit log-file size and retain backups.
- **Error Handling:** Handles backend timeouts and connection failures with appropriate gateway responses.
- **Response Header Filtering:** Filters selected hop-by-hop and encoding-related response headers before returning responses to clients.
- **Automated Testing:** Includes regression tests using Python's `unittest` framework and mocked backend requests.

## Technology Stack

- Python
- Flask
- Requests
- Regular Expressions
- Python Logging
- Unittest

## Project Structure

```text
waf-reverse-proxy/
│
├── waf_proxy.py
├── backend_server.py
├── test_waf.py
├── requirements.txt
├── .gitignore
├── README.md
├── SECURITY_LIMITATIONS.md
│
└── logs/
    └── waf_security.log
```

## Installation

**1. Clone the repository**

```bash
git clone https://github.com/SadikshyaGurung/waf-reverse-proxy.git
cd waf-reverse-proxy
```

**2. Create a virtual environment**

```bash
python -m venv venv
```

**3. Activate the environment**

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

**4. Install dependencies**

```bash
pip install -r requirements.txt
```

## Running the Project

The project requires two Flask applications running simultaneously.

**Terminal 1 — Start the backend server**

```bash
python backend_server.py
```

The backend application runs at:

```text
http://127.0.0.1:8000
```

**Terminal 2 — Start the WAF reverse proxy**

```bash
python waf_proxy.py
```

The WAF listens at:

```text
http://127.0.0.1:5000
```

Send HTTP requests to port `5000`. The WAF inspects incoming requests and forwards permitted traffic to the backend on port `8000`.

## Running Automated Tests

Run the test suite from the project directory:

```bash
python -m unittest -v test_waf.py
```

The test suite covers:

- Normal GET request forwarding
- SQL injection detection
- XSS detection
- Double-encoded XSS detection
- Legitimate input handling
- JSON body XSS detection
- URL-encoded form XSS detection
- JSON plus-character preservation
- Repeated form parameter XSS detection
- Legitimate repeated form parameters
- Boolean-based SQL injection detection
- Legitimate text containing the word `and`

## Security Logging

Security events are recorded in:

```text
logs/waf_security.log
```

The log records include:

- Timestamp
- Event severity
- Client IP address
- HTTP method
- Request path
- Detection category for blocked requests

Rotating log files are configured with a maximum size of 1 MB and up to three backup files.

## Security Limitations

This project is an educational WAF prototype and is not intended for production deployment.

Its detection engine relies on regular-expression signatures and does not provide comprehensive protection against all web application attacks.

Additional limitations include:

- Detection rules may produce false positives or miss sophisticated attack variations.
- Multipart file contents are not inspected; only form fields and uploaded-file metadata are checked.
- No
