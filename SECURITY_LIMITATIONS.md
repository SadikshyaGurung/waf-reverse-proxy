# Security Limitations

## Overview

This project is an educational, signature-based Web Application Firewall (WAF) built using Python and Flask. It operates as a reverse proxy and inspects incoming HTTP requests for selected SQL Injection (SQLi) and Cross-Site Scripting (XSS) patterns.

The implementation demonstrates basic request inspection, payload normalization, attack detection, request blocking, security logging, and backend forwarding.

It is not intended to replace a production-grade Web Application Firewall.

## 1. Signature-Based Detection

The WAF relies on predefined regular-expression patterns to identify suspicious requests.

**Limitations:**
- It can detect only attack patterns covered by its configured rules.
- New or obfuscated attack variations may bypass detection.
- Some legitimate requests may trigger false positives.
- It does not use behavioral analysis, machine learning, or a comprehensive attack detection engine.

## 2. Request Inspection

The WAF inspects:
- URL query parameters
- JSON request bodies
- URL-encoded form fields
- Multipart form fields
- Multipart file field names and filenames

**Limitations:**
- The contents of uploaded files are not inspected.
- Binary request bodies are not comprehensively analyzed.
- Request normalization uses a bounded number of decoding rounds, so unusual encoding schemes may not be detected.

## 3. SQL Injection Detection

SQL injection detection uses regular-expression signatures for selected SQL keywords, quotes, comments, and boolean-based conditions.

**Limitations:**
- It does not parse SQL syntax or understand application-specific database queries.
- It cannot guarantee detection of all SQL injection techniques.
- Legitimate text may resemble suspicious patterns.

Applications should use parameterized database queries and appropriate input handling rather than relying on the WAF alone.

## 4. Cross-Site Scripting Detection

XSS detection checks for selected script tags, JavaScript URLs, and suspicious event-handler attributes.

**Limitations:**
- It does not cover every possible XSS payload or browser parsing behavior.
- It does not perform comprehensive HTML or JavaScript context analysis.
- It does not replace output encoding, input handling, or Content Security Policy controls.

## 5. Transport Security

The current implementation uses local HTTP communication between the client, WAF, and backend.

**Limitations:**
- HTTPS/TLS termination and certificate management are not implemented.
- Production deployment would require an appropriately configured secure transport layer.

## 6. Access Control and Traffic Management

The current project does not implement:
- User authentication or authorization.
- Rate limiting.
- IP reputation analysis.
- Distributed denial-of-service protection.

These controls would be necessary considerations in a production environment.

## 7. File Upload Security

The WAF inspects multipart text fields and uploaded-file metadata, including filenames.

**Limitations:**
- Actual uploaded file contents are not scanned.
- No antivirus, malware detection, or file-type validation system is included.

File upload security must be handled separately by the backend application.

## 8. Logging and Monitoring

The project records allowed requests, blocked requests, and backend errors using rotating log files.

**Limitations:**
- It does not include a centralized monitoring platform or SIEM integration.
- It does not provide automated incident response or alert notifications.
- Log access control and long-term retention are not implemented.

## 9. Production Readiness

This project is a learning prototype and has not undergone a comprehensive security audit, penetration test, or production performance assessment.

It should not be deployed as the sole security control protecting a public-facing application.

## Conclusion

The project demonstrates foundational WAF concepts, including HTTP request inspection, signature-based detection, reverse proxy forwarding, security event logging, and automated regression testing.

Understanding these limitations is essential when evaluating the effectiveness of a security control and identifying areas for future improvement.
