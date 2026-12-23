# Lecture Mapping - SecureShare

| Lecture | Topic | Where it is in SecureShare |
|---|---|---|
| 1 | Basic Security Concepts, Attacks, Cryptographic Tools | Confidentiality (AES+RSA), Integrity (SHA-256+signature), Availability (expiry/revocation controls), protection against unauthorized access and tampering |
| 2 | IDS, Malicious Software, Network Security | Rule-based security monitoring: failed-login lockout, unauthorized/expired access alerts, repeated decrypt-fail alerts, hash-linked audit log. Safe ransomware-behaviour simulation in LAB_GUIDES (dummy folder only) |
| 3 | Firewall | Deployment guide: only port 443 open, app port closed to internet, reverse proxy (LAB_GUIDES) |
| 4 | Ethics | Only authorized recipients can open documents; privacy by design (server cannot read documents); consent via sharing permissions; auditability |
| 5 | Public-Key Cryptography and RSA | RSA-3072 key pairs, RSA-OAEP wraps the AES key for the receiver |
| 6 | Diffie-Hellman Key Exchange | Working ECDH P-256 demo page with HKDF-SHA-256 session key |
| 7 | Digital Signatures | RSA-PSS signature on the document manifest, verified by receiver, key fingerprint shown |
| 8 | Cryptographic Hash Functions | SHA-256 document fingerprint before/after, tampering detection |
| 9 | Key Management and Distribution | Browser key generation, public-key registration, fingerprints, encrypted private-key backup, rotation, revocation |
| 10 | Authentication, Access Control, Kerberos | Argon2id login, lockout, optional TOTP 2FA, role-based access control, Kerberos ticket-flow educational simulation on ECDH page |

Lab tasks: Lab 4 OpenSSL, Lab 8 DVWA defensive controls, Lab 9 command
injection, Lab 11 XSS, Lab 12 ransomware simulation, Lab 13 IIS/Wireshark -
see LAB_GUIDES.md. Lab 3, 6 and 10 topics were not supplied, so they are not
invented here; the modules above can be mapped once topics are confirmed.
