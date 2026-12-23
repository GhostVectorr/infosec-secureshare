# Lab Guides - SecureShare

## Lab 4: Cryptography and OpenSSL (practical)
Run in a test folder (Windows: install OpenSSL or use Git Bash):
```
openssl genrsa -out private.pem 3072
openssl rsa -in private.pem -pubout -out public.pem
openssl dgst -sha256 document.txt
openssl dgst -sha256 -sign private.pem -out signature.bin document.txt
openssl dgst -sha256 -verify public.pem -signature signature.bin document.txt
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out alice.pem
openssl pkey -in alice.pem -pubout -out alice_pub.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out bob.pem
openssl pkey -in bob.pem -pubout -out bob_pub.pem
openssl pkeyutl -derive -inkey alice.pem -peerkey bob_pub.pem -out alice_secret.bin
openssl pkeyutl -derive -inkey bob.pem -peerkey alice_pub.pem -out bob_secret.bin
```
The two secret files must be identical - that is ECDH key agreement.

## Lab 8: DVWA web security (defensive controls in SecureShare)
Test only on your own local DVWA. Controls demonstrated here:
SQL injection -> SQLAlchemy parameterized queries; XSS -> Jinja autoescaping
+ CSP header; CSRF -> Flask-WTF tokens; broken access control ->
authorization check on every document endpoint; insecure upload ->
extension/size validation and random stored names.

## Lab 9: OS command injection
SecureShare never runs shell commands and never passes uploaded filenames to
a shell. Files are stored under random UUID names. Safe test: upload a file
named `test;calc.txt` - it is treated as data, nothing executes.
Rule: never use shell=True with user input; validate and allow-list input.

## Lab 11: XSS prevention (XAMPP lab concept applied here)
Register with name `<script>alert(1)</script>` - the dashboard shows it as
plain text, not a popup, because Jinja autoescaping encodes output.
CSP header also blocks inline script injection. Test in tests/test_secureshare.py.

## Lab 12: Ransomware simulation (SAFE - dummy files only)
Script: `docs/ransomware_simulation.py`. It creates a `dummy_test_folder`
with dummy .txt files, simulates mass modification by renaming copies inside
that folder only, detects the unusual change count, prints an alert, and
restores from a backup copy made before the simulation.
It never touches real personal files and contains no real ransomware.

## Lab 13: IIS deployment + Wireshark traffic analysis
IIS (Windows): install IIS + URL Rewrite + Application Request Routing,
run SecureShare on 127.0.0.1:5000, create an IIS site with a reverse-proxy
rule to http://127.0.0.1:5000, bind HTTPS with a certificate, open only
443 in Windows Firewall (Lecture 3). Set COOKIE_SECURE=1 in .env.
Wireshark: capture on loopback while using http://127.0.0.1:5000 - HTTP
requests and form fields are readable. Repeat through the HTTPS site -
traffic is TLS-encrypted and contents are not readable. Screenshot checklist:
1) HTTP login packet showing readable fields, 2) HTTPS capture showing TLS
handshake only, 3) IIS site bindings, 4) firewall rule allowing 443 only.

## Firewall configuration (Lecture 3)
Allow inbound 443 (HTTPS) only. Block direct access to port 5000 from the
network; the app binds to 127.0.0.1. Keep database and uploads outside the
web root.
