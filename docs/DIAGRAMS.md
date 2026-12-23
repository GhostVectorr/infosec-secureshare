# Diagrams (Mermaid - paste into mermaid.live to render)

## Architecture
```mermaid
flowchart LR
  S[Sender Browser<br/>AES-GCM, RSA-OAEP, RSA-PSS, SHA-256] -->|encrypted file + wrapped key + signature| F[Flask Server]
  F --> DB[(SQLite<br/>users, keys, shares, logs)]
  F --> FS[Encrypted files folder]
  R[Receiver Browser<br/>unlock vault, decrypt, verify] -->|login + request| F
  F -->|encrypted file + wrapped key| R
  A[Admin Browser<br/>monitor only] --> F
```

## Cryptographic workflow
```mermaid
sequenceDiagram
  participant S as Sender browser
  participant Server
  participant R as Receiver browser
  S->>S: SHA-256(file)
  S->>S: AES-256-GCM encrypt file (random key + nonce)
  S->>S: RSA-OAEP wrap AES key with receiver public key
  S->>S: RSA-PSS sign manifest (hash, names, size, time)
  S->>Server: ciphertext + wrapped key + signature + manifest
  R->>Server: login, request document
  Server->>R: ciphertext + wrapped key + signature
  R->>R: unlock private key with vault passphrase
  R->>R: RSA-OAEP unwrap AES key, AES-GCM decrypt
  R->>R: verify RSA-PSS signature + compare SHA-256
```

## Database ER diagram
```mermaid
erDiagram
  USER ||--o{ USER_KEY : has
  USER ||--o{ DOCUMENT : sends
  DOCUMENT ||--o{ SHARE : shared_via
  USER ||--o{ SHARE : receives
  USER ||--o{ ACCESS_LOG : creates
  AUDIT_EVENT }o--|| AUDIT_EVENT : hash_linked_to_previous
  USER { int id PK; string email; string password_hash; string role }
  USER_KEY { int id PK; int user_id FK; text enc_public_key; text sign_public_key; text encrypted_private_backup; int version; bool revoked }
  DOCUMENT { string id PK; int sender_id FK; string sha256; text manifest; text signature; string encrypted_path }
  SHARE { int id PK; string document_id FK; int recipient_id FK; text wrapped_key; bool allow_download; datetime expires_at; bool revoked }
  ACCESS_LOG { int id PK; int user_id; string action; bool success }
  SECURITY_ALERT { int id PK; string kind; string severity }
  AUDIT_EVENT { int id PK; string actor; string event; string prev_hash; string event_hash }
```
