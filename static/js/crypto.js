// SecureShare browser cryptography - Web Crypto API only, no home-made crypto.
// AES-256-GCM encrypts the file, RSA-OAEP protects the AES key,
// RSA-PSS signs the manifest, SHA-256 fingerprints the file.
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0)).buffer;
async function sha256Hex(buf){const h=await crypto.subtle.digest('SHA-256',buf);
  return [...new Uint8Array(h)].map(x=>x.toString(16).padStart(2,'0')).join('');}

async function vaultKey(passphrase, salt){
  const base = await crypto.subtle.importKey('raw', enc.encode(passphrase),
    'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {name:'PBKDF2', salt, iterations:150000, hash:'SHA-256'},
    base, {name:'AES-GCM', length:256}, false, ['encrypt','decrypt']);
}

// Generate TWO separate RSA-3072 pairs: one for encryption, one for signing.
async function generateKeys(vaultPassphrase){
  const encPair = await crypto.subtle.generateKey(
    {name:'RSA-OAEP', modulusLength:3072, publicExponent:new Uint8Array([1,0,1]),
     hash:'SHA-256'}, true, ['encrypt','decrypt']);
  const signPair = await crypto.subtle.generateKey(
    {name:'RSA-PSS', modulusLength:3072, publicExponent:new Uint8Array([1,0,1]),
     hash:'SHA-256'}, true, ['sign','verify']);
  const plain = JSON.stringify({
    enc_private: b64(await crypto.subtle.exportKey('pkcs8', encPair.privateKey)),
    sign_private: b64(await crypto.subtle.exportKey('pkcs8', signPair.privateKey))});
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({name:'AES-GCM', iv},
    await vaultKey(vaultPassphrase, salt), enc.encode(plain));
  return {
    enc_public_key: b64(await crypto.subtle.exportKey('spki', encPair.publicKey)),
    sign_public_key: b64(await crypto.subtle.exportKey('spki', signPair.publicKey)),
    encrypted_private_backup: JSON.stringify({salt:b64(salt), iv:b64(iv), data:b64(data)})
  };
}

// Unlock the encrypted private-key backup with the vault passphrase.
async function unlockVault(backupJson, passphrase){
  const b = JSON.parse(backupJson);
  const plain = await crypto.subtle.decrypt(
    {name:'AES-GCM', iv:unb64(b.iv)},
    await vaultKey(passphrase, unb64(b.salt)), unb64(b.data)); // throws if wrong
  const keys = JSON.parse(dec.decode(plain));
  return {
    encPrivate: await crypto.subtle.importKey('pkcs8', unb64(keys.enc_private),
      {name:'RSA-OAEP', hash:'SHA-256'}, false, ['decrypt']),
    signPrivate: await crypto.subtle.importKey('pkcs8', unb64(keys.sign_private),
      {name:'RSA-PSS', hash:'SHA-256'}, false, ['sign'])
  };
}

async function importEncPublic(spki){return crypto.subtle.importKey('spki',unb64(spki),
  {name:'RSA-OAEP',hash:'SHA-256'},false,['encrypt']);}
async function importSignPublic(spki){return crypto.subtle.importKey('spki',unb64(spki),
  {name:'RSA-PSS',hash:'SHA-256'},false,['verify']);}

// Full sender flow: hash -> AES encrypt -> wrap key -> sign manifest.
async function encryptForRecipient(fileBuf, recipientPubSpki, signPrivate, meta){
  const sha = await sha256Hex(fileBuf);
  const aesKey = await crypto.subtle.generateKey({name:'AES-GCM',length:256},
    true, ['encrypt','decrypt']);
  const nonce = crypto.getRandomValues(new Uint8Array(12)); // 96-bit nonce
  const ciphertext = await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce}, aesKey, fileBuf);
  const rawAes = await crypto.subtle.exportKey('raw', aesKey);
  const wrapped = await crypto.subtle.encrypt({name:'RSA-OAEP'},
    await importEncPublic(recipientPubSpki), rawAes);
  const manifest = JSON.stringify({document_id:meta.document_id, sender_id:meta.sender_id,
    recipient_id:meta.recipient_id, filename:meta.filename, file_size:meta.file_size,
    created_at:new Date().toISOString(), sha256:sha});
  const signature = await crypto.subtle.sign({name:'RSA-PSS',saltLength:32},
    signPrivate, enc.encode(manifest));
  return {ciphertext, nonce:b64(nonce), wrapped_key:b64(wrapped),
          manifest, signature:b64(signature), sha256:sha};
}

// Full receiver flow: verify signature -> unwrap key -> decrypt -> hash check.
async function decryptReceived(ciphertext, meta, encPrivate){
  const sigOk = await crypto.subtle.verify({name:'RSA-PSS',saltLength:32},
    await importSignPublic(meta.sender_sign_public_key),
    unb64(meta.signature), enc.encode(meta.manifest));
  const rawAes = await crypto.subtle.decrypt({name:'RSA-OAEP'}, encPrivate,
    unb64(meta.wrapped_key)); // throws for wrong recipient
  const aesKey = await crypto.subtle.importKey('raw', rawAes,
    {name:'AES-GCM'}, false, ['decrypt']);
  const plain = await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(meta.nonce)},
    aesKey, ciphertext); // throws if tampered (GCM tag)
  const receivedHash = await sha256Hex(plain);
  return {plain, sigOk, receivedHash, hashOk: receivedHash === meta.sha256};
}

// External link sharing: receiver has NO account and NO RSA key pair, so
// the AES key is derived from a share password the sender chooses and
// tells the receiver separately (call / in person - not in the same
// WhatsApp message as the link). PBKDF2 150,000 iterations + random salt
// makes password guessing slow. The manifest is still signed with the
// sender's RSA-PSS key, so the receiver can verify who sent the file.
async function encryptForExternal(fileBuf, sharePassword, signPrivate, meta){
  const sha = await sha256Hex(fileBuf);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const aesKey = await vaultKey(sharePassword, salt); // PBKDF2 -> AES-256
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce}, aesKey, fileBuf);
  const manifest = JSON.stringify({document_id:meta.document_id, sender_id:meta.sender_id,
    recipient:'external-link', recipient_label:meta.recipient_label||'',
    filename:meta.filename, file_size:meta.file_size,
    created_at:new Date().toISOString(), sha256:sha});
  const signature = await crypto.subtle.sign({name:'RSA-PSS',saltLength:32},
    signPrivate, enc.encode(manifest));
  return {ciphertext, nonce:b64(nonce), salt:b64(salt),
          manifest, signature:b64(signature), sha256:sha};
}

// Receiver side (public link page, no login): verify sender signature,
// derive the key from the typed password, decrypt. A wrong password makes
// AES-GCM decryption throw - the file simply does not open.
async function decryptExternal(ciphertext, meta, sharePassword){
  const sigOk = await crypto.subtle.verify({name:'RSA-PSS',saltLength:32},
    await importSignPublic(meta.sender_sign_public_key),
    unb64(meta.signature), enc.encode(meta.manifest));
  const aesKey = await vaultKey(sharePassword, unb64(meta.salt));
  const plain = await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(meta.nonce)},
    aesKey, ciphertext); // throws if password wrong or file tampered
  const receivedHash = await sha256Hex(plain);
  return {plain, sigOk, receivedHash, hashOk: receivedHash === meta.sha256};
}
