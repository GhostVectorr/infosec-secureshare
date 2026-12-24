// ECDH demonstration page logic. External file so CSP script-src 'self'
// allows it. Uses b64/enc/sha256Hex helpers from crypto.js.
document.getElementById('runBtn').onclick=async()=>{
 const algo={name:'ECDH',namedCurve:'P-256'};
 const sender=await crypto.subtle.generateKey(algo,true,['deriveBits']);
 const receiver=await crypto.subtle.generateKey(algo,true,['deriveBits']);
 const sPub=b64(await crypto.subtle.exportKey('spki',sender.publicKey));
 const rPub=b64(await crypto.subtle.exportKey('spki',receiver.publicKey));
 const sSecret=await crypto.subtle.deriveBits({name:'ECDH',public:receiver.publicKey},
   sender.privateKey,256);
 const rSecret=await crypto.subtle.deriveBits({name:'ECDH',public:sender.publicKey},
   receiver.privateKey,256);
 async function hkdf(secret){
   const base=await crypto.subtle.importKey('raw',secret,'HKDF',false,['deriveBits']);
   return crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',
     salt:new Uint8Array(16),info:enc.encode('SecureShare session')},base,256);}
 const sKey=await hkdf(sSecret), rKey=await hkdf(rSecret);
 const match=(await sha256Hex(sKey))===(await sha256Hex(rKey));
 document.getElementById('out').innerHTML=
  '<p><b>Sender public key:</b><br><code class="small">'+sPub.slice(0,90)+'...</code></p>'+
  '<p><b>Receiver public key:</b><br><code class="small">'+rPub.slice(0,90)+'...</code></p>'+
  '<p><b>Sender shared secret SHA-256:</b> <code class="small">'+await sha256Hex(sSecret)+'</code></p>'+
  '<p><b>Receiver shared secret SHA-256:</b> <code class="small">'+await sha256Hex(rSecret)+'</code></p>'+
  '<p><b>Session key (HKDF) SHA-256:</b> <code class="small">'+await sha256Hex(sKey)+'</code></p>'+
  '<div class="alert '+(match?'alert-success':'alert-danger')+'">'+
  (match?'SUCCESS: both sides derived the same session key without sending the secret.'
        :'FAILED: keys do not match.')+'</div>';
};
