// Upload & share page logic. External file so CSP script-src 'self' allows it.
// Two modes: (1) registered user - AES key wrapped with receiver RSA key;
// (2) external link - AES key derived from a share password (PBKDF2), link
// copied into WhatsApp/email, password told separately. In both modes the
// file is encrypted in this browser and signed with the sender RSA-PSS key.
const csrf=document.querySelector('meta[name="csrf-token"]').content;
const senderId=parseInt(document.getElementById('shareBtn').dataset.senderId);

function shareMode(){
 return document.querySelector('input[name="shareMode"]:checked').value;
}
function refreshMode(){
 const ext=shareMode()==='external';
 document.getElementById('registeredBox').style.display=ext?'none':'';
 document.getElementById('externalBox').style.display=ext?'':'none';
 document.getElementById('shareBtn').textContent=
   ext?'Encrypt & create link':'Encrypt & share';
}
document.querySelectorAll('input[name="shareMode"]').forEach(r=>
 r.addEventListener('change',refreshMode));
refreshMode();

function commonForm(f,docId,out){
 const fd=new FormData();
 fd.append('csrf_token',csrf);
 fd.append('encrypted_file', new Blob([out.ciphertext]), 'encrypted.bin');
 fd.append('document_id',docId);
 fd.append('title',document.getElementById('title').value||f.name);
 fd.append('description',document.getElementById('desc').value);
 fd.append('original_filename',f.name); fd.append('file_size',f.size);
 fd.append('sha256',out.sha256); fd.append('manifest',out.manifest);
 fd.append('signature',out.signature); fd.append('nonce',out.nonce);
 fd.append('expiry',document.getElementById('expiry').value);
 fd.append('custom_expiry',document.getElementById('customExpiry').value);
 fd.append('allow_download',document.getElementById('allowDownload').value);
 return fd;
}

document.getElementById('shareBtn').onclick=async()=>{
 const st=document.getElementById('status'); const f=document.getElementById('file').files[0];
 const btn=document.getElementById('shareBtn');
 const ext=shareMode()==='external';
 if(!f){st.innerHTML='<span class="text-danger">Choose a file first.</span>';return;}
 if(!document.getElementById('vaultPass').value){
   st.innerHTML='<span class="text-danger">Enter your vault passphrase first.</span>';return;}
 if(ext){
  const p1=document.getElementById('sharePass').value;
  const p2=document.getElementById('sharePass2').value;
  if(p1.length<8){st.innerHTML='<span class="text-danger">Share password must be at least 8 characters.</span>';return;}
  if(p1!==p2){st.innerHTML='<span class="text-danger">Share passwords do not match.</span>';return;}
 }else if(!document.getElementById('recipient').value){
   st.innerHTML='<span class="text-danger">No registered recipient. Use the external link option.</span>';return;
 }
 btn.disabled=true;
 st.innerHTML='<span class="text-primary">Encrypting in browser, please wait...</span>';
 try{
  const vault=await (await fetch('/api/my-vault')).json();
  if(vault.error) throw new Error('You have no active keys. Generate keys first.');
  const keys=await unlockVault(vault.encrypted_private_backup,
    document.getElementById('vaultPass').value);
  const buf=await f.arrayBuffer();
  const docId=crypto.randomUUID();
  if(!ext){
   const rid=document.getElementById('recipient').value;
   const rk=await (await fetch('/api/recipient-key/'+rid)).json();
   const out=await encryptForRecipient(buf, rk.enc_public_key, keys.signPrivate,
     {document_id:docId, sender_id:senderId, recipient_id:parseInt(rid),
      filename:f.name, file_size:f.size});
   const fd=commonForm(f,docId,out);
   fd.append('recipient_id',rid);
   fd.append('wrapped_key',out.wrapped_key);
   const res=await fetch('/documents/share',{method:'POST',body:fd});
   const data=await res.json();
   if(!res.ok) throw new Error(data.error||'Share failed');
   st.innerHTML='<div class="alert alert-success">Document encrypted and shared '+
    'successfully. SHA-256: <code>'+out.sha256+'</code><br>'+
    'Opening Sent Documents...</div>';
   setTimeout(()=>{location.href='/sent?shared=1';},1500);
  }else{
   const label=document.getElementById('recipientLabel').value.trim();
   const out=await encryptForExternal(buf,
     document.getElementById('sharePass').value, keys.signPrivate,
     {document_id:docId, sender_id:senderId, recipient_label:label,
      filename:f.name, file_size:f.size});
   const fd=commonForm(f,docId,out);
   fd.append('salt',out.salt);
   fd.append('recipient_label',label);
   const res=await fetch('/documents/share-external',{method:'POST',body:fd});
   const data=await res.json();
   if(!res.ok) throw new Error(data.error||'Share failed');
   btn.disabled=false;
   st.innerHTML='<div class="alert alert-success">Document encrypted and link '+
    'created successfully. SHA-256: <code>'+out.sha256+'</code></div>';
   const msg='Assalam-o-Alaikum, I have shared a secure document with you: '+
     data.link+' - it is password protected, I will tell you the password separately.';
   const box=document.getElementById('linkBox');
   box.innerHTML=
    '<label class="form-label"><b>Your secure link</b> (send this by WhatsApp or email)</label>'+
    '<div class="input-group"><input class="form-control" id="shareLink" readonly></div>'+
    '<div class="mt-2">'+
    '<button class="btn btn-outline-primary btn-sm" id="copyLinkBtn">Copy link</button> '+
    '<a class="btn btn-success btn-sm" id="waBtn" target="_blank" rel="noopener">Share on WhatsApp</a> '+
    '<a class="btn btn-outline-secondary btn-sm" id="mailBtn">Share by email</a> '+
    '<a class="btn btn-outline-dark btn-sm" href="/sent">Open Sent Documents</a></div>'+
    '<p class="small text-muted mt-2">Tell the share password separately - not in the '+
    'same message. Note: the link opens where this app is reachable. If you are running '+
    'on your laptop (127.0.0.1), the receiver must be on the same Wi-Fi using your '+
    'laptop IP address, or deploy the app online first.</p>';
   document.getElementById('shareLink').value=data.link;
   document.getElementById('waBtn').href='https://wa.me/?text='+encodeURIComponent(msg);
   document.getElementById('mailBtn').href='mailto:?subject='+
     encodeURIComponent('Secure document for you')+'&body='+encodeURIComponent(msg);
   document.getElementById('copyLinkBtn').onclick=async()=>{
     const inp=document.getElementById('shareLink');
     try{await navigator.clipboard.writeText(inp.value);
       document.getElementById('copyLinkBtn').textContent='Copied';}
     catch(e){inp.select();document.execCommand('copy');}
   };
  }
 }catch(e){btn.disabled=false;
  st.innerHTML='<div class="alert alert-danger">Sharing failed: '+e.message+
   ' (wrong vault passphrase?)</div>';}
};
