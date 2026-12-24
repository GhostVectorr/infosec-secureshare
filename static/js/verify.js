// Document verification page logic. External file so CSP script-src 'self'
// allows it. CSRF token from <meta name="csrf-token">; share/document ids
// from the button's data- attributes.
const csrf=document.querySelector('meta[name="csrf-token"]').content;
const openBtn=document.getElementById('openBtn');
const shareId=openBtn.dataset.shareId, documentId=openBtn.dataset.documentId;
async function logEvent(action,success,detail){
 await fetch('/api/log-event',{method:'POST',
  headers:{'Content-Type':'application/json','X-CSRFToken':csrf},
  body:JSON.stringify({action,success,detail,document_id:documentId})});}
openBtn.onclick=async()=>{
 const r=document.getElementById('result');
 if(!document.getElementById('vaultPass').value){
  r.innerHTML='<div class="alert alert-danger">Enter your vault passphrase first.</div>';return;}
 r.innerHTML='<div class="alert alert-info">Verifying signature and decrypting...</div>';
 try{
  const meta=await (await fetch('/api/share/'+shareId+'/meta')).json();
  const vault=await (await fetch('/api/my-vault')).json();
  const keys=await unlockVault(vault.encrypted_private_backup,
    document.getElementById('vaultPass').value);
  const cipher=await (await fetch('/api/share/'+shareId+'/payload')).arrayBuffer();
  const out=await decryptReceived(cipher, meta, keys.encPrivate);
  r.innerHTML=
   '<div class="alert '+(out.sigOk?'alert-success':'alert-danger')+'">Signature: '+
   (out.sigOk?'VALID - sender verified':'INVALID - do not trust')+'</div>'+
   '<div class="alert '+(out.hashOk?'alert-success':'alert-danger')+'">Integrity: '+
   (out.hashOk?'SHA-256 matches - document not tampered':'HASH MISMATCH - tampered!')+
   '<br><code class="small">Received: '+out.receivedHash+'</code></div>';
  await logEvent('verify', out.sigOk && out.hashOk,
    'signature='+(out.sigOk?'valid':'invalid')+' hash='+(out.hashOk?'match':'mismatch'));
  if(meta.filename.endsWith('.txt'))
    document.getElementById('preview').textContent=new TextDecoder().decode(out.plain);
  if(meta.allow_download && out.sigOk && out.hashOk){
    const a=document.createElement('a');
    a.href=URL.createObjectURL(new Blob([out.plain]));
    a.download=meta.filename; a.className='btn btn-success';
    a.textContent='Download authentic document'; r.appendChild(a);
  }
 }catch(e){
  r.innerHTML='<div class="alert alert-danger">Decryption/verification failed: '+
   e.message+'. Wrong vault passphrase, wrong recipient, or tampered document.</div>';
  await logEvent('decrypt-fail', false, e.message);
 }
};
