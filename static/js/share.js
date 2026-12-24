// Public external-link page. No login: the share password is typed here,
// the AES key is derived in this browser (PBKDF2) and the file is decrypted
// locally. The password never leaves the browser. External file so the CSP
// script-src 'self' allows it.
const csrf=document.querySelector('meta[name="csrf-token"]').content;
const openBtn=document.getElementById('openBtn');
const token=openBtn.dataset.token;

async function reportAttempt(success){
 try{
  const r=await fetch('/api/s/'+token+'/attempt',{method:'POST',
   headers:{'Content-Type':'application/json','X-CSRFToken':csrf},
   body:JSON.stringify({success})});
  return await r.json();
 }catch(e){return {};}
}

openBtn.onclick=async()=>{
 const r=document.getElementById('result');
 const pw=document.getElementById('sharePass').value;
 if(!pw){r.innerHTML='<div class="alert alert-danger">Enter the share password first.</div>';return;}
 openBtn.disabled=true;
 r.innerHTML='<div class="alert alert-info">Checking password and decrypting...</div>';
 try{
  const metaRes=await fetch('/api/s/'+token+'/meta');
  const meta=await metaRes.json();
  if(!metaRes.ok) throw new Error(meta.error||'This link is not available.');
  const cipherRes=await fetch('/api/s/'+token+'/payload');
  if(!cipherRes.ok) throw new Error('This link is not available.');
  const cipher=await cipherRes.arrayBuffer();
  let out;
  try{
   out=await decryptExternal(cipher, meta, pw);
  }catch(e){
   const rep=await reportAttempt(false);
   openBtn.disabled=false;
   let msg='Wrong password. The document did not open.';
   if(rep.locked) msg+=' Too many wrong attempts - this link is now locked for 15 minutes.';
   else if(typeof rep.attempts_remaining==='number')
     msg+=' Attempts remaining before lock: '+rep.attempts_remaining+'.';
   r.innerHTML='<div class="alert alert-danger">'+msg+'</div>';
   return;
  }
  await reportAttempt(true);
  r.innerHTML=
   '<div class="alert '+(out.sigOk?'alert-success':'alert-danger')+'">Signature: '+
   (out.sigOk?'VALID - sender verified':'INVALID - do not trust')+'</div>'+
   '<div class="alert '+(out.hashOk?'alert-success':'alert-danger')+'">Integrity: '+
   (out.hashOk?'SHA-256 matches - document not tampered':'HASH MISMATCH - tampered!')+
   '<br><code class="small">Received: '+out.receivedHash+'</code></div>';
  const name=meta.filename.toLowerCase();
  if(name.endsWith('.txt'))
    document.getElementById('preview').textContent=new TextDecoder().decode(out.plain);
  else if(name.endsWith('.pdf')){
    const fr=document.createElement('iframe');
    fr.src=URL.createObjectURL(new Blob([out.plain],{type:'application/pdf'}));
    fr.style.width='100%'; fr.style.height='600px';
    document.getElementById('pdfPreview').appendChild(fr);
  }else{
    document.getElementById('preview').textContent=
      'Preview is not available for this file type in the browser.';
  }
  if(meta.allow_download && out.sigOk && out.hashOk){
    const a=document.createElement('a');
    a.href=URL.createObjectURL(new Blob([out.plain]));
    a.download=meta.filename; a.className='btn btn-success';
    a.textContent='Download document'; r.appendChild(a);
  }else if(!meta.allow_download){
    const p=document.createElement('p');
    p.className='small text-muted mt-2';
    p.textContent='View only: the sender did not allow downloading this document.';
    r.appendChild(p);
  }
 }catch(e){
  openBtn.disabled=false;
  r.innerHTML='<div class="alert alert-danger">'+e.message+'</div>';
 }
};
