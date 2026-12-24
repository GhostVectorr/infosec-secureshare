// Key management page logic. External file so CSP script-src 'self' allows it.
const csrf=document.querySelector('meta[name="csrf-token"]').content;
document.getElementById('rotateBtn').onclick=async()=>{
 const st=document.getElementById('status');
 st.textContent='Generating RSA-3072 keys...';
 try{
  const k=await generateKeys(document.getElementById('vaultPass').value);
  const res=await fetch('/keys/save',{method:'POST',
   headers:{'Content-Type':'application/json','X-CSRFToken':csrf},
   body:JSON.stringify(k)});
  const d=await res.json();
  st.textContent='New keys saved, version '+d.version+'. Reloading...';
  setTimeout(()=>location.reload(),800);
 }catch(e){st.textContent='Failed: '+e.message;}
};
