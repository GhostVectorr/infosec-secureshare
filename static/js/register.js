// Registration page logic. External file (not inline) so the strict
// Content-Security-Policy script-src 'self' allows it to run.
document.getElementById('regForm').addEventListener('submit', async e=>{
  e.preventDefault();
  const st=document.getElementById('regStatus');
  st.textContent='Generating RSA-3072 keys in your browser, please wait...';
  document.getElementById('regBtn').disabled=true;
  try{
    const k=await generateKeys(document.getElementById('vaultPass').value);
    document.getElementById('encPub').value=k.enc_public_key;
    document.getElementById('signPub').value=k.sign_public_key;
    document.getElementById('backup').value=k.encrypted_private_backup;
    e.target.submit();
  }catch(err){st.textContent='Key generation failed: '+err.message;
    document.getElementById('regBtn').disabled=false;}
});
