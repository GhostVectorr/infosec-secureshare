// Sent Documents page: copy external share links. External file for CSP.
document.querySelectorAll('.copyBtn').forEach(btn=>{
 btn.onclick=async()=>{
  try{await navigator.clipboard.writeText(btn.dataset.link);
    btn.textContent='Copied';}
  catch(e){window.prompt('Copy this link:',btn.dataset.link);}
 };
});
