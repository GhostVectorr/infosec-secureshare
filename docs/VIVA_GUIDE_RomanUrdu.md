# SecureShare - Demo aur Viva Guide (Roman Urdu)

## Project ek line mein
Ye ek secure document sharing system hai. File browser mein AES-256 se band
hoti hai, chaabi receiver ki RSA public key se band hoti hai, aur sender
digital signature lagata hai. Server ko asal file kabhi nahi milti.

## Demo ke steps (sir ke saamne)
Pehle se koi account nahi hai - khud register karna hai.
1. Pehla account register karo (ye khud administrator ban jayega),
   phir dusra account receiver ke liye register karo. Har ek ka apna
   login password aur apna vault passphrase rakho, yaad rakhna.
2. Sender se login karo, Upload & Share mein ek TXT/PDF file receiver
   ko bhejo, apna vault passphrase likh kar sign karo. Hara success
   message ayega.
3. Receiver se login karo, Received kholo, Verify & open par apna vault
   passphrase likho. Signature VALID aur SHA-256 match ayega,
   download kar ke dikhao.
4. External link demo: Upload & Share mein "External link for email /
   WhatsApp" chuno, share password rakho, link copy karo. Private/incognito
   window mein link kholo (login nahi hoga), pehle ghalat password likho -
   file nahi khulegi. Phir sahi password likho - Signature VALID aur
   SHA-256 match ayega. View-only rakha ho to download button nahi ayega.
   Phir Sent Documents se Revoke link karo, link dobara kholo - band milega.
   Bolo: password WhatsApp par nahi, alag se call par bataya jata hai.
5. Sender se Sent mein ja kar registered share bhi Revoke kar ke dikhao.
6. ECDH Demo page par Run dabao - dono taraf same session key ayegi.
7. Administrator wale pehle account se login karo - alerts, users aur
   audit chain INTACT dikhao. Bolo: admin document nahi parh sakta.

## Viva sawal jawab
**Hybrid cryptography kyun?** AES tez hai bari file ke liye, RSA chaabi ko
mehfooz bhejne ke liye. Dono mila kar hybrid kehlata hai.
**AES-GCM kyun?** Ye encryption ke saath tampering bhi pakadta hai,
authentication tag ghalat ho to file khulti hi nahi.
**RSA-OAEP aur RSA-PSS alag kyun?** Ek chaabi band karne ke liye, dusra
signature ke liye. Ek hi chaabi dono kaam ke liye istemal karna ghalat hai.
**SHA-256 kya karta hai?** File ka fingerprint banata hai. Ek harf badlo
to fingerprint badal jata hai, tampering pakri jati hai.
**Server hack ho jaye to?** Sirf band file, band chaabi aur public key
milegi. Asal file aur private key server par hai hi nahi.
**Vault passphrase kya hai?** Private key ko band karne wala password.
PBKDF2 se chaabi banti hai, 150,000 dafa ghumaya jata hai taake guess
karna mushkil ho. Bhool jao aur backup na ho to key gayi.
**Argon2id kyun?** Login password ko mehfooz rakhne ke liye, ye jaan
boojh kar slow hai taake chor lakhon guess na kar sake.
**ECDH kya hai?** Do log khule mein public key badal kar khufiya chaabi
bana lete hain, chaabi khud kabhi bheji nahi jati.
**Revocation ki limit?** Aage ka access band hota hai, jo file pehle
download ho gayi woh wapas nahi aati.
**Admin kya dekh sakta hai?** Users, alerts, logs. Document aur private
key nahi, kyun ke woh encrypted hain aur vault passphrase sirf user ke paas hai.
**Audit log hash-linked kyun?** Har event pichle ke hash se juda hai.
Purana record badlo to chain toot jati hai aur pata chal jata hai.
**Kerberos asal hai?** Nahi sir, ye educational simulation hai. Asal system
login session aur role-based access control istemal karta hai.

**External link kya hai, account ke baghair file kese khulti hai?**
Receiver ka account nahi hota, is liye us ki RSA key bhi nahi hoti. Sender
ek share password rakhta hai, browser PBKDF2 (150,000 dafa) se us password
se AES key banata hai aur file band kar deta hai. Link WhatsApp ya email par
jata hai, password alag se call par bataya jata hai. Jab tak password nahi
milta file nahi khulti. Password server par kabhi nahi jata aur store bhi
nahi hota, sirf salt store hota hai.
**Link kisi aur ko mil jaye to?** Link lamba random token hai, guess nahi
hota. Mil bhi jaye to password ke baghair file nahi khulti. Das ghalat
password par link 15 minute lock ho jata hai aur admin ko alert jata hai.
**View-only ka matlab?** Receiver file browser mein dekh sakta hai lekin
download button nahi ata. Sach ye hai ke screenshot phir bhi liya ja sakta
hai, ye DRM nahi hai.
**External link par signature kese check hota hai?** Manifest sender ki
RSA-PSS key se sign hota hai, receiver ke browser mein signature aur
SHA-256 dono check hote hain, bilkul registered sharing ki tarah.
**Link phone par kyun nahi khulta jab laptop par chal raha ho?** 127.0.0.1
sirf usi computer ka address hai. Receiver ke phone ke liye app online
deploy honi chahiye, ya dono same Wi-Fi par hon aur link mein laptop ka IP
ho.
