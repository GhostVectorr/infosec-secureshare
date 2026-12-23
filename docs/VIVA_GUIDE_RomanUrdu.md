# SecureShare - Demo aur Viva Guide (Roman Urdu)

## Project ek line mein
Ye ek secure document sharing system hai. File browser mein AES-256 se band
hoti hai, chaabi receiver ki RSA public key se band hoti hai, aur sender
digital signature lagata hai. Server ko asal file kabhi nahi milti.

## Demo ke steps (sir ke saamne)
1. Ali se login karo (ali@secureshare.local / Ali@12345), Received kholo,
   sample document par Verify & open, vault passphrase vault123 likho.
   Signature VALID aur SHA-256 match ayega, download kar ke dikhao.
2. Logout, Usman se login (usman@secureshare.local / Usman@123),
   Upload & Share mein ek TXT file Ali ko bhejo, vault vault123.
3. Ali se login kar ke naya document kholo.
4. Usman se Sent mein ja kar Revoke karo, phir Ali se kholne ki koshish
   karo - access band milega.
5. ECDH Demo page par Run dabao - dono taraf same session key ayegi.
6. Admin se login (admin@secureshare.local / Admin@123) - alerts, users aur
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
