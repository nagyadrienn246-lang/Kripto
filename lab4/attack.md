# 4. labor – Támadások és védelmi mechanizmusok (`ATTACKS.md`)

Ez a dokumentum összefoglalja a 3. laborban alkalmazott, valamint a 4. laborban bevezetett támadási módokat, a támadó proxy (`ProxyService`) működését, és azt, hogy a 4. labor új védelmi mechanizmusai (X.509 tanúsítványok, CRL, RSA-PSS kézfogás-aláírás, HKDF-SHA256, Encrypt-then-MAC, üzenetszámláló) hogyan és miért állították meg őket.

---

## 1. Passzív MITM (`passive`)

### Mit tett a proxy?
- A proxy saját RSA-2048 kulcspárt generált (`modifyAfterConfigure`).
- Az áldozatok nevére (`naim2486-1`, `naim2486-2`) önaláírt, hamis X.509 tanúsítványokat állított ki (`generateSelfSignedCertPem`).
- Felülírta a KeyServer bejegyzéseit a saját URL-jével és a hamis tanúsítványokkal (`POST /register`).

### Melyik ellenőrzés állította meg, és miért?
- **Ellenőrzés:** Partner tanúsítvány ellenőrzése a kézfogás előtt (`CertVerifier`).
- **Indok (`reason`):** `bad_signature`
- **Magyarázat:** A KeyServer továbbra sem ellenőriz semmit, de a kliens a `lookup` után letölti a gyökértanúsítványt (amelynek ujjlenyomatát a megbízható csatornán kapott `ca_fingerprint`-hez hasonlítja), és ellenőrzi a partner tanúsítványának kiadóját és aláírását. Mivel a proxy önaláírt tanúsítványát nem a CA gyökérkulcsa írta alá, a kliens még a `hello` elküldése előtt megszakítja a kapcsolatot.

---

## 2. CBC Bitflipping (`bitflip`)

### Mit tett a proxy?
- A proxy nem cserélte le a tanúsítványokat (a valódi kliens tanúsítványokat hagyta meg a KeyServerben), csak az URL-eket írta át saját magára (`regist`).
- A `hello`, `ack` és `halfsecret` üzeneteket változatlanul továbbította.
- Az első `msg` üzenetnél (utalás) a `base64` dekódolt payloadon az ismert plaintext (`original_amount`) és a célösszeg (`target_amount`) XOR-maszkjával átbillentette a ciphertext bájtjait (`payloadBytes[i + 7] ^= origBytes[i] ^ targetBytes[i]`).

### Melyik ellenőrzés állította meg, és miért?
- **Ellenőrzés:** Encrypt-then-MAC (HMAC-SHA256) ellenőrzése visszafejtés előtt.
- **Indok:** `MAC hiba`
- **Magyarázat:** A 4. laborban a titkosított üzenetek `base64(ctr || IV || C || tag)` formátumban mennek, ahol a `tag` a HKDF-SHA256-tal származtatott `k_mac` kulccsal készül: `HMAC-SHA256(k_mac, LP(type) || LP(session_id) || ctr || IV || C)`. A fogadó konstans idejű összehasonlítással (`MessageDigest.isEqual`) ellenőrzi a `tag`-et. Mivel a proxy módosította a `C` (ciphertext) bájtjait, de nem ismeri a `k_mac` kulcsot, a `tag` nem egyezik, és a fogadó visszafejtés nélkül eldobja az üzenetet.

---

## 3. Downgrade (`downgrade`)

### Mit tett a proxy?
- A proxy csak az URL-eket írta át a KeyServerben, a valódi tanúsítványokat meghagyta.
- A `hello` üzenet fogadásakor kinyerte a JSON payloadot, és leszűkítette az `algorithms` listát az utolsó (gyengébb/egyetlen) elemre.
- Az `ack` és a `halfsecret` üzeneteket módosítás nélkül továbbította.

### Melyik ellenőrzés állította meg, és miért?
- **Ellenőrzés:** A teljes kézfogás-hash (`TH`) feletti RSA-PSS aláírás (`sig_A`) ellenőrzése a `halfsecret` lépésnél.
- **Indok:** Érvénytelen RSA-PSS aláírás (`sig_A`).
- **Magyarázat:** A kezdeményező (`A`) az eredeti, nem módosított `hello_payload` alapján számítja ki a `TH`-t, és arra számolja ki a `sig_A = Sign_A(LP("lab4-A") || TH || LP(enc_A))` aláírást. A fogadó (`B`) viszont a proxy által megcsonkított `hello_payload`-ot kapta meg, ezért teljesen más `TH`-t számít. Ennek következtében a `sig_A` ellenőrzése elbukik a `halfsecret`-nél, a fogadó megszakítja a sessiont, és az üzenetváltás el sem indul.

### Naplórészletek
**Proxy:**
```text
2026-12-29T18:45:01.085873100, proxy , session_id: 53a58fb0ce757a3e,event: downgrade: hello algoritmuslista lecsokkentve -> {"algorithms":[{"cipher":"AES-256","blocksize":16,"mode":"CBC","padding":"SF"}],"nonce":"KH016SH9DmF8z9VB976FUO/0HPzzBvweZTNWUbSp0f8="}
2026-12-29T18:45:01.756854100, proxy , session_id: 53a58fb0ce757a3e,event: tovabbitva neki: naim2486-1
2026-12-29T18:45:01.829186800, proxy , session_id: 53a58fb0ce757a3e,event: chosen algoritmus kinyerve, tovabbitva neki: naim2486-2
