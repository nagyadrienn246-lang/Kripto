# 4. labor – PKI, CA, hitelesített kézfogás és Encrypt-then-MAC (`README.md`)

Ez a projekt a 3. labor protokolljának biztonsági továbbfejlesztése Java Spring Boot alapon. A rendszer tartalmaz egy önálló tanúsítványkiadót (CA), a KeyServert, két kommunikáló klienst (`naim2486-1`, `naim2486-2`), valamint a támadások tesztelésére szolgáló proxyt (`ProxyService`).

---

## 1. Felépítés

A rendszer 4 fő komponensből áll:

| Komponens | Alapértelmezett port | Feladat |
| :--- | :---: | :--- |
| **CA (Certificate Authority)** | `8080` (vagy konfig szerint) | X.509 v3 kliens tanúsítványok kiadása (`/issue`), gyökértanúsítvány publikálása (`/ca.pem`), friss X.509 v2 CRL generálása (`/crl`), regisztrációs kódok és visszavonások kezelése (`/control/codes`, `/control/revoke`). |
| **KeyServer** | `8082` | Kliensek nevének, URL-jének és PEM tanúsítványának tárolása (`/register`, `/lookup/{client_id}`). Nem ellenőriz semmit. |
| **Kliensek (`ClientService`)** | `8081` (pl. `8081`, `8084`) | Tanúsítványkérés CSR-rel, gyökér ujjlenyomat és CRL ellenőrzés (`CertVerifier`), `TH` és RSA-PSS aláírású kézfogás, HKDF-SHA256 kulcsszármaztatás, Encrypt-then-MAC üzenetváltás. |
| **Támadó proxy (`ProxyService`)** | `8083` | A 5 támadási mód (`passive`, `bitflip`, `downgrade`, `replay`, `impersonate`) szimulálása a `/control/attack` végponton keresztül. |

### Főbb végpontok
* **CA:** `GET /ca.pem`, `POST /issue`, `GET /crl`, `POST /control/codes`, `POST /control/revoke`, `GET /log`
* **KeyServer:** `POST /register`, `GET /lookup/{client_id}`, `GET /log`
* **Kliens:** `POST /control/configure`, `POST /control/start`, `POST /control/verify-cert`, `POST /control/leak`, `POST /inbox`, `GET /log`
* **Proxy:** `POST /control/attack`, `POST /inbox`, `GET /log`

> A `/control/*` és `/log` végpontok `X-Control-Token` fejléccel védettek.

---

## 2. A CA felállításának lépései

A gyökérkulcsot **soha nem** szabad a repóban tárolni. A CA minden újraindításkor ugyanabból a gyökérkulcsból és tanúsítványból dolgozik, hogy az ujjlenyomat állandó maradjon.

### 1. Gyökérkulcs és önaláírt gyökértanúsítvány generálása (OpenSSL)
```bash
# RSA-2048 gyökérkulcs generálása
openssl genrsa -out ca.key 2048

# Önaláírt X.509 v3 gyökértanúsítvány (CA:TRUE, keyCertSign, cRLSign, kritikus)
openssl req -x509 -new -nodes -key ca.key -sha256 -days 365 -out ca.pem \
  -subj "/CN=MyLab4RootCA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
