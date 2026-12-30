# DEPLOY.md – Lab 4 kitelepítés és futtatási útmutató

## 1. Kitelepített szolgáltatások (Render)

| Szolgáltatás | URL | Megjegyzés |
| :--- | :--- | :--- |
| **CA** | https://ca-grw8.onrender.com | Tanúsítványkiadó (`/ca.pem`, `/issue`, `/revoke`, `/crl`) |
| **KeyServer** | https://keyserver-nxvy.onrender.com | Kulcsszerver (`/register`, `/lookup/{id}`) |
| **Client 1 (`naim2486-1`)** | https://client1-b4tr.onrender.com | Kliens 1 |
| **Client 2 (`naim2486-2`)** | https://client2-tkl9.onrender.com | Kliens 2 |
| **Proxy (támadó)** | https://proxy-yjl5.onrender.com | MITM / downgrade / impersonate proxy |

---

## 2. Környezeti változók (Render Environment)

Minden szolgáltatásban a **Settings → Environment** fülön állítsd be:

* **Minden szolgáltatásnál:**
  * `CONTROL_TOKEN` = `<CONTROL_TOKEN>` (a `/control/*` és `/log` végpontokat védő `X-Control-Token`)
* **CA (`ca-grw8`) extra változói:**
  * `CA_CERT_B64` = a `ca.pem` Base64-kódolva, sortörés nélkül
  * `CA_KEY_B64` = a `ca.key` Base64-kódolva, sortörés nélkül
* **Kliensek és Proxy:**
  * A `public.url=${PUBLIC_URL:${RENDER_EXTERNAL_URL:http://localhost:8080}}` beállítás miatt a Render automatikusan átadja a saját publikus HTTPS URL-jét (`RENDER_EXTERNAL_URL`), ezért a `PUBLIC_URL`-t nem kötelező külön felvenni.

---

## 3. Docker build beállítások Renderen

Minden szolgáltatásnál (**Settings → Build & Deploy**):

* **Auto-Deploy:** `Off` (a GitHub Actions deploy hook indítja a frissítést, miután a build és a tesztek zöldek).
* **Dockerfile Path:** az adott modul saját útvonala (pl. `ca/DockerFile`, `keyServer/DockerFile`, stb. — kis- és nagybetűre pontosan!).

---

## 4. CI/CD (GitHub Actions)

* A workflow fájl helye a repó gyökerében: `.github/workflows/ci-cd.yml`
* Minden `push` után:
  1. `build-and-test`: lefuttatja a `./gradlew build --no-daemon` parancsot (`lab4` mappában), az `@Tag("integration")` tesztek nélkül.
  2. `deploy-to-render`: sikeres build után meghívja a **GitHub Secrets**-ben tárolt Render Deploy Hook URL-eket:
     * `RENDER_DEPLOY_HOOK_CA`
     * `RENDER_DEPLOY_HOOK_KEYSERVER`
     * `RENDER_DEPLOY_HOOK_CLIENT1`
     * `RENDER_DEPLOY_HOOK_CLIENT2`
     * `RENDER_DEPLOY_HOOK_PROXY`

---

## 5. Gyors ellenőrzés (Smoke Test)

> Az ingyenes Render szolgáltatások alvásból 30–60 mp alatt ébrednek fel az első kérésre.

```bash
# CA gyökértanúsítvány letöltése
curl -i [https://ca-grw8.onrender.com/ca.pem](https://ca-grw8.onrender.com/ca.pem)

# Logok lekérdezése (a valódi tokennel)
curl -H "X-Control-Token: <CONTROL_TOKEN>" [https://client1-b4tr.onrender.com/log](https://client1-b4tr.onrender.com/log)
curl -H "X-Control-Token: <CONTROL_TOKEN>" [https://client2-tkl9.onrender.com/log](https://client2-tkl9.onrender.com/log)
curl -H "X-Control-Token: <CONTROL_TOKEN>" [https://keyserver-nxvy.onrender.com/log](https://keyserver-nxvy.onrender.com/log)
curl -H "X-Control-Token: <CONTROL_TOKEN>" [https://proxy-yjl5.onrender.com/log](https://proxy-yjl5.onrender.com/log)
