# Telepítési dokumentáció (Deployment)

## 1. Infrastruktúra és szolgáltatások
A rendszer komponensei konténerizált (Docker) formában a **Render.com** felhőszolgáltatón (Web Service, Free tier) futnak, nyilvános HTTPS végpontokkal:

* **KeyServer:** `https://keyserver-e51z.onrender.com`
* **Client 1 (`naim2486-1`):** `https://client1-7fhh.onrender.com`
* **Client 2 (`naim2486-2`):** `https://client2-5fia.onrender.com`
* **MITM Proxy:** `https://proxy-5sy1.onrender.com`

## 2. Build és konténerizáció
* Minden szolgáltatás saját `Dockerfile`-lal rendelkezik a `lab3/` almappáiban (`keyServer`, `clientA`, `proxy`).
* A Docker build kontextusa a repó gyökere, így a Gradle multi-module build a `lab3` modulok mellett a megosztott `tombTitkosito` kriptográfiai könyvtárat is lefordítja.
* A szolgáltatások saját nyilvános címüket a Render által automatikusan beinjektált `RENDER_EXTERNAL_URL` változóból veszik át (`public.url=${PUBLIC_URL:${RENDER_EXTERNAL_URL:http://localhost:8080}}`).

## 3. Automatizált CI/CD Pipeline
A telepítést a repó gyökerében található `.github/workflows/deploy.yml` **GitHub Actions** munkafolyamat vezérli:
1. A `lab3` branchre érkező `push` (vagy manuális `workflow_dispatch`) eseményre a pipeline először Gradle segítségével lefordítja és ellenőrzi az összes modult (`bootJar`).
2. Sikeres build után a pipeline GitHub Secrets-ben tárolt **Render Deploy Hook** (`POST`) hívásokkal először a `KeyServer`-t, majd a `Client 1`, `Client 2` és `Proxy` szolgáltatásokat frissíti és indítja újra.
