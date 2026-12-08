# Biztonságos kommunikációs protokoll és MITM proxy

## 1. Felépítés
A rendszer három különálló Java (Spring Boot) komponensből épül fel:
- **`keyserver/`**: Központi kulcsszerver (`/register`, `/lookup/{id}`), amely a kliensek elérhetőségi URL-jét és RSA-2048 nyilvános kulcsait tárolja.
- **`client/`**: Titkosított üzenetváltást végző kliensalkalmazás (`hello`, `ack`, `halfsecret`, `msg`, `bye`), RSA-OAEP (SHA-256) kulcscserével és SHA-256 alapú szimmetrikus kulcslevezetéssel.
- **`proxy/`**: Közbeékelődő proxy komponens (`passive` forgalomelemző és `bitflip` aktív módosító üzemmóddal) és vezérlő végpontokkal (`/control/attack`, `/log`).
- **`CipherEngine`**: Közös kriptográfiai motor, amely a szabványos (AES-128/192/256) és a saját algoritmusokat, valamint a blokkos módokat (ECB, CBC, CTR, OFB, CFB) és paddingeket (`SF`, `DES`, `Zero`) valósítja meg.

---

## 2. Futtatás helyben

### Buildelés
Minden komponens mappájában (vagy a gyökérprojektben):
```bash
./gradlew clean bootJar

futtatas
keyserver
PORT=8080 java -jar keyserver/build/libs/keyserver-1.0-SNAPSHOT.jar
cliens1
PORT=8081 CLIENT_ID=naim2486-1 PUBLIC_URL=http://localhost:8081 java -jar clientA/build/libs/clientA-1.0-SNAPSHOT.jar
cliens2
PORT=8082 CLIENT_ID=naim2486-2 PUBLIC_URL=http://localhost:8082 java -jar clientA/build/libs/clientA-1.0-SNAPSHOT.jar
proxy
PORT=8083 PUBLIC_URL=http://localhost:8083 java -jar proxy/build/libs/proxy-1.0-SNAPSHOT.jar

### 3. Konfiguracios valtozok
Megadhatoak futtataskor, ezek alapbol:
keyserver:
server.port=${PORT:8082}
control.token=${CONTROL_TOKEN:vigenere}
cliens:
server.port=${PORT:8080}
client.id=${CLIENT_ID:naim2486-1}
public.url=${PUBLIC_URL:http://localhost:8080}
control.token=${CONTROL_TOKEN:vigenere}
client.algorithms=${ALGORITHMS:[{"cipher":"AES-128","blocksize":16,"mode":"CBC","padding":"SF"},{"cipher":"AES-128","blocksize":16,"mode":"ECB","padding":"SF"},{"cipher":"AES-192","blocksize":16,"mode":"CBC","padding":"SF"},{"cipher":"AES-256","blocksize":16,"mode":"CFB","padding":"NONE"},{"cipher":"AES-128","blocksize":16,"mode":"OFB","padding":"NONE"},{"cipher":"AES-256","blocksize":16,"mode":"CTR","padding":"NONE"},{"cipher":"VIGENERE-BIN","blocksize":8,"mode":"ECB","padding":"SF"},{"cipher":"VIGENERE-BIN","blocksize":8,"mode":"CBC","padding":"SF"},{"cipher":"VIGENERE-BIN","blocksize":8,"mode":"CFB","padding":"NONE"},{"cipher":"VIGENERE-BIN","blocksize":8,"mode":"OFB","padding":"NONE"},{"cipher":"VIGENERE-BIN","blocksize":8,"mode":"CTR","padding":"NONE"}]}
proxy:
server.port=${PORT:8083}
public.url=${PUBLIC_URL:http://localhost:8083}
control.token=${CONTROL_TOKEN:vigenere}

{"cipher":"AES-128","blocksize":16,"mode":"CBC","padding":"SF"} — 16 bájt (128 bit)

{"cipher":"AES-128","blocksize":16,"mode":"ECB","padding":"SF"} — 16 bájt (128 bit)

{"cipher":"AES-192","blocksize":16,"mode":"CBC","padding":"SF"} — 24 bájt (192 bit)

{"cipher":"AES-256","blocksize":16,"mode":"CFB","padding":"NONE"} — 32 bájt (256 bit)

{"cipher":"AES-128","blocksize":16,"mode":"OFB","padding":"NONE"} — 16 bájt (128 bit)

{"cipher":"AES-256","blocksize":16,"mode":"CTR","padding":"NONE"} — 32 bájt (256 bit)

{"cipher":"VIGENERE-BIN","blocksize":8,"mode":"ECB","padding":"SF"} — 16 bájt (128 bit)

{"cipher":"VIGENERE-BIN","blocksize":8,"mode":"CBC","padding":"SF"} — 16 bájt (128 bit)

{"cipher":"VIGENERE-BIN","blocksize":8,"mode":"CFB","padding":"NONE"} — 16 bájt (128 bit)

{"cipher":"VIGENERE-BIN","blocksize":8,"mode":"OFB","padding":"NONE"} — 16 bájt (128 bit)

{"cipher":"VIGENERE-BIN","blocksize":8,"mode":"CTR","padding":"NONE"} — 16 bájt (128 bit)
