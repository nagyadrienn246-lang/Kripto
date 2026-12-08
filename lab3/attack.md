"OSSZEG="	7 bájt valtozatlan, ezert kezdodik 7-tol a payload valtoztatasa
AMOUNT 9 bajt ezt valtoztatjuk, ezert megyunk 0-tol 9-ig
a mask az eredeti es a terget amount bitenkenti xorja
a payload megfelelo bajtjat a megfelelo maskal xoroljuk

for ( int i = 0; i < 9; i++){
                         byte mask = (byte) (origBytes[i] ^ targetBytes[i]);
                         payloadBytes[i + 7] = (byte) (payloadBytes[i + 7] ^ mask);
                     }

                     # Támadások leírása (`ATTACK.md`)

A MITM proxy két támadási módot valósít meg a KeyServeren történő címfelülírással (`/register`), így minden üzenet rajta keresztül halad.

## 1. Passzív támadás (`passive` mód)
A proxy mindkét féllel külön kulcscserét bonyolít le (`Client 1 <-> Proxy` és `Proxy <-> Client 2`). A beérkező titkosított üzeneteket a saját munkamenetkulcsával visszafejti, naplózza a nyílt szöveget, majd újratitkosítva továbbküldi a címzettnek. Az üzenet tartalma nem változik, így a felek nem veszik észre a lehallgatást.

## 2. Aktív támadás (`bitflip` mód)
Mivel a CBC titkosítás nem tartalmaz integritásvédelmet (MAC), a rejtjelezett szöveg adott bájtjainak módosításával célzottan át tudjuk írni a visszafejtett üzenet tartalmát.

### Levezetés
CBC visszafejtésnél a nyílt szöveg ($P_i$) a visszafejtett blokk és az előző rejtjelezett blokk ($C_{i-1}$) XOR-ja:

$$P_i = D_K(C_i) \oplus C_{i-1}$$

Ha az előző blokkot egy maszkkal módosítjuk ($C'_{i-1} = C_{i-1} \oplus \text{mask}$), akkor a kapott nyílt szöveg:

$$P'_i = D_K(C_i) \oplus C_{i-1} \oplus \text{mask} = P_i \oplus \text{mask}$$

Ahhoz, hogy az eredeti $P_i$ helyett a kívánt $P'_i$ szöveget kapjuk, a maszk az eredeti és a cél bájtok bitenkénti XOR-ja lesz:

$$\text{mask} = P_i \oplus P'_i$$

*(Megjegyzés: a módosított $C'_{i-1}$ blokk visszafejtése roncsolódik, de a rákövetkező $P'_i$ blokk pontosan a kívánt szöveget adja vissza.)*

### Alkalmazás a kódban
Az üzenet elején az `"OSSZEG="` prefix 7 bájtja változatlan marad, ezért a módosítás a 7. indextől indul. Maga az összeg (`AMOUNT`) 9 bájt hosszú, ezért 0-tól 9-ig iterálunk, kiszámoljuk az eredeti és a cél összeg bájtonkénti XOR maszkját, majd azzal XOR-oljuk a payload megfelelő bájtjait:

```java
for (int i = 0; i < 9; i++) {
    byte mask = (byte) (origBytes[i] ^ targetBytes[i]);
    payloadBytes[i + 7] = (byte) (payloadBytes[i + 7] ^ mask);
}
