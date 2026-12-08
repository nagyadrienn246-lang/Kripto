"OSSZEG="	7 bájt valtozatlan, ezert kezdodik 7-tol a payload valtoztatasa
AMOUNT 9 bajt ezt valtoztatjuk, ezert megyunk 0-tol 9-ig
a mask az eredeti es a terget amount bitenkenti xorja
a payload megfelelo bajtjat a megfelelo maskal xoroljuk

for ( int i = 0; i < 9; i++){
                         byte mask = (byte) (origBytes[i] ^ targetBytes[i]);
                         payloadBytes[i + 7] = (byte) (payloadBytes[i + 7] ^ mask);
                     }
