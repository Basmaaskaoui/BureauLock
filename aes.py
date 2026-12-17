# =====================================================================
#  AES (Advanced Encryption Standard) en Python - selon la norme FIPS-197
#
#  Ce programme contient :
#    - les 4 opérations de l'AES : AddRoundKey (XOR), SubBytes, ShiftRows, MixColumns
#    - leurs opérations inverses (pour déchiffrer)
#    - l'expansion de clé pour AES-128, AES-192 et AES-256
#    - le mode CBC pour chiffrer des messages plus longs que 16 octets
#    - des tests : vecteurs officiels et texte (chiffrement / déchiffrement)
#    - le partage de la clé AES avec RSA (chiffrement hybride)
#    - AES-GCM : chiffrement + intégrité en une seule étape (TLS 1.3, 5G)
#
#  Représentation des données :
#    L'AES travaille sur des blocs de 16 octets (128 bits).
#    Un bloc est rangé dans une matrice 4x4 appelée "state" : state[ligne][colonne].
#    Les octets sont placés COLONNE PAR COLONNE (comme dans la norme) :
#        state[r][c] = bloc[r + 4*c]
# =====================================================================

import os      # os.urandom() : pour générer des clés et des IV aléatoires


# =====================================================================
# 1. LES TABLES
# =====================================================================

# S-box : table de substitution utilisée par SubBytes.
# Elle contient 256 valeurs (une pour chaque octet possible, de 00 à ff).
# Pour un octet "xy", le résultat est à la ligne x, colonne y de la table,
# ce qui correspond à la position 16*x + y dans cette liste.
# La S-box apporte la CONFUSION : elle rend la relation entre la clé et le
# texte chiffré non linéaire (impossible à résoudre avec de simples équations).
SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]

# S-box inverse : utilisée pour DÉCHIFFRER (InvSubBytes).
# On ne la recopie pas à la main : on la calcule à partir de la S-box.
# Si la S-box transforme x en y (SBOX[x] = y), la S-box inverse ramène y à x.
# Exemple : SBOX[0x19] = 0xd4  donc  INV_SBOX[0xd4] = 0x19
INV_SBOX = [0] * 256                 # on crée une liste de 256 zéros
for x in range(256):                 # pour chaque octet possible x
    INV_SBOX[SBOX[x]] = x            # on range x à la position SBOX[x]

# Rcon : constantes utilisées dans l'expansion de clé (une par round).
# Chaque valeur est le double de la précédente dans GF(2^8) :
# 01, 02, 04, 08, 10, 20, 40, 80, puis 80*2 dépasse -> 1b, puis 36.
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]


# =====================================================================
# 2. MULTIPLICATION DANS GF(2^8)  (utilisée par MixColumns)
# =====================================================================
# En AES, les octets sont des éléments du corps GF(2^8) :
#   - l'ADDITION est un XOR
#   - la MULTIPLICATION est spéciale : le résultat doit rester sur 8 bits.
#     Quand il dépasse 8 bits, on le "réduit" avec le polynôme
#     x^8 + x^4 + x^3 + x + 1, qui s'écrit 0x11b en hexa.

def xtime(a):
    """Multiplie l'octet a par 02 dans GF(2^8)."""
    a <<= 1              # décalage d'un bit vers la gauche = multiplication par 2
    if a & 0x100:        # si le 9e bit vaut 1, le résultat dépasse 8 bits...
        a ^= 0x11b       # ...on fait un XOR avec 0x11b pour revenir sur 8 bits
                         # (ça enlève le 9e bit et fait un XOR avec 0x1b)
    return a


def gf_mul(a, b):
    """
    Multiplie a par b dans GF(2^8), pour n'importe quel b.
    Méthode "double et ajoute" : on décompose b en puissances de 2.
    Exemple : 0b = 08 + 02 + 01, donc 0b·a = 08·a  XOR  02·a  XOR  a
    """
    resultat = 0
    while b:                 # tant qu'il reste des bits à traiter dans b
        if b & 1:            # si le bit de poids faible de b vaut 1...
            resultat ^= a    # ...on ajoute (XOR) la valeur actuelle de a
        a = xtime(a)         # a est doublé : a, 2a, 4a, 8a, ...
        b >>= 1              # on passe au bit suivant de b
    return resultat


# Tables précalculées pour aller plus vite :
# MUL[k][x] donne directement le résultat de k·x, sans refaire le calcul.
# 1, 2, 3 servent au chiffrement (MixColumns) ;
# 9, 11, 13, 14 (= 09, 0b, 0d, 0e) servent au déchiffrement (InvMixColumns).
MUL = {k: [gf_mul(x, k) for x in range(256)] for k in (1, 2, 3, 9, 11, 13, 14)}

# Matrice de MixColumns (chiffrement), donnée par la norme
MIX = [[2, 3, 1, 1],
       [1, 2, 3, 1],
       [1, 1, 2, 3],
       [3, 1, 1, 2]]

# Matrice inverse (déchiffrement) : multipliée par MIX, elle donne la matrice identité,
# donc elle annule l'effet de MixColumns.
INV_MIX = [[14, 11, 13,  9],      # 0e 0b 0d 09
           [ 9, 14, 11, 13],      # 09 0e 0b 0d
           [13,  9, 14, 11],      # 0d 09 0e 0b
           [11, 13,  9, 14]]      # 0b 0d 09 0e


# =====================================================================
# 3. LES 4 OPÉRATIONS DE L'AES (et leurs inverses)
# =====================================================================

def add_round_key(state, round_key):
    """
    AddRoundKey : XOR octet par octet entre le state et la clé du round.
    C'est la seule étape qui utilise la clé secrète.
    Le XOR est sa propre inverse : (a XOR k) XOR k = a,
    donc on utilise la même fonction pour chiffrer et déchiffrer.
    """
    # Pour chaque ligne r et chaque colonne c : nouvelle case = state XOR clé
    return [[state[r][c] ^ round_key[r][c] for c in range(4)] for r in range(4)]


def sub_bytes(state):
    """
    SubBytes : chaque octet est remplacé par sa valeur dans la S-box.
    L'octet sert d'indice : SBOX[0x19] = 0xd4 (ligne 1, colonne 9 de la table).
    """
    return [[SBOX[state[r][c]] for c in range(4)] for r in range(4)]


def inv_sub_bytes(state):
    """InvSubBytes : même principe avec la S-box inverse (pour déchiffrer)."""
    return [[INV_SBOX[state[r][c]] for c in range(4)] for r in range(4)]


def shift_rows(state):
    """
    ShiftRows : la ligne r est décalée circulairement de r cases vers la GAUCHE.
      ligne 0 : pas de décalage
      ligne 1 : décalage de 1
      ligne 2 : décalage de 2
      ligne 3 : décalage de 3
    state[r][r:] = les éléments à partir de la position r
    state[r][:r] = les r premiers éléments, recollés à la fin
    Exemple ligne 1 : [a,b,c,d] -> [b,c,d] + [a] = [b,c,d,a]
    Rôle : les octets d'une même colonne se retrouvent dans des colonnes
    différentes, ce qui prépare le mélange fait par MixColumns.
    """
    return [state[r][r:] + state[r][:r] for r in range(4)]


def inv_shift_rows(state):
    """
    InvShiftRows : décalage de r cases vers la DROITE (pour annuler ShiftRows).
    Exemple ligne 1 : [b,c,d,a] -> [a] + [b,c,d] = [a,b,c,d]
    """
    return [state[r][4 - r:] + state[r][:4 - r] for r in range(4)]


def _multiplier_colonnes(state, matrice):
    """
    Multiplie chaque colonne du state par la matrice, dans GF(2^8) :
      - les multiplications utilisent la table MUL
      - les additions sont des XOR
    """
    nouveau = [[0] * 4 for _ in range(4)]       # matrice résultat, remplie de 0
    for c in range(4):                          # pour chaque colonne c du state
        for i in range(4):                      # pour chaque ligne i du résultat
            val = 0                             # accumulateur (0 XOR x = x)
            for k in range(4):                  # les 4 termes du produit
                # on multiplie le coefficient matrice[i][k] par l'octet state[k][c]
                # et on l'ajoute (XOR) au total
                val ^= MUL[matrice[i][k]][state[k][c]]
            nouveau[i][c] = val                 # on range le résultat
    return nouveau


def mix_columns(state):
    """
    MixColumns : chaque colonne est multipliée par la matrice MIX.
    Exemple pour la 1re case d'une colonne (s0, s1, s2, s3) :
        s'0 = 02·s0 XOR 03·s1 XOR 01·s2 XOR 01·s3
    Rôle : DIFFUSION. Chaque octet de la colonne dépend des 4 octets d'origine,
    donc changer un seul octet modifie toute la colonne.
    """
    return _multiplier_colonnes(state, MIX)


def inv_mix_columns(state):
    """InvMixColumns : même calcul avec la matrice inverse (pour déchiffrer)."""
    return _multiplier_colonnes(state, INV_MIX)


# =====================================================================
# 4. EXPANSION DE CLÉ (KeyExpansion) : 128, 192 ou 256 bits
# =====================================================================

def key_expansion(key):
    """
    À partir de la clé secrète, génère une round key (matrice 4x4) par round.

        Version   | taille de la clé | Nk (mots) | Nr (rounds) | round keys
        AES-128   | 16 octets        | 4         | 10          | 11
        AES-192   | 24 octets        | 6         | 12          | 13
        AES-256   | 32 octets        | 8         | 14          | 15

    Un "mot" w = une colonne de 4 octets.
    On a besoin de Nr + 1 round keys (une pour le XOR initial + une par round),
    soit 4*(Nr+1) mots au total.
    """
    if len(key) not in (16, 24, 32):
        raise ValueError("La clé doit faire 16, 24 ou 32 octets")

    Nk = len(key) // 4          # nombre de mots dans la clé (4, 6 ou 8)
    Nr = Nk + 6                 # nombre de rounds (10, 12 ou 14)

    # Les Nk premiers mots sont simplement la clé découpée en morceaux de 4 octets
    w = [list(key[4 * i: 4 * i + 4]) for i in range(Nk)]

    # On calcule les mots suivants, un par un
    for i in range(Nk, 4 * (Nr + 1)):
        temp = w[i - 1][:]                             # on part du mot précédent (copie)

        if i % Nk == 0:                                # au début de chaque nouvelle "clé" :
            temp = temp[1:] + temp[:1]                 #   RotWord : rotation d'un cran vers le haut
                                                       #   [a,b,c,d] -> [b,c,d,a]
            temp = [SBOX[b] for b in temp]             #   SubWord : chaque octet passe dans la S-box
            temp[0] ^= RCON[i // Nk - 1]               #   XOR avec Rcon (seulement le 1er octet)

        elif Nk > 6 and i % Nk == 4:                   # cas particulier d'AES-256 uniquement :
            temp = [SBOX[b] for b in temp]             #   un SubWord supplémentaire au milieu

        # Nouveau mot = mot d'il y a Nk positions  XOR  temp
        w.append([w[i - Nk][j] ^ temp[j] for j in range(4)])

    # On regroupe les mots 4 par 4 : chaque groupe forme une round key.
    # Les mots sont des COLONNES, donc on les remet sous forme de matrice 4x4.
    round_keys = []
    for r in range(Nr + 1):
        mots = w[4 * r: 4 * r + 4]                     # les 4 mots du round r
        round_keys.append([[mots[c][ligne] for c in range(4)] for ligne in range(4)])
    return round_keys


# =====================================================================
# 5. CHIFFREMENT ET DÉCHIFFREMENT D'UN SEUL BLOC DE 16 OCTETS
# =====================================================================

def bloc_vers_state(bloc):
    """Range 16 octets dans la matrice 4x4, colonne par colonne."""
    return [[bloc[r + 4 * c] for c in range(4)] for r in range(4)]


def state_vers_bloc(state):
    """Opération inverse : relit la matrice colonne par colonne -> 16 octets."""
    return bytes(state[r][c] for c in range(4) for r in range(4))


def chiffrer_bloc(bloc, round_keys):
    """
    Chiffre UN bloc de 16 octets (c'est le coeur de l'AES).
    Déroulement :
      1. XOR initial avec la round key 0 (la clé elle-même)
      2. Rounds 1 à Nr-1 : SubBytes -> ShiftRows -> MixColumns -> AddRoundKey
      3. Dernier round   : SubBytes -> ShiftRows -> AddRoundKey  (PAS de MixColumns)
    """
    Nr = len(round_keys) - 1               # nombre de rounds : 10, 12 ou 14
    state = bloc_vers_state(bloc)          # les 16 octets -> matrice 4x4

    state = add_round_key(state, round_keys[0])        # étape 1 : XOR initial

    for r in range(1, Nr):                             # étape 2 : rounds 1 .. Nr-1
        state = sub_bytes(state)                       #   confusion (S-box)
        state = shift_rows(state)                      #   décalage des lignes
        state = mix_columns(state)                     #   diffusion (mélange des colonnes)
        state = add_round_key(state, round_keys[r])    #   XOR avec la round key r

    # étape 3 : dernier round, sans MixColumns
    # (la norme l'enlève pour que le déchiffrement ait la même structure)
    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, round_keys[Nr])

    return state_vers_bloc(state)          # matrice 4x4 -> 16 octets chiffrés


def dechiffrer_bloc(bloc, round_keys):
    """
    Déchiffre UN bloc : on défait les étapes du chiffrement DANS L'ORDRE INVERSE,
    avec les opérations inverses, et les round keys de la dernière à la première.
    """
    Nr = len(round_keys) - 1
    state = bloc_vers_state(bloc)

    state = add_round_key(state, round_keys[Nr])       # on annule le dernier XOR

    for r in range(Nr - 1, 0, -1):                     # rounds Nr-1 .. 1 (à rebours)
        state = inv_shift_rows(state)                  #   annule ShiftRows
        state = inv_sub_bytes(state)                   #   annule SubBytes
        state = add_round_key(state, round_keys[r])    #   annule le XOR du round r
        state = inv_mix_columns(state)                 #   annule MixColumns

    state = inv_shift_rows(state)                      # annule le 1er round
    state = inv_sub_bytes(state)
    state = add_round_key(state, round_keys[0])        # annule le XOR initial

    return state_vers_bloc(state)                      # on retrouve le bloc en clair


# =====================================================================
# 6. PADDING PKCS#7
# =====================================================================
# L'AES chiffre des blocs de exactement 16 octets.
# Si le message n'est pas un multiple de 16, on le complète (padding).
# Règle PKCS#7 : s'il manque n octets, on ajoute n octets qui valent tous n.
#   Exemple : il manque 5 octets -> on ajoute 05 05 05 05 05
#   Si le message fait déjà un multiple de 16, on ajoute un bloc complet de 16 x 10
#   (sinon, au déchiffrement, on ne saurait pas s'il y a du padding ou pas).

def ajouter_padding(data):
    n = 16 - len(data) % 16             # nombre d'octets à ajouter (entre 1 et 16)
    return data + bytes([n] * n)        # on ajoute n octets de valeur n


def retirer_padding(data):
    n = data[-1]                        # le dernier octet indique combien en retirer
    # Vérification : les n derniers octets doivent tous valoir n
    if n < 1 or n > 16 or data[-n:] != bytes([n] * n):
        raise ValueError("Padding invalide (mauvaise clé ou données corrompues)")
    return data[:-n]                    # on enlève les n derniers octets


def xor_bytes(a, b):
    """XOR octet par octet entre deux suites d'octets (utilisé par le CBC)."""
    return bytes(x ^ y for x, y in zip(a, b))


# =====================================================================
# 7. MODE CBC (Cipher Block Chaining = chaînage des blocs)
# =====================================================================
# Problème : l'AES seul ne chiffre qu'un bloc de 16 octets.
# Pour un long message, on le découpe en blocs P1, P2, P3, ...
#
# CBC : avant de chiffrer un bloc, on fait un XOR avec le bloc chiffré PRÉCÉDENT.
#     C1 = AES( P1 XOR IV )
#     C2 = AES( P2 XOR C1 )
#     C3 = AES( P3 XOR C2 )  ...
#
# IV (vecteur d'initialisation) : 16 octets aléatoires qui jouent le rôle du
# "bloc précédent" pour le premier bloc. Il n'est pas secret, mais il est
# nécessaire pour déchiffrer.
#
# Avantage : deux blocs identiques dans le message ne donnent PAS le même
# résultat chiffré, car chacun dépend de tous les blocs d'avant.
#
# Déchiffrement :  P[i] = AES^-1( C[i] ) XOR C[i-1]    (avec C[0] remplacé par l'IV)

def cbc_chiffrer(data, key, iv):
    round_keys = key_expansion(key)          # on génère les round keys une seule fois
    data = ajouter_padding(data)             # longueur -> multiple de 16
    resultat = b""                           # suite d'octets vide pour le résultat
    precedent = iv                           # pour le 1er bloc, le "précédent" est l'IV

    for i in range(0, len(data), 16):        # on avance de 16 en 16 octets
        bloc = data[i:i + 16]                # le bloc de texte clair
        bloc = xor_bytes(bloc, precedent)    # XOR avec le bloc chiffré précédent (ou l'IV)
        chiffre = chiffrer_bloc(bloc, round_keys)   # AES normal sur ce bloc
        resultat += chiffre                  # on ajoute le bloc chiffré au résultat
        precedent = chiffre                  # il devient le "précédent" du bloc suivant

    return resultat


def cbc_dechiffrer(data, key, iv):
    round_keys = key_expansion(key)
    resultat = b""
    precedent = iv

    for i in range(0, len(data), 16):
        bloc = data[i:i + 16]                         # le bloc chiffré
        dechiffre = dechiffrer_bloc(bloc, round_keys) # AES inverse sur ce bloc
        clair = xor_bytes(dechiffre, precedent)       # XOR avec le chiffré précédent (ou l'IV)
        resultat += clair
        precedent = bloc                              # on garde le bloc CHIFFRÉ pour le suivant

    return retirer_padding(resultat)                  # on enlève le padding ajouté


# =====================================================================
# 8. TESTS
# =====================================================================

def test_vecteurs_officiels():
    """
    Test 1 : on compare nos résultats aux exemples officiels de la norme FIPS-197.
    Si notre chiffré est identique au résultat attendu, notre AES est correct.
    On vérifie aussi que le déchiffrement redonne le texte de départ.
    """
    print("=" * 60)
    print("TEST 1 : vecteurs officiels de la norme FIPS-197")
    print("=" * 60)

    # Chaque test : (nom, clé, texte clair, chiffré attendu), en hexadécimal
    tests = [
        ("Annexe B (exemple du cours)",
         "2b7e151628aed2a6abf7158809cf4f3c",
         "3243f6a8885a308d313198a2e0370734",
         "3925841d02dc09fbdc118597196a0b32"),
        ("AES-128 (Annexe C.1)",
         "000102030405060708090a0b0c0d0e0f",
         "00112233445566778899aabbccddeeff",
         "69c4e0d86a7b0430d8cdb78070b4c55a"),
        ("AES-192 (Annexe C.2)",
         "000102030405060708090a0b0c0d0e0f1011121314151617",
         "00112233445566778899aabbccddeeff",
         "dda97ca4864cdfe06eaf70a0ec0d7191"),
        ("AES-256 (Annexe C.3)",
         "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
         "00112233445566778899aabbccddeeff",
         "8ea2b7ca516745bfeafc49904b496089"),
    ]

    for nom, cle, clair, attendu in tests:
        rk = key_expansion(bytes.fromhex(cle))             # bytes.fromhex : texte hexa -> octets
        chiffre = chiffrer_bloc(bytes.fromhex(clair), rk)  # chiffrement d'un seul bloc
        retour = dechiffrer_bloc(chiffre, rk)              # puis déchiffrement
        ok = chiffre.hex() == attendu and retour.hex() == clair
        print(f"\n{nom}")
        print(f"  clair     : {clair}")
        print(f"  chiffré   : {chiffre.hex()}")
        print(f"  attendu   : {attendu}")
        print(f"  déchiffré : {retour.hex()}")
        print(f"  -> {'OK' if ok else 'ERREUR'}")


def test_texte(message="Bonjour ! Ceci est un message secret chiffré avec AES en mode CBC."):
    """
    Test 2 : chiffre puis déchiffre un texte en mode CBC,
    avec AES-128, AES-192 et AES-256.
    Utilisation : test_texte("ton message")
    """
    print("\n" + "=" * 60)
    print("TEST 2 : chiffrement / déchiffrement d'un texte en CBC")
    print("=" * 60)
    print(f"\nMessage : {message}")

    for bits in (128, 192, 256):
        cle = os.urandom(bits // 8)     # clé aléatoire de 16, 24 ou 32 octets
        iv = os.urandom(16)             # IV aléatoire, toujours 16 octets (taille d'un bloc)

        # .encode("utf-8") : transforme le texte en octets (l'AES travaille sur des octets)
        chiffre = cbc_chiffrer(message.encode("utf-8"), cle, iv)

        # .decode("utf-8") : retransforme les octets déchiffrés en texte
        dechiffre = cbc_dechiffrer(chiffre, cle, iv).decode("utf-8")

        print(f"\nAES-{bits}")
        print(f"  clé       : {cle.hex()}")
        print(f"  IV        : {iv.hex()}")
        print(f"  chiffré   : {chiffre.hex()}")
        print(f"  déchiffré : {dechiffre}")
        print(f"  -> {'OK' if dechiffre == message else 'ERREUR'}")


def test_texte_cle(message, cle):
    """
    Test 2 bis : chiffre puis déchiffre un texte en CBC avec une clé CHOISIE à la main.
    La version de l'AES dépend de la longueur de la clé :
        16 caractères -> AES-128
        24 caractères -> AES-192
        32 caractères -> AES-256
    Utilisation : test_texte_cle("mon message", "cleSecrete123456")
    """
    print("\n" + "=" * 60)
    print("TEST 2 bis : texte en CBC avec une clé choisie")
    print("=" * 60)

    cle_octets = cle.encode("utf-8")        # la clé tapée (texte) -> octets
    if len(cle_octets) not in (16, 24, 32):
        print(f"\nClé de {len(cle_octets)} octets : elle doit faire exactement "
              "16 (AES-128), 24 (AES-192) ou 32 (AES-256) caractères.")
        return

    bits = len(cle_octets) * 8              # 16 -> 128, 24 -> 192, 32 -> 256
    iv = os.urandom(16)                     # l'IV reste aléatoire (il n'est pas secret)

    chiffre = cbc_chiffrer(message.encode("utf-8"), cle_octets, iv)
    dechiffre = cbc_dechiffrer(chiffre, cle_octets, iv).decode("utf-8")

    print(f"\nMessage   : {message}")
    print(f"AES-{bits}")
    print(f"  clé       : {cle}   (en hexa : {cle_octets.hex()})")
    print(f"  IV        : {iv.hex()}")
    print(f"  chiffré   : {chiffre.hex()}")
    print(f"  déchiffré : {dechiffre}")
    print(f"  -> {'OK' if dechiffre == message else 'ERREUR'}")


# ---------------------------------------------------------------------
# Chiffrer et déchiffrer SÉPARÉMENT, avec une clé tapée à la main
# ---------------------------------------------------------------------
# Le texte chiffré est donné en hexadécimal, sous la forme :  IV + chiffré
#   - les 32 premiers caractères hexa = l'IV (16 octets)
#   - le reste = le message chiffré
# Comme ça, il n'y a qu'une seule chose à copier pour déchiffrer.
# L'IV n'est pas secret : on peut l'envoyer avec le message. Seule la clé est secrète.

def verifier_cle(cle):
    """Convertit la clé tapée en octets et vérifie sa longueur (16, 24 ou 32)."""
    cle_octets = cle.encode("utf-8")
    if len(cle_octets) not in (16, 24, 32):
        raise ValueError(f"La clé fait {len(cle_octets)} octets : elle doit faire exactement "
                         "16 (AES-128), 24 (AES-192) ou 32 (AES-256) caractères.")
    return cle_octets


def chiffrer_texte(message, cle):
    """
    Chiffre un message en AES-CBC avec la clé donnée.
    Renvoie (et affiche) le texte chiffré en hexa : IV + chiffré.
    Utilisation : chiffrer_texte("mon message", "cleSecrete123456")
    """
    cle_octets = verifier_cle(cle)
    iv = os.urandom(16)                                   # IV aléatoire
    chiffre = cbc_chiffrer(message.encode("utf-8"), cle_octets, iv)
    resultat = (iv + chiffre).hex()                       # on colle l'IV devant le chiffré

    print(f"AES-{len(cle_octets) * 8}")
    print(f"Message      : {message}")
    print(f"Texte chiffré (à copier pour le déchiffrement) :\n{resultat}")
    return resultat


def dechiffrer_texte(texte_chiffre, cle):
    """
    Déchiffre un texte produit par chiffrer_texte, avec la clé donnée.
    Si la clé est fausse, on affiche un message d'erreur au lieu de planter.
    Utilisation : dechiffrer_texte("a1b2c3...", "cleSecrete123456")
    """
    cle_octets = verifier_cle(cle)
    try:
        donnees = bytes.fromhex(texte_chiffre.strip())   # texte hexa -> octets
    except ValueError:
        # Le texte collé n'est pas de l'hexadécimal : ce n'est pas un texte chiffré
        print("Ce n'est pas un texte chiffré : colle la suite de caractères affichée "
              "par chiffrer_texte (chiffres 0-9 et lettres a-f), pas le message en clair.")
        return None
    if len(donnees) < 32 or len(donnees) % 16 != 0:
        print("Texte chiffré incomplet : vérifie que tu l'as copié en entier.")
        return None
    iv, chiffre = donnees[:16], donnees[16:]              # on sépare l'IV et le chiffré

    try:
        message = cbc_dechiffrer(chiffre, cle_octets, iv).decode("utf-8")
        print(f"Message déchiffré : {message}")
        return message
    except (ValueError, UnicodeDecodeError):
        # Mauvaise clé -> les octets obtenus n'ont pas de sens :
        # le padding est invalide, ou ce n'est pas du texte lisible
        print("Échec du déchiffrement : la clé est incorrecte (ou le texte chiffré est abîmé).")
        return None


# =====================================================================
# 9. RSA : PARTAGE DE LA CLÉ AES (chiffrement hybride)
# =====================================================================
# Problème de l'AES : la MÊME clé sert à chiffrer et à déchiffrer.
# Pour envoyer un message à quelqu'un, il faut lui donner la clé AES...
# mais si on l'envoie en clair, un pirate peut l'intercepter.
#
# Solution : RSA (chiffrement ASYMÉTRIQUE, deux clés différentes)
#   - clé PUBLIQUE (n, e) : tout le monde peut la connaître, elle sert à CHIFFRER
#   - clé PRIVÉE  (n, d) : seul le destinataire la connaît, elle sert à DÉCHIFFRER
#
# Chiffrement hybride :
#   1. Le destinataire génère ses clés RSA et publie sa clé publique.
#   2. L'expéditeur chiffre le MESSAGE avec AES (rapide, taille illimitée).
#   3. L'expéditeur chiffre la CLÉ AES avec la clé publique RSA du destinataire
#      (RSA est lent et limité en taille, mais la clé AES ne fait que 16 à 32 octets).
#   4. Il envoie : la clé AES chiffrée par RSA + le message chiffré par AES.
#   5. Le destinataire récupère la clé AES avec sa clé PRIVÉE RSA,
#      puis déchiffre le message avec AES.
#
# Formules RSA :
#   n = p * q                  (p et q : deux grands nombres premiers secrets)
#   phi(n) = (p - 1) * (q - 1)
#   e = 65537                  (exposant public, premier avec phi(n))
#   d = inverse de e modulo phi(n)   ->   e * d = 1 (mod phi(n))
#   Chiffrement   : C = M^e mod n
#   Déchiffrement : M = C^d mod n
# La sécurité repose sur le fait qu'on ne sait pas retrouver p et q à partir de n
# quand n est très grand (2048 bits).

import secrets   # hasard cryptographique (plus sûr que random pour des clés)

def est_premier(n, k=40):
    """
    Test de primalité de Miller-Rabin.
    Renvoie True si n est (très probablement) premier.
    On répète le test k fois avec des bases aléatoires : la probabilité
    d'erreur est inférieure à (1/4)^k, donc négligeable.
    """
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):   # petits diviseurs
        if n % p == 0:
            return n == p
    # On écrit n - 1 = 2^s * r, avec r impair
    s, r = 0, n - 1
    while r % 2 == 0:
        s += 1
        r //= 2
    for _ in range(k):
        a = 2 + secrets.randbelow(n - 3)     # base aléatoire entre 2 et n-2
        x = pow(a, r, n)                     # a^r mod n
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False                     # a prouve que n n'est pas premier
    return True


def generer_premier(bits):
    """Tire des nombres impairs aléatoires de la bonne taille jusqu'à en trouver un premier."""
    while True:
        candidat = secrets.randbits(bits)
        candidat |= (3 << (bits - 2)) | 1    # 2 bits de poids fort à 1 (n aura bien la bonne taille) et nombre impair
        if est_premier(candidat):
            return candidat


def generer_cles_rsa(bits=2048):
    """
    Génère une paire de clés RSA de 'bits' bits.
    Renvoie (cle_publique, cle_privee) avec cle_publique = (n, e) et cle_privee = (n, d).
    """
    e = 65537                                # valeur standard de l'exposant public
    while True:
        p = generer_premier(bits // 2)       # deux nombres premiers d'environ bits/2 bits
        q = generer_premier(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        try:
            d = pow(e, -1, phi)              # inverse de e modulo phi (e*d = 1 mod phi)
        except ValueError:                   # e et phi pas premiers entre eux : on recommence
            continue
        n = p * q
        return (n, e), (n, d)


def rsa_chiffrer(donnees, cle_publique):
    """
    Chiffre des octets (ici : la clé AES) avec la clé PUBLIQUE : C = M^e mod n.
    On ajoute un octet 01 devant les données pour ne pas perdre les éventuels
    octets 00 du début quand on transforme les octets en nombre.
    Remarque : dans un vrai système on ajoute aussi un padding aléatoire (RSA-OAEP).
    Ici on garde le RSA "de base" pour bien voir la formule.
    """
    n, e = cle_publique
    m = int.from_bytes(b"\x01" + donnees, "big")   # octets -> grand nombre M
    if m >= n:
        raise ValueError("Données trop grandes pour cette clé RSA")
    return pow(m, e, n)                              # C = M^e mod n


def rsa_dechiffrer(c, cle_privee):
    """Déchiffre avec la clé PRIVÉE : M = C^d mod n, puis nombre -> octets."""
    n, d = cle_privee
    m = pow(c, d, n)                                 # M = C^d mod n
    donnees = m.to_bytes((m.bit_length() + 7) // 8, "big")
    if not donnees or donnees[0] != 1:               # l'octet 01 ajouté doit être là
        raise ValueError("Déchiffrement RSA impossible : mauvaise clé privée")
    return donnees[1:]                               # on enlève l'octet 01


def apercu(nombre, nb=20):
    """Affiche un très grand nombre en abrégé (début...fin) avec sa taille en bits."""
    t = str(nombre)
    return f"{t[:nb]}...{t[-nb:]}  ({nombre.bit_length()} bits)" if len(t) > 2 * nb else t


# ---------------------------------------------------------------------
# Les deux côtés de l'échange
# ---------------------------------------------------------------------

def envoyer_message(message, cle_aes, cle_publique_destinataire):
    """
    CÔTÉ EXPÉDITEUR.
      1. chiffre le message avec AES-CBC et la clé AES
      2. chiffre la clé AES avec la clé publique RSA du destinataire
    Renvoie (cle_aes_chiffree, message_chiffre), les deux en hexa : c'est ce qu'on envoie.
    """
    cle_octets = verifier_cle(cle_aes)

    # 1. Le message est chiffré avec AES (IV + chiffré, comme chiffrer_texte)
    iv = os.urandom(16)
    message_chiffre = (iv + cbc_chiffrer(message.encode("utf-8"), cle_octets, iv)).hex()

    # 2. La clé AES est chiffrée avec RSA (clé publique du destinataire)
    cle_aes_chiffree = format(rsa_chiffrer(cle_octets, cle_publique_destinataire), "x")

    print(f"Message                       : {message}")
    print(f"Clé AES (secrète, AES-{len(cle_octets) * 8})      : {cle_aes}")
    print(f"\nClé AES chiffrée par RSA (à envoyer) :\n{cle_aes_chiffree}")
    print(f"\nMessage chiffré par AES (à envoyer) :\n{message_chiffre}")
    return cle_aes_chiffree, message_chiffre


def recevoir_message(cle_aes_chiffree, message_chiffre, cle_privee_destinataire):
    """
    CÔTÉ DESTINATAIRE.
      1. récupère la clé AES avec sa clé PRIVÉE RSA
      2. déchiffre le message avec cette clé AES
    """
    # 1. RSA : on retrouve la clé AES
    try:
        cle_octets = rsa_dechiffrer(int(cle_aes_chiffree.strip(), 16), cle_privee_destinataire)
        cle_aes = cle_octets.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        print("Échec : impossible de récupérer la clé AES (mauvaise clé privée RSA).")
        return None
    print(f"Clé AES récupérée avec la clé privée RSA : {cle_aes}")

    # 2. AES : on déchiffre le message avec la clé récupérée
    return dechiffrer_texte(message_chiffre, cle_aes)


# =====================================================================
# 10. AES-GCM : CHIFFREMENT + INTÉGRITÉ EN UNE SEULE ÉTAPE (NIST SP 800-38D)
# =====================================================================
# Le mode CBC cache le message (CONFIDENTIALITÉ), mais il ne dit pas si
# le message a été MODIFIÉ en route.
#
# GCM (Galois/Counter Mode) fait les DEUX en même temps :
#   - il CHIFFRE le message (mode compteur, CTR)
#   - il calcule un TAG de 16 octets (GHASH) pour l'INTÉGRITÉ
#   Le destinataire vérifie le tag AVANT de déchiffrer :
#       tag correct  -> message intact, on le déchiffre
#       tag faux     -> message modifié (ou mauvaise clé) : refusé
#
# GCM est le mode le plus utilisé aujourd'hui : TLS 1.3 (HTTPS), IPsec,
# Wi-Fi WPA3, et le cœur de réseau 5G.
#
# Principe :
#   1. H  = AES(clé, 00...00)            la "clé de hachage" de GHASH
#   2. J0 = nonce (12 octets) + 00000001  le compteur de départ
#   3. CHIFFREMENT (CTR) : on chiffre les compteurs J0+1, J0+2, ...
#      et on fait un XOR avec le message. Pas de padding !
#   4. TAG : GHASH(H, données associées, chiffré), puis XOR avec AES(clé, J0)
#
# GHASH utilise une multiplication dans GF(2^128) : c'est la même idée que
# xtime() / gf_mul() de MixColumns (GF(2^8)), mais sur des blocs de 128 bits.
#
# Règle d'or : ne JAMAIS réutiliser le même nonce avec la même clé.
# On tire donc un nonce aléatoire de 12 octets à chaque chiffrement.

R_GCM = 0xE1 << 120      # le polynôme de réduction x^128 + x^7 + x^2 + x + 1 (écrit "à l'envers")


def gf_mul_128(x, y):
    """
    Multiplie deux blocs de 128 bits (vus comme des nombres) dans GF(2^128).
    Même méthode que gf_mul() de MixColumns : on parcourt les bits de x,
    on additionne (XOR) y quand le bit vaut 1, et on "décale" y en réduisant.
    """
    z = 0
    v = y
    for i in range(127, -1, -1):          # bits de x, du plus fort au plus faible
        if (x >> i) & 1:
            z ^= v                         # addition dans GF(2^128) = XOR
        if v & 1:                          # le bit qui "sort" : réduction
            v = (v >> 1) ^ R_GCM
        else:
            v >>= 1
    return z


def ghash(H, donnees):
    """
    GHASH : Y = 0, puis pour chaque bloc B de 16 octets :  Y = (Y XOR B) · H
    (les données doivent déjà avoir une longueur multiple de 16)
    """
    h = int.from_bytes(H, "big")
    y = 0
    for i in range(0, len(donnees), 16):
        bloc = int.from_bytes(donnees[i:i + 16], "big")
        y = gf_mul_128(y ^ bloc, h)
    return y.to_bytes(16, "big")


def incrementer_compteur(bloc):
    """Ajoute 1 aux 4 derniers octets du bloc (le compteur), modulo 2^32."""
    compteur = (int.from_bytes(bloc[12:], "big") + 1) % (1 << 32)
    return bloc[:12] + compteur.to_bytes(4, "big")


def gctr(round_keys, compteur, donnees):
    """
    Mode compteur (CTR) : on chiffre les compteurs successifs avec AES et on
    fait un XOR avec les données. Chiffrer et déchiffrer = la MÊME opération.
    """
    resultat = b""
    for i in range(0, len(donnees), 16):
        bloc = donnees[i:i + 16]                          # le dernier peut être plus court
        flux = chiffrer_bloc(compteur, round_keys)        # AES(compteur)
        resultat += xor_bytes(bloc, flux[:len(bloc)])
        compteur = incrementer_compteur(compteur)
    return resultat


def completer_16(donnees):
    """Complète avec des zéros jusqu'à un multiple de 16 (seulement pour GHASH)."""
    return donnees + bytes((16 - len(donnees) % 16) % 16)


def calcul_tag_gcm(round_keys, H, J0, donnees_associees, chiffre):
    """Tag = AES(clé, J0) XOR GHASH(H, A complété || C complété || longueurs)."""
    longueurs = (len(donnees_associees) * 8).to_bytes(8, "big") + (len(chiffre) * 8).to_bytes(8, "big")
    S = ghash(H, completer_16(donnees_associees) + completer_16(chiffre) + longueurs)
    return xor_bytes(chiffrer_bloc(J0, round_keys), S)


def gcm_chiffrer(key, nonce, texte, donnees_associees=b""):
    """
    Chiffre 'texte' avec AES-GCM. Renvoie (chiffré, tag).
      key   : 16, 24 ou 32 octets (AES-128, 192 ou 256)
      nonce : 12 octets, différent à CHAQUE chiffrement
      donnees_associees : données NON chiffrées mais protégées par le tag
                          (par exemple un en-tête). Facultatif.
    """
    if len(nonce) != 12:
        raise ValueError("Le nonce doit faire 12 octets")
    round_keys = key_expansion(key)
    H = chiffrer_bloc(bytes(16), round_keys)              # 1. clé de hachage H
    J0 = nonce + b"\x00\x00\x00\x01"                      # 2. compteur de départ
    chiffre = gctr(round_keys, incrementer_compteur(J0), texte)   # 3. chiffrement CTR
    tag = calcul_tag_gcm(round_keys, H, J0, donnees_associees, chiffre)  # 4. tag
    return chiffre, tag


def gcm_dechiffrer(key, nonce, chiffre, tag, donnees_associees=b""):
    """
    Vérifie le tag PUIS déchiffre. Si le tag est faux (message modifié ou
    mauvaise clé), on refuse et on ne déchiffre RIEN : ValueError.
    """
    if len(nonce) != 12:
        raise ValueError("Le nonce doit faire 12 octets")
    round_keys = key_expansion(key)
    H = chiffrer_bloc(bytes(16), round_keys)
    J0 = nonce + b"\x00\x00\x00\x01"
    tag_calcule = calcul_tag_gcm(round_keys, H, J0, donnees_associees, chiffre)

    # Comparaison sans s'arrêter au premier écart (pas d'indice de temps pour un attaquant)
    difference = 0
    for a, b in zip(tag_calcule, tag):
        difference |= a ^ b
    if len(tag) != 16 or difference != 0:
        raise ValueError("Tag GCM incorrect : message modifié ou mauvaise clé")

    return gctr(round_keys, incrementer_compteur(J0), chiffre)


# ---------------------------------------------------------------------
# Chiffrer / déchiffrer un TEXTE avec ta clé (comme pour CBC)
# Format : nonce (12 octets) + chiffré + tag (16 octets), écrit en hexa
# ---------------------------------------------------------------------

def chiffrer_texte_gcm(message, cle):
    """Chiffre ton texte avec AES-GCM et ta clé (16, 24 ou 32 caractères)."""
    cle_octets = verifier_cle(cle)
    nonce = os.urandom(12)                                 # nouveau nonce à chaque fois
    chiffre, tag = gcm_chiffrer(cle_octets, nonce, message.encode("utf-8"))
    resultat = (nonce + chiffre + tag).hex()
    print(f"AES-{len(cle_octets) * 8}-GCM")
    print(f"Message      : {message}")
    print(f"Nonce        : {nonce.hex()}")
    print(f"Tag          : {tag.hex()}")
    print(f"Texte chiffré (nonce + chiffré + tag, à copier) :\n{resultat}")
    return resultat


def dechiffrer_texte_gcm(texte_chiffre, cle):
    """Vérifie le tag puis déchiffre un texte produit par chiffrer_texte_gcm."""
    cle_octets = verifier_cle(cle)
    try:
        donnees = bytes.fromhex(texte_chiffre.strip())
    except ValueError:
        print("Ce n'est pas un texte chiffré : colle la longue suite de chiffres et de lettres (hexa).")
        return None
    if len(donnees) < 12 + 16:
        print("Ce n'est pas un texte chiffré GCM (trop court).")
        return None
    nonce, chiffre, tag = donnees[:12], donnees[12:-16], donnees[-16:]
    try:
        message = gcm_dechiffrer(cle_octets, nonce, chiffre, tag).decode("utf-8")
    except ValueError:
        print("REFUSÉ : le tag ne correspond pas -> texte modifié, ou ce n'est pas la bonne clé.")
        return None
    except UnicodeDecodeError:
        print("Déchiffrement impossible.")
        return None
    print(f"AES-{len(cle_octets) * 8}-GCM : tag correct, message intact")
    print(f"Message déchiffré : {message}")
    return message


# ---------------------------------------------------------------------
# Tests et démonstration de GCM
# ---------------------------------------------------------------------

def test_gcm_officiel():
    """Vecteurs de test officiels de GCM (McGrew & Viega, repris par le NIST)."""
    P = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                      "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")
    K = "feffe9928665731c6d6a8f9467308308"
    N = bytes.fromhex("cafebabefacedbaddecaf888")
    A = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    tests = [
        ("Cas 2  AES-128, tout à zéro", "00" * 16, bytes(12), bytes(16), b"",
         "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf"),
        ("Cas 3  AES-128, 64 octets", K, N, P, b"",
         "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
         "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
         "4d5c2af327cd64a62cf35abd2ba6fab4"),
        ("Cas 4  AES-128, avec données associées", K, N, P[:60], A,
         "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
         "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
         "5bc94fbc3221a5db94fae95ae7121a47"),
        ("Cas 14 AES-256, tout à zéro", "00" * 32, bytes(12), bytes(16), b"",
         "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919"),
        ("Cas 15 AES-256, 64 octets", K * 2, N, P, b"",
         "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
         "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
         "b094dac5d93471bdec1a502270e3cc6c"),
    ]
    print("=" * 60)
    print("AES-GCM : vecteurs de test officiels")
    print("=" * 60)
    for nom, k, nonce, texte, aad, c_attendu, t_attendu in tests:
        cle = bytes.fromhex(k)
        chiffre, tag = gcm_chiffrer(cle, nonce, texte, aad)
        retour = gcm_dechiffrer(cle, nonce, chiffre, tag, aad)
        ok = chiffre.hex() == c_attendu and tag.hex() == t_attendu and retour == texte
        print(f"{nom:40s} tag {tag.hex()}  -> {'OK' if ok else 'ERREUR'}")


def demo_gcm(message, cle):
    """Un pirate modifie le message chiffré en route : GCM le détecte."""
    cle_octets = verifier_cle(cle)
    nonce = os.urandom(12)
    chiffre, tag = gcm_chiffrer(cle_octets, nonce, message.encode("utf-8"))
    print(f"1. Expéditeur : chiffre « {message} » en AES-{len(cle_octets) * 8}-GCM")
    print(f"   chiffré : {chiffre.hex()}")
    print(f"   tag     : {tag.hex()}")

    print("\n2. Destinataire (message intact) :")
    print(f"   -> {gcm_dechiffrer(cle_octets, nonce, chiffre, tag).decode('utf-8')}")

    modifie = bytearray(chiffre)
    modifie[0] ^= 0x01                                     # le pirate change UN seul bit
    print("\n3. Pirate : il change un seul bit du message chiffré")
    try:
        gcm_dechiffrer(cle_octets, nonce, bytes(modifie), tag)
        print("   -> accepté (ne devrait jamais arriver)")
    except ValueError as e:
        print(f"   -> REFUSÉ : {e}")


# =====================================================================
# PROGRAMME PRINCIPAL (quand on lance : python aes.py)
# =====================================================================
if __name__ == "__main__":
    test_vecteurs_officiels()
    test_texte()
    test_gcm_officiel()
