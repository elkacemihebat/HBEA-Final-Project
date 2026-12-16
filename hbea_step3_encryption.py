"""
HBEA - Step 3: Encryption
Author: Hebat
Course: MADR-CS281

Encrypts a 256-bit plaintext using a 256-bit master key.

The plaintext and key are each split into 8 segments, paired into 4 pairs,
and each pair goes through 16 Feistel rounds using the round function:

    F(R, K) = P( S( E(R) XOR K ) )

    E  = expand R from 32 to 48 bits (duplicates some bits)
    K  = 48-bit round key
    S  = 8 S-boxes, each takes 6 bits in and gives 4 bits out (48 -> 32)
    P  = permutation, shuffles the 32 bits

Each Feistel round:
    new_R = L XOR F(R, K)
    new_L = R

After 16 rounds, IP-inverse is applied to get the ciphertext block.
Decryption runs the exact same structure but with the round keys reversed.
"""

E_TABLE = [
    32,  1,  2,  3,  4,  5,
     4,  5,  6,  7,  8,  9,
     8,  9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32,  1,
]

P_TABLE = [
    16,  7, 20, 21, 29, 12, 28, 17,
     1, 15, 23, 26,  5, 18, 31, 10,
     2,  8, 24, 14, 32, 27,  3,  9,
    19, 13, 30,  6, 22, 11,  4, 25,
]

PC1 = [
    57, 49, 41, 33, 25, 17,  9,
     1, 58, 50, 42, 34, 26, 18,
    10,  2, 59, 51, 43, 35, 27,
    19, 11,  3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
     7, 62, 54, 46, 38, 30, 22,
    14,  6, 61, 53, 45, 37, 29,
    21, 13,  5, 28, 20, 12,  4,
]

PC2 = [
    14, 17, 11, 24,  1,  5,
     3, 28, 15,  6, 21, 10,
    23, 19, 12,  4, 26,  8,
    16,  7, 27, 20, 13,  2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
]

SHIFT_SCHEDULE = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

IP = [
    58, 50, 42, 34, 26, 18, 10,  2,
    60, 52, 44, 36, 28, 20, 12,  4,
    62, 54, 46, 38, 30, 22, 14,  6,
    64, 56, 48, 40, 32, 24, 16,  8,
    57, 49, 41, 33, 25, 17,  9,  1,
    59, 51, 43, 35, 27, 19, 11,  3,
    61, 53, 45, 37, 29, 21, 13,  5,
    63, 55, 47, 39, 31, 23, 15,  7,
]

IP_INV = [
    40,  8, 48, 16, 56, 24, 64, 32,
    39,  7, 47, 15, 55, 23, 63, 31,
    38,  6, 46, 14, 54, 22, 62, 30,
    37,  5, 45, 13, 53, 21, 61, 29,
    36,  4, 44, 12, 52, 20, 60, 28,
    35,  3, 43, 11, 51, 19, 59, 27,
    34,  2, 42, 10, 50, 18, 58, 26,
    33,  1, 41,  9, 49, 17, 57, 25,
]

S_BOXES = [
    [[14, 4,13, 1, 2,15,11, 8, 3,10, 6,12, 5, 9, 0, 7],
     [ 0,15, 7, 4,14, 2,13, 1,10, 6,12,11, 9, 5, 3, 8],
     [ 4, 1,14, 8,13, 6, 2,11,15,12, 9, 7, 3,10, 5, 0],
     [15,12, 8, 2, 4, 9, 1, 7, 5,11, 3,14,10, 0, 6,13]],
    [[15, 1, 8,14, 6,11, 3, 4, 9, 7, 2,13,12, 0, 5,10],
     [ 3,13, 4, 7,15, 2, 8,14,12, 0, 1,10, 6, 9,11, 5],
     [ 0,14, 7,11,10, 4,13, 1, 5, 8,12, 6, 9, 3, 2,15],
     [13, 8,10, 1, 3,15, 4, 2,11, 6, 7,12, 0, 5,14, 9]],
    [[10, 0, 9,14, 6, 3,15, 5, 1,13,12, 7,11, 4, 2, 8],
     [13, 7, 0, 9, 3, 4, 6,10, 2, 8, 5,14,12,11,15, 1],
     [13, 6, 4, 9, 8,15, 3, 0,11, 1, 2,12, 5,10,14, 7],
     [ 1,10,13, 0, 6, 9, 8, 7, 4,15,14, 3,11, 5, 2,12]],
    [[ 7,13,14, 3, 0, 6, 9,10, 1, 2, 8, 5,11,12, 4,15],
     [13, 8,11, 5, 6,15, 0, 3, 4, 7, 2,12, 1,10,14, 9],
     [10, 6, 9, 0,12,11, 7,13,15, 1, 3,14, 5, 2, 8, 4],
     [ 3,15, 0, 6,10, 1,13, 8, 9, 4, 5,11,12, 7, 2,14]],
    [[ 2,12, 4, 1, 7,10,11, 6, 8, 5, 3,15,13, 0,14, 9],
     [14,11, 2,12, 4, 7,13, 1, 5, 0,15,10, 3, 9, 8, 6],
     [ 4, 2, 1,11,10,13, 7, 8,15, 9,12, 5, 6, 3, 0,14],
     [11, 8,12, 7, 1,14, 2,13, 6,15, 0, 9,10, 4, 5, 3]],
    [[12, 1,10,15, 9, 2, 6, 8, 0,13, 3, 4,14, 7, 5,11],
     [10,15, 4, 2, 7,12, 9, 5, 6, 1,13,14, 0,11, 3, 8],
     [ 9,14,15, 5, 2, 8,12, 3, 7, 0, 4,10, 1,13,11, 6],
     [ 4, 3, 2,12, 9, 5,15,10,11,14, 1, 7, 6, 0, 8,13]],
    [[ 4,11, 2,14,15, 0, 8,13, 3,12, 9, 7, 5,10, 6, 1],
     [13, 0,11, 7, 4, 9, 1,10,14, 3, 5,12, 2,15, 8, 6],
     [ 1, 4,11,13,12, 3, 7,14,10,15, 6, 8, 0, 5, 9, 2],
     [ 6,11,13, 8, 1, 4,10, 7, 9, 5, 0,15,14, 2, 3,12]],
    [[13, 2, 8, 4, 6,15,11, 1,10, 9, 3,14, 5, 0,12, 7],
     [ 1,15,13, 8,10, 3, 7, 4,12, 5, 6,11, 0,14, 9, 2],
     [ 7,11, 4, 1, 9,12,14, 2, 0, 6,10,13,15, 3, 5, 8],
     [ 2, 1,14, 7, 4,10, 8,13,15,12, 9, 0, 3, 5, 6,11]],
]


def hex_to_bits(hex_str):
    bits = []
    for ch in hex_str:
        bits.extend([int(b) for b in bin(int(ch, 16))[2:].zfill(4)])
    return bits

def bits_to_hex(bits):
    return "".join(
        hex(int("".join(str(b) for b in bits[i:i+4]), 2))[2:]
        for i in range(0, len(bits), 4)
    )

def permute(bits, table):
    # reorder bits using a 1-indexed table
    return [bits[pos - 1] for pos in table]

def xor(a, b):
    return [x ^ y for x, y in zip(a, b)]

def rotate_left(bits, n):
    return bits[n:] + bits[:n]


def make_round_keys(seg_a, seg_b):
    # combine two 32-bit key segments, run through DES key schedule
    # output: 16 round keys of 48 bits each
    combined = hex_to_bits(seg_a + seg_b)
    bits_56   = permute(combined, PC1)       # drop parity bits -> 56 bits
    C, D      = bits_56[:28], bits_56[28:]   # split into two 28-bit halves
    keys = []
    for shift in SHIFT_SCHEDULE:
        C = rotate_left(C, shift)
        D = rotate_left(D, shift)
        keys.append(permute(C + D, PC2))     # compress to 48 bits -> one round key
    return keys


def apply_sboxes(bits_48):
    # split 48 bits into 8 groups of 6, run each through its S-box
    # row = first and last bit of the group, col = middle 4 bits
    # each group: 6 bits in -> 4 bits out, total 48 -> 32
    output = []
    for i in range(8):
        g   = bits_48[i*6 : i*6+6]
        row = g[0]*2 + g[5]
        col = g[1]*8 + g[2]*4 + g[3]*2 + g[4]
        output.extend([int(b) for b in bin(S_BOXES[i][row][col])[2:].zfill(4)])
    return output


def F(R, K):
    # the round function: expand R, XOR with key, S-boxes, permute
    expanded    = permute(R, E_TABLE)    # 32 -> 48
    xored       = xor(expanded, K)       # mix in the round key
    substituted = apply_sboxes(xored)    # 48 -> 32 via S-boxes
    return permute(substituted, P_TABLE) # shuffle the bits


def feistel_rounds(L, R, keys, reverse=False):
    # run 16 Feistel rounds
    # reverse=False -> encryption (keys go forward)
    # reverse=True  -> decryption (keys go backward)
    key_order = list(reversed(keys)) if reverse else keys
    for K in key_order:
        L, R = R, xor(L, F(R, K))
    return R, L  # final swap after round 16


def process(text_hex, key_hex, decrypt=False):
    # validate inputs
    if len(text_hex) != 64:
        raise ValueError(f"input must be 64 hex chars (256 bits), got {len(text_hex)}")
    if len(key_hex) != 64:
        raise ValueError(f"key must be 64 hex chars (256 bits), got {len(key_hex)}")
    if not all(c in "0123456789abcdefABCDEF" for c in text_hex):
        raise ValueError("input contains non-hex characters")

    text_hex = text_hex.lower()
    key_hex  = key_hex.lower()
    output   = ""

    for pair in range(4):
        a, b = pair*2, pair*2+1

        # apply IP to the message pair -> split into L and R
        msg_bits = hex_to_bits(text_hex[a*8:a*8+8] + text_hex[b*8:b*8+8])
        after_ip = permute(msg_bits, IP)
        L, R     = after_ip[:32], after_ip[32:]

        # generate 16 round keys from the key pair
        rkeys = make_round_keys(key_hex[a*8:a*8+8], key_hex[b*8:b*8+8])

        # run Feistel rounds, apply IP-inverse to get the output block
        L, R    = feistel_rounds(L, R, rkeys, reverse=decrypt)
        output += bits_to_hex(permute(L + R, IP_INV))

    return output


def encrypt(plaintext, key):
    return process(plaintext, key, decrypt=False)

def decrypt(ciphertext, key):
    return process(ciphertext, key, decrypt=True)


if __name__ == "__main__":

    tests = [
        ("TC-01  all zeros",              "00"*32, "00"*32),
        ("TC-02  all ones",               "ff"*32, "ff"*32),
        ("TC-03  incremental",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        ("TC-04  one-bit plaintext change",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1e"),
        ("TC-05  one-bit key change",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1e",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
    ]

    print("HBEA - Step 3 & 4: Encryption + Decryption Test")

    for name, key, pt in tests:
        ct        = encrypt(pt, key)
        recovered = decrypt(ct, key)
        status    = "PASS" if recovered == pt.lower() else "FAIL"
        print(f"\n{name}")
        print(f"  Plaintext  : {pt}")
        print(f"  Ciphertext : {ct}")
        print(f"  Recovered  : {recovered}")
        print(f"  Result     : {status}")

    print("\n--- invalid input tests ---")
    for bad in ["tooshort", "ZZ"*32]:
        try:
            encrypt(bad, "00"*32)
        except ValueError as e:
            print(f"  caught: {e}")
