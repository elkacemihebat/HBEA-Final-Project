"""
HBEA - Step 3: Encryption
Course: MADR-CS281
Author: Hebat

WHAT THIS FILE DOES:
  This is the main encryption step. We take the prepared message pairs (L0, R0)
  and key pairs from Step 2 and run them through 16 Feistel rounds.

HOW A FEISTEL ROUND WORKS:
  Each round takes a Left half (L) and Right half (R), plus a round key (K).
  It runs the Right half through the round function F, then XORs the result
  with the Left half. Then it swaps L and R:

      new_R = L XOR F(R, K)
      new_L = R           ← just move R over to the left side

  After 16 rounds, one final swap happens, then IP_INV is applied
  to get the ciphertext block.

WHAT F(R, K) DOES  (the round function):
  F takes the 32-bit R and a 48-bit round key K, and returns 32 bits:
    1. E(R)        — expand R from 32 → 48 bits (some bits get duplicated)
    2. E(R) XOR K  — mix in the round key
    3. S(...)      — 8 S-boxes chop the 48 bits into 8 groups of 6,
                     each group maps to 4 bits → 32 bits total
    4. P(...)      — permutation shuffles the 32 bits one more time

  Written as: F(R, K) = P( S( E(R) XOR K ) )

WHY A FEISTEL STRUCTURE?
  The key insight is that you don't need to invert F to decrypt.
  Decryption just runs the same structure with the round keys in reverse order.
  That's what Step 4 does.
"""

# ─────────────────────────────────────────────
# DES TABLES
# (numbers come from the Wikipedia DES supplementary materials)
# ─────────────────────────────────────────────

# Expansion table E: maps 32-bit input to 48 bits
# Some input bits appear twice — that's intentional, it's how DES works
# Read as: output bit 1 = input bit 32, output bit 2 = input bit 1, etc.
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

# P permutation: shuffles 32 bits after the S-boxes
# This spreads the S-box outputs across the whole block (diffusion)
P_TABLE = [
    16,  7, 20, 21, 29, 12, 28, 17,
     1, 15, 23, 26,  5, 18, 31, 10,
     2,  8, 24, 14, 32, 27,  3,  9,
    19, 13, 30,  6, 22, 11,  4, 25,
]

# PC-1: selects 56 bits from the 64-bit key pair (drops parity bits)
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

# PC-2: compresses 56 bits → 48-bit round key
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

# How many bits to rotate the key halves left each round
SHIFT_SCHEDULE = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

# IP: Initial Permutation — shuffles the message bits before the rounds start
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

# IP_INV: Inverse Initial Permutation — undoes IP at the very end
# Applied after the last round to produce the ciphertext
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

# 8 S-boxes — the only non-linear part of the whole algorithm
# Non-linear means you can't predict the output just by looking at the input patterns
# Each S-box takes 6 bits in and gives 4 bits out
# They're stored as a 4×16 lookup table (4 rows, 16 columns)
S_BOXES = [
    # S1
    [[14, 4,13, 1, 2,15,11, 8, 3,10, 6,12, 5, 9, 0, 7],
     [ 0,15, 7, 4,14, 2,13, 1,10, 6,12,11, 9, 5, 3, 8],
     [ 4, 1,14, 8,13, 6, 2,11,15,12, 9, 7, 3,10, 5, 0],
     [15,12, 8, 2, 4, 9, 1, 7, 5,11, 3,14,10, 0, 6,13]],
    # S2
    [[15, 1, 8,14, 6,11, 3, 4, 9, 7, 2,13,12, 0, 5,10],
     [ 3,13, 4, 7,15, 2, 8,14,12, 0, 1,10, 6, 9,11, 5],
     [ 0,14, 7,11,10, 4,13, 1, 5, 8,12, 6, 9, 3, 2,15],
     [13, 8,10, 1, 3,15, 4, 2,11, 6, 7,12, 0, 5,14, 9]],
    # S3
    [[10, 0, 9,14, 6, 3,15, 5, 1,13,12, 7,11, 4, 2, 8],
     [13, 7, 0, 9, 3, 4, 6,10, 2, 8, 5,14,12,11,15, 1],
     [13, 6, 4, 9, 8,15, 3, 0,11, 1, 2,12, 5,10,14, 7],
     [ 1,10,13, 0, 6, 9, 8, 7, 4,15,14, 3,11, 5, 2,12]],
    # S4
    [[ 7,13,14, 3, 0, 6, 9,10, 1, 2, 8, 5,11,12, 4,15],
     [13, 8,11, 5, 6,15, 0, 3, 4, 7, 2,12, 1,10,14, 9],
     [10, 6, 9, 0,12,11, 7,13,15, 1, 3,14, 5, 2, 8, 4],
     [ 3,15, 0, 6,10, 1,13, 8, 9, 4, 5,11,12, 7, 2,14]],
    # S5
    [[ 2,12, 4, 1, 7,10,11, 6, 8, 5, 3,15,13, 0,14, 9],
     [14,11, 2,12, 4, 7,13, 1, 5, 0,15,10, 3, 9, 8, 6],
     [ 4, 2, 1,11,10,13, 7, 8,15, 9,12, 5, 6, 3, 0,14],
     [11, 8,12, 7, 1,14, 2,13, 6,15, 0, 9,10, 4, 5, 3]],
    # S6
    [[12, 1,10,15, 9, 2, 6, 8, 0,13, 3, 4,14, 7, 5,11],
     [10,15, 4, 2, 7,12, 9, 5, 6, 1,13,14, 0,11, 3, 8],
     [ 9,14,15, 5, 2, 8,12, 3, 7, 0, 4,10, 1,13,11, 6],
     [ 4, 3, 2,12, 9, 5,15,10,11,14, 1, 7, 6, 0, 8,13]],
    # S7
    [[ 4,11, 2,14,15, 0, 8,13, 3,12, 9, 7, 5,10, 6, 1],
     [13, 0,11, 7, 4, 9, 1,10,14, 3, 5,12, 2,15, 8, 6],
     [ 1, 4,11,13,12, 3, 7,14,10,15, 6, 8, 0, 5, 9, 2],
     [ 6,11,13, 8, 1, 4,10, 7, 9, 5, 0,15,14, 2, 3,12]],
    # S8
    [[13, 2, 8, 4, 6,15,11, 1,10, 9, 3,14, 5, 0,12, 7],
     [ 1,15,13, 8,10, 3, 7, 4,12, 5, 6,11, 0,14, 9, 2],
     [ 7,11, 4, 1, 9,12,14, 2, 0, 6,10,13,15, 3, 5, 8],
     [ 2, 1,14, 7, 4,10, 8,13,15,12, 9, 0, 3, 5, 6,11]],
]


# ─────────────────────────────────────────────
# HELPER FUNCTIONS
# ─────────────────────────────────────────────

def hex_to_bits(hex_str):
    """Converts a hex string to a flat list of bits (0s and 1s)."""
    bits = []
    for ch in hex_str:
        bits.extend([int(b) for b in bin(int(ch, 16))[2:].zfill(4)])
    return bits

def bits_to_hex(bits):
    """Converts a list of bits back into a hex string."""
    return "".join(
        hex(int("".join(str(b) for b in bits[i:i+4]), 2))[2:]
        for i in range(0, len(bits), 4)
    )

def permute(bits, table):
    """
    Reorders bits using a permutation table.
    Table values are 1-based (1 means take the first bit).
    """
    return [bits[pos - 1] for pos in table]

def xor(a, b):
    """XORs two bit lists together element by element."""
    return [x ^ y for x, y in zip(a, b)]

def rotate_left(bits, n):
    """Circular left shift — wraps bits that fall off the left back to the right."""
    return bits[n:] + bits[:n]


# ─────────────────────────────────────────────
# KEY SCHEDULE
# ─────────────────────────────────────────────

def make_round_keys(seg_a, seg_b):
    """
    Takes two 32-bit key segments and produces 16 round keys (48 bits each).

    Process:
      - Combine into 64 bits
      - PC-1: drop parity bits → 56 bits, split into halves C (28) and D (28)
      - For each round: rotate C and D left, then PC-2 compresses to 48 bits
      - Each 48-bit result is one round key
    """
    combined = hex_to_bits(seg_a + seg_b)       # 64 bits
    bits_56  = permute(combined, PC1)            # drop parity → 56 bits
    C, D     = bits_56[:28], bits_56[28:]        # split into two halves

    keys = []
    for shift in SHIFT_SCHEDULE:
        C = rotate_left(C, shift)                # rotate left half
        D = rotate_left(D, shift)                # rotate right half
        keys.append(permute(C + D, PC2))         # compress to 48 bits → one round key

    return keys  # 16 round keys, each 48 bits


# ─────────────────────────────────────────────
# S-BOX LOOKUP
# ─────────────────────────────────────────────

def apply_sboxes(bits_48):
    """
    Splits 48 bits into 8 groups of 6 bits.
    Runs each group through its corresponding S-box.
    Each S-box maps 6 bits → 4 bits, so we get 32 bits total.

    For each 6-bit group:
      - Row  = first bit and last bit combined (gives 0–3)
      - Col  = the four middle bits (gives 0–15)
      - Look up S_BOXES[i][row][col] → integer 0–15 → 4 bits
    """
    output = []
    for i in range(8):
        group = bits_48[i*6 : i*6+6]            # grab 6 bits for S-box i

        row = group[0] * 2 + group[5]           # first and last bit → row (0–3)
        col = group[1]*8 + group[2]*4 + group[3]*2 + group[4]  # middle 4 bits → col (0–15)

        val = S_BOXES[i][row][col]              # lookup the S-box value (0–15)
        output.extend([int(b) for b in bin(val)[2:].zfill(4)])  # convert to 4 bits

    return output  # 32 bits


# ─────────────────────────────────────────────
# ROUND FUNCTION F(R, K)
# ─────────────────────────────────────────────

def F(R, K):
    """
    The Feistel round function. Takes 32-bit R and 48-bit round key K.
    Returns 32 bits.

    Steps:
      1. Expand R:  32 → 48 bits using E_TABLE (some bits get duplicated)
      2. XOR:       mix the expanded R with the round key K
      3. S-boxes:   48 → 32 bits (the only non-linear/non-reversible step)
      4. Permute:   shuffle the 32 bits with P_TABLE (spreads changes around)
    """
    expanded    = permute(R, E_TABLE)       # step 1: expand 32 → 48
    xored       = xor(expanded, K)          # step 2: XOR with round key
    substituted = apply_sboxes(xored)       # step 3: S-boxes 48 → 32
    permuted    = permute(substituted, P_TABLE)  # step 4: permute 32 → 32

    return permuted  # 32 bits


# ─────────────────────────────────────────────
# FEISTEL ROUNDS
# ─────────────────────────────────────────────

def feistel_rounds(L, R, keys, reverse=False):
    """
    Runs 16 Feistel rounds on a (L, R) pair.

    Each round:
      new_L = R                   (the old R just moves to the left)
      new_R = L XOR F(R, K)       (XOR old L with the round function output)

    If reverse=True, keys are used in reverse order (for decryption).
    If reverse=False, keys are used forward (for encryption).

    After all 16 rounds, we do one final swap before returning.
    """
    # reverse the key order for decryption; keep forward for encryption
    key_order = list(reversed(keys)) if reverse else keys

    for K in key_order:
        # Feistel swap: left becomes old right, right = old left XOR F(old right, key)
        L, R = R, xor(L, F(R, K))

    # final swap: DES always swaps one last time after the 16th round
    return R, L


# ─────────────────────────────────────────────
# FULL ENCRYPT / DECRYPT
# ─────────────────────────────────────────────

def process(text_hex, key_hex, decrypt=False):
    """
    Full HBEA encryption or decryption.

    Takes a 256-bit input (64 hex chars) and a 256-bit key (64 hex chars).
    Splits both into 8 segments, pairs them up into 4 pairs,
    and runs each pair through the full Feistel process.
    Concatenates the 4 output blocks to get the 256-bit result.

    decrypt=False → encrypt (keys go forward)
    decrypt=True  → decrypt (keys go backward)
    """

    # --- input validation ---
    if len(text_hex) != 64:
        raise ValueError(f"Input must be 64 hex chars (256 bits), got {len(text_hex)}")
    if len(key_hex) != 64:
        raise ValueError(f"Key must be 64 hex chars (256 bits), got {len(key_hex)}")
    if not all(c in "0123456789abcdefABCDEF" for c in text_hex):
        raise ValueError("Input contains non-hex characters")

    text_hex = text_hex.lower()
    key_hex  = key_hex.lower()

    output = ""

    for pair in range(4):   # 4 pairs: (0,1), (2,3), (4,5), (6,7)
        a = pair * 2        # first segment index of this pair
        b = pair * 2 + 1    # second segment index of this pair

        # grab the two message segments for this pair and combine into 64 bits
        msg_bits = hex_to_bits(text_hex[a*8 : a*8+8] + text_hex[b*8 : b*8+8])

        # apply IP — shuffles bits before the rounds start
        after_ip = permute(msg_bits, IP)
        L = after_ip[:32]   # left half
        R = after_ip[32:]   # right half

        # generate the 16 round keys from this pair's key segments
        rkeys = make_round_keys(key_hex[a*8 : a*8+8], key_hex[b*8 : b*8+8])

        # run the 16 Feistel rounds
        L, R = feistel_rounds(L, R, rkeys, reverse=decrypt)

        # apply IP_INV to get the final 64-bit output block for this pair
        block   = permute(L + R, IP_INV)
        output += bits_to_hex(block)

    return output  # 64 hex chars = 256 bits


def encrypt(plaintext, key):
    """Encrypt a 256-bit plaintext using the 256-bit key."""
    return process(plaintext, key, decrypt=False)

def decrypt(ciphertext, key):
    """Decrypt a 256-bit ciphertext using the 256-bit key."""
    return process(ciphertext, key, decrypt=True)


# ─────────────────────────────────────────────
# MAIN: Run all 5 test cases
# ─────────────────────────────────────────────

if __name__ == "__main__":

    # test vectors from the project spec
    tests = [
        ("TC-01  all zeros",
         "00"*32,
         "00"*32),
        ("TC-02  all ones",
         "ff"*32,
         "ff"*32),
        ("TC-03  incremental pattern",
         "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
         "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        ("TC-04  one-bit plaintext change  (last byte 1f→1e)",
         "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
         "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1e"),
        ("TC-05  one-bit key change        (last byte 1f→1e)",
         "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1e",
         "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
    ]

    print("=" * 65)
    print("HBEA - Step 3 & 4: Encryption + Decryption Round-Trip Test")
    print("=" * 65)

    for name, key, plaintext in tests:
        ciphertext = encrypt(plaintext, key)
        recovered  = decrypt(ciphertext, key)
        status     = "PASS ✓" if recovered == plaintext.lower() else "FAIL ✗"

        print(f"\n{name}")
        print(f"  Plaintext  : {plaintext}")
        print(f"  Ciphertext : {ciphertext}")
        print(f"  Recovered  : {recovered}")
        print(f"  Result     : {status}")

    # test that bad inputs are caught
    print("\n--- Invalid input tests ---")
    for bad_input in ["tooshort", "ZZ"*32]:
        try:
            encrypt(bad_input, "00"*32)
        except ValueError as e:
            print(f"  Caught error correctly: {e}")
