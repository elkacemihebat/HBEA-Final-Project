"""
HBEA - Step 2: Key + Message Preprocessing
Course: MADR-CS281
Author: Hebat

WHAT THIS FILE DOES:
  Before we can encrypt anything, we need to prepare two things:

  1. KEY PREPROCESSING (Figure 1 in the project):
     We have 8 key segments (32 bits each).
     We pair them up: (Seg1+Seg2), (Seg3+Seg4), (Seg5+Seg6), (Seg7+Seg8).
     Each pair gets combined into 64 bits, then we run the DES key schedule
     on it — this gives us 16 "round keys" of 48 bits each.
     Those round keys are what actually get XOR'd with the message during encryption.

  2. MESSAGE PREPROCESSING (Figure 2 in the project):
     We have 8 message segments (32 bits each), same pairing.
     Each 64-bit pair goes through the Initial Permutation (IP),
     which scrambles the bit positions according to a fixed table.
     Then we split the result into a Left half (L0) and Right half (R0),
     32 bits each. These become the starting point for the Feistel rounds.

WHY DO WE NEED THE IP?
  The IP doesn't add security on its own — it's just a fixed bit shuffle
  inherited from DES. It spreads the input bits out before encryption starts.

WHY DO WE NEED ROUND KEYS?
  One key repeated for 16 rounds would be weak. The key schedule (PC1 → shift → PC2)
  creates 16 different 48-bit keys from the original 64-bit input so each round
  uses slightly different key material.
"""

# ─────────────────────────────────────────────
# DES TABLES
# (copy these exactly — the bit positions matter)
# ─────────────────────────────────────────────

# PC-1: selects 56 bits out of the 64-bit key pair
# It drops the 8 parity bits that DES doesn't use for encryption
# Then splits the remaining 56 bits into two 28-bit halves (C and D)
PC1 = [
    57, 49, 41, 33, 25, 17,  9,   # first 28 bits → left half C
     1, 58, 50, 42, 34, 26, 18,
    10,  2, 59, 51, 43, 35, 27,
    19, 11,  3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,   # next 28 bits → right half D
     7, 62, 54, 46, 38, 30, 22,
    14,  6, 61, 53, 45, 37, 29,
    21, 13,  5, 28, 20, 12,  4,
]

# PC-2: compresses the 56-bit shifted key down to 48 bits
# This 48-bit output is the actual round key used during encryption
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

# How many positions to rotate the key halves left each round
# 16 values for 16 rounds — small rotations (1 or 2 bits at a time)
SHIFT_SCHEDULE = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

# IP: Initial Permutation applied to each 64-bit message pair
# Reads: "output bit 1 comes from input bit 58", etc.
# It doesn't do anything cryptographic — just shuffles the bits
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


# ─────────────────────────────────────────────
# HELPER FUNCTIONS
# ─────────────────────────────────────────────

def hex_to_bits(hex_str):
    """
    Converts a hex string to a list of bits (0s and 1s).
    Every hex character = 4 bits, so "AB" → [1,0,1,0, 1,0,1,1].
    """
    bits = []
    for ch in hex_str:
        four_bits = bin(int(ch, 16))[2:].zfill(4)
        bits.extend([int(b) for b in four_bits])
    return bits

def bits_to_hex(bits):
    """
    Converts a list of bits back to a hex string.
    Groups bits into chunks of 4 and converts each group to one hex character.
    """
    return "".join(
        hex(int("".join(str(b) for b in bits[i:i+4]), 2))[2:]
        for i in range(0, len(bits), 4)
    )

def permute(bits, table):
    """
    Reorders a list of bits according to a permutation table.
    The table uses 1-based positions (bit 1 = bits[0]).

    Example: table = [3, 1, 2] on bits [A, B, C] → [C, A, B]
    """
    return [bits[pos - 1] for pos in table]

def rotate_left(bits, n):
    """
    Rotates a list of bits left by n positions (circular — wraps around).
    Example: [1,0,0,1,1] rotated left 1 → [0,0,1,1,1]
    """
    return bits[n:] + bits[:n]


# ─────────────────────────────────────────────
# KEY PREPROCESSING
# ─────────────────────────────────────────────

def make_round_keys(seg_a, seg_b):
    """
    Takes two 32-bit key segments and produces 16 round keys (48 bits each).

    Step by step:
      1. Combine the two 32-bit hex strings into one 64-bit string
      2. Convert to bits and apply PC-1:
           - drops 8 parity bits → 56 bits remain
           - splits into left half C (bits 0–27) and right half D (bits 28–55)
      3. For each of 16 rounds:
           - rotate C and D left by the amount in SHIFT_SCHEDULE
           - combine C+D and apply PC-2 to compress from 56 → 48 bits
           - that 48-bit result is the round key for this round
    """

    # combine the two 32-bit segments into 64 bits
    combined_bits = hex_to_bits(seg_a + seg_b)  # 64 bits total

    # PC-1: drop parity bits and split into two 28-bit halves
    bits_56 = permute(combined_bits, PC1)  # 56 bits (parity bits dropped)
    C = bits_56[:28]   # left half
    D = bits_56[28:]   # right half

    round_keys = []

    for shift in SHIFT_SCHEDULE:  # one iteration per round (16 total)
        # rotate both halves left by the specified amount
        C = rotate_left(C, shift)
        D = rotate_left(D, shift)

        # combine C and D, then compress to 48 bits with PC-2
        # this 48-bit result is the round key for this round
        round_key = permute(C + D, PC2)
        round_keys.append(round_key)

    return round_keys  # list of 16 round keys, each 48 bits


# ─────────────────────────────────────────────
# MESSAGE PREPROCESSING
# ─────────────────────────────────────────────

def apply_ip(seg_a, seg_b):
    """
    Takes two 32-bit message segments and prepares them for the Feistel rounds.

    Step by step:
      1. Combine the two 32-bit hex strings into one 64-bit string
      2. Apply the Initial Permutation (IP) — shuffles the bit positions
      3. Split the 64 shuffled bits into:
           L0 = first 32 bits (left half)
           R0 = last  32 bits (right half)
      These become the starting L and R for round 1 of the Feistel cipher.
    """

    # combine into 64 bits
    combined_bits = hex_to_bits(seg_a + seg_b)

    # apply IP — just a fixed shuffle of bit positions
    after_ip = permute(combined_bits, IP)

    # split down the middle
    L0 = after_ip[:32]   # left half
    R0 = after_ip[32:]   # right half

    return L0, R0


# ─────────────────────────────────────────────
# MAIN: Show output for all 4 pairs
# ─────────────────────────────────────────────

if __name__ == "__main__":

    # using TC-03 test vector (incremental pattern)
    KEY = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    MSG = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

    # split each 64-char hex string into 8 segments of 8 chars
    key_segs = [KEY[i*8 : i*8+8] for i in range(8)]
    msg_segs = [MSG[i*8 : i*8+8] for i in range(8)]

    print("=" * 60)
    print("HBEA - Step 2: Key + Message Preprocessing")
    print("=" * 60)

    for pair in range(4):
        a = pair * 2        # e.g. 0, 2, 4, 6
        b = pair * 2 + 1    # e.g. 1, 3, 5, 7

        print(f"\nPair {pair+1}  (segments {a+1} and {b+1}):")

        # key preprocessing
        rkeys = make_round_keys(key_segs[a], key_segs[b])
        print(f"  Input key segments : {key_segs[a]} + {key_segs[b]}")
        print(f"  Round keys made    : {len(rkeys)} (48 bits each)")
        print(f"  Round key 1 (hex)  : {bits_to_hex(rkeys[0])}")
        print(f"  Round key 16 (hex) : {bits_to_hex(rkeys[15])}")

        # message preprocessing
        L0, R0 = apply_ip(msg_segs[a], msg_segs[b])
        print(f"  Input msg segments : {msg_segs[a]} + {msg_segs[b]}")
        print(f"  After IP → L0      : {bits_to_hex(L0)}  (first 32 bits)")
        print(f"             R0      : {bits_to_hex(R0)}  (last 32 bits)")
