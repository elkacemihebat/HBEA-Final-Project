"""
HBEA - Step 2: Key + Message Preprocessing
Author: Hebat
Course: MADR-CS281

Prepares the key segments and message segments before encryption.

Key preprocessing (Figure 1):
  The 8 key segments are paired up into 4 pairs. Each pair is combined
  into 64 bits, run through PC-1 to drop parity bits (64 -> 56 bits),
  split into two 28-bit halves, rotated left each round, then compressed
  to 48 bits via PC-2. This gives 16 round keys of 48 bits each.

Message preprocessing (Figure 2):
  The 8 message segments are also paired into 4 pairs. Each pair is
  combined into 64 bits and shuffled using the DES Initial Permutation (IP).
  The result is split into L0 (left 32 bits) and R0 (right 32 bits),
  which are the starting halves for the Feistel rounds.
"""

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

# how many bits to rotate left each round (standard DES schedule)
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


def hex_to_bits(hex_str):
    # hex string -> list of bits, e.g. "0F" -> [0,0,0,0,1,1,1,1]
    bits = []
    for ch in hex_str:
        bits.extend([int(b) for b in bin(int(ch, 16))[2:].zfill(4)])
    return bits

def bits_to_hex(bits):
    # list of bits -> hex string
    return "".join(
        hex(int("".join(str(b) for b in bits[i:i+4]), 2))[2:]
        for i in range(0, len(bits), 4)
    )

def permute(bits, table):
    # reorder bits using a table (table values are 1-indexed)
    return [bits[pos - 1] for pos in table]

def rotate_left(bits, n):
    # circular left shift by n positions
    return bits[n:] + bits[:n]


def make_round_keys(seg_a, seg_b):
    # combine two 32-bit segments into 64 bits
    combined = hex_to_bits(seg_a + seg_b)

    # PC-1 drops the parity bits and gives 56 bits, split into C and D
    bits_56 = permute(combined, PC1)
    C, D = bits_56[:28], bits_56[28:]

    keys = []
    for shift in SHIFT_SCHEDULE:
        C = rotate_left(C, shift)
        D = rotate_left(D, shift)
        # PC-2 compresses C+D (56 bits) down to 48 bits -> one round key
        keys.append(permute(C + D, PC2))

    return keys  # 16 round keys, each 48 bits


def apply_ip(seg_a, seg_b):
    # combine two 32-bit segments, shuffle with IP, split into L0 and R0
    combined = hex_to_bits(seg_a + seg_b)
    after_ip = permute(combined, IP)
    return after_ip[:32], after_ip[32:]  # L0, R0


if __name__ == "__main__":

    KEY = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    MSG = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

    key_segs = [KEY[i*8:i*8+8] for i in range(8)]
    msg_segs = [MSG[i*8:i*8+8] for i in range(8)]

    print("HBEA - Step 2: Key + Message Preprocessing")

    for pair in range(4):
        a, b = pair*2, pair*2+1
        print(f"\nPair {pair+1}  (segments {a+1} and {b+1}):")

        rkeys = make_round_keys(key_segs[a], key_segs[b])
        print(f"  Key input  : {key_segs[a]} + {key_segs[b]}")
        print(f"  Round keys : {len(rkeys)} generated  |  RK1={bits_to_hex(rkeys[0])}  RK16={bits_to_hex(rkeys[15])}")

        L0, R0 = apply_ip(msg_segs[a], msg_segs[b])
        print(f"  Msg input  : {msg_segs[a]} + {msg_segs[b]}")
        print(f"  After IP   : L0={bits_to_hex(L0)}  R0={bits_to_hex(R0)}")
