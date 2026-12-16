"""
HBEA - Step 3: Encryption + Decryption
Author: Hebat
Course: MADR-CS281

Encrypts and decrypts a 256-bit plaintext using a 256-bit master key.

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

ASSUMPTIONS (documented here because the project spec leaves some details open):
  A1: The 8 message segments are paired consecutively: (Seg1,Seg2), (Seg3,Seg4),
      (Seg5,Seg6), (Seg7,Seg8). Each 64-bit pair gets its own IP application.
      This matches Figure 2 and Figure 3 in the project spec.
  A2: The key schedule uses the standard DES approach: PC-1 (64->56 bits),
      left rotations per SHIFT_SCHEDULE, PC-2 (56->48 bits). This is the most
      direct reading of Figure 1 since the spec references DES tables throughout.
  A3: All four Feistel pairs use the same set of 16 round keys, derived from
      their corresponding key pair. Key pair i uses key segments (2i-1, 2i).
  A4: 16 Feistel rounds per pair, with a final swap before IP-inverse, following
      the standard DES Feistel structure shown in Appendix II.
"""

import os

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


# ── helpers ──────────────────────────────────────────────────────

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

def bits_changed(hex_a, hex_b):
    # count how many bits differ between two hex strings of the same length
    return bin(int(hex_a, 16) ^ int(hex_b, 16)).count("1")


# ── key schedule ─────────────────────────────────────────────────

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


# ── round function with full trace ───────────────────────────────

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

def F_with_trace(R, K):
    # round function that returns both the result and all intermediate values
    expanded    = permute(R, E_TABLE)    # 32 -> 48
    xored       = xor(expanded, K)       # mix in the round key
    substituted = apply_sboxes(xored)    # 48 -> 32 via S-boxes
    result      = permute(substituted, P_TABLE)
    return result, {
        "expanded": bits_to_hex(expanded),
        "xor":      bits_to_hex(xored),
        "sbox_out": bits_to_hex(substituted),
        "p_out":    bits_to_hex(result),
    }

def F(R, K):
    result, _ = F_with_trace(R, K)
    return result


# ── Feistel engine ───────────────────────────────────────────────

def feistel_rounds_traced(L, R, keys, reverse=False):
    # run 16 Feistel rounds and record every intermediate value
    key_order = list(reversed(keys)) if reverse else keys
    rounds = []
    for i, K in enumerate(key_order, start=1):
        f_result, f_trace = F_with_trace(R, K)
        new_R = xor(L, f_result)
        rounds.append({
            "round":    i,
            "L_in":     bits_to_hex(L),
            "R_in":     bits_to_hex(R),
            "key":      bits_to_hex(K),
            "E_out":    f_trace["expanded"],
            "xor_out":  f_trace["xor"],
            "sbox_out": f_trace["sbox_out"],
            "P_out":    f_trace["p_out"],
            "L_out":    bits_to_hex(R),
            "R_out":    bits_to_hex(new_R),
        })
        L, R = R, new_R
    return R, L, rounds  # final swap after round 16


# ── main encrypt/decrypt ─────────────────────────────────────────

def process(text_hex, key_hex, decrypt=False, verbose=False):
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
    trace    = []   # collects all intermediate values across all 4 pairs

    for pair in range(4):
        a, b = pair*2, pair*2+1

        # apply IP to the message pair
        seg_a_msg = text_hex[a*8 : a*8+8]
        seg_b_msg = text_hex[b*8 : b*8+8]
        msg_bits  = hex_to_bits(seg_a_msg + seg_b_msg)
        after_ip  = permute(msg_bits, IP)
        L, R      = after_ip[:32], after_ip[32:]

        # generate 16 round keys from the corresponding key pair
        seg_a_key = key_hex[a*8 : a*8+8]
        seg_b_key = key_hex[b*8 : b*8+8]
        rkeys     = make_round_keys(seg_a_key, seg_b_key)

        # run Feistel rounds with full trace
        L, R, rounds = feistel_rounds_traced(L, R, rkeys, reverse=decrypt)

        # apply IP-inverse to get the output block
        block_out = bits_to_hex(permute(L + R, IP_INV))
        output   += block_out

        trace.append({
            "pair":       pair + 1,
            "seg_a_msg":  seg_a_msg,
            "seg_b_msg":  seg_b_msg,
            "seg_a_key":  seg_a_key,
            "seg_b_key":  seg_b_key,
            "ip_input":   seg_a_msg + seg_b_msg,
            "ip_output":  bits_to_hex(after_ip),
            "L0":         bits_to_hex(after_ip[:32]),
            "R0":         bits_to_hex(after_ip[32:]),
            "round_keys": [bits_to_hex(k) for k in rkeys],
            "rounds":     rounds,
            "output":     block_out,
        })

        if verbose:
            print(f"\n  Pair {pair+1}  (msg segs {a+1}&{b+1}, key segs {a+1}&{b+1})")
            print(f"    IP input  : {seg_a_msg}{seg_b_msg}")
            print(f"    IP output : {bits_to_hex(after_ip)}")
            print(f"    L0={bits_to_hex(after_ip[:32])}  R0={bits_to_hex(after_ip[32:])}")
            print(f"    Round key 1  : {bits_to_hex(rkeys[0])}")
            print(f"    Round key 16 : {bits_to_hex(rkeys[15])}")
            r1 = rounds[0]
            print(f"    Round 1:")
            print(f"      L_in={r1['L_in']}  R_in={r1['R_in']}")
            print(f"      E(R)={r1['E_out']}  XOR={r1['xor_out']}")
            print(f"      S   ={r1['sbox_out']}  P={r1['P_out']}")
            print(f"      L_out={r1['L_out']}  R_out={r1['R_out']}")
            print(f"    Output block : {block_out}")

    return output, trace


def encrypt(plaintext, key, verbose=False):
    result, trace = process(plaintext, key, decrypt=False, verbose=verbose)
    return result, trace

def decrypt(ciphertext, key, verbose=False):
    result, trace = process(ciphertext, key, decrypt=True, verbose=verbose)
    return result, trace


# ── test report writer ───────────────────────────────────────────

def write_report(results, path="results/test_report.txt"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    lines = ["HBEA Functional Test Report", "=" * 70]

    for r in results:
        lines += [
            "",
            "=" * 70,
            f"{r['id']}",
            "=" * 70,
            f"Master key : {r['key']}",
            f"Plaintext  : {r['plaintext']}",
            f"Ciphertext : {r['ciphertext']}",
            f"Decrypted  : {r['decrypted']}",
            f"Encryption : {r['enc_status']}",
            f"Decryption : {r['dec_status']}",
        ]
        for p in r["enc_trace"]:
            lines += [
                "",
                f"  -- Pair {p['pair']} (msg segs {p['seg_a_msg']} + {p['seg_b_msg']}) --",
                f"  IP input  : {p['ip_input']}",
                f"  IP output : {p['ip_output']}",
                f"  L0={p['L0']}  R0={p['R0']}",
                f"  Round key 1  : {p['round_keys'][0]}",
                f"  Round key 16 : {p['round_keys'][15]}",
                f"  Round 1 intermediate values:",
            ]
            r1 = p["rounds"][0]
            lines += [
                f"    L_in={r1['L_in']}  R_in={r1['R_in']}  K={r1['key']}",
                f"    E(R)={r1['E_out']}",
                f"    XOR ={r1['xor_out']}",
                f"    S   ={r1['sbox_out']}",
                f"    P   ={r1['P_out']}",
                f"    L_out={r1['L_out']}  R_out={r1['R_out']}",
            ]

    # bit change comparison
    ciphertexts = {r["id"]: r["ciphertext"] for r in results if r["ciphertext"]}
    lines += ["", "=" * 70, "Single-bit change comparisons (out of 256 ciphertext bits)"]
    if "TC-03" in ciphertexts and "TC-04" in ciphertexts:
        n = bits_changed(ciphertexts["TC-03"], ciphertexts["TC-04"])
        lines.append(f"  TC-03 vs TC-04 (one-bit plaintext change, same key) : {n} bits changed")
    if "TC-03" in ciphertexts and "TC-05" in ciphertexts:
        n = bits_changed(ciphertexts["TC-03"], ciphertexts["TC-05"])
        lines.append(f"  TC-03 vs TC-05 (one-bit key change, same plaintext) : {n} bits changed")

    all_pass = all(r["enc_status"] == "PASS" and r["dec_status"] == "PASS" for r in results)
    lines += ["", f"OVERALL: {'PASS' if all_pass else 'FAIL'}"]

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"\nFull report saved to: {path}")


# ── run all tests ────────────────────────────────────────────────

if __name__ == "__main__":

    tests = [
        ("TC-01", "00"*32, "00"*32),
        ("TC-02", "ff"*32, "ff"*32),
        ("TC-03",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        ("TC-04",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1e"),
        ("TC-05",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1e",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
    ]

    print("HBEA - Step 3 & 4: Encryption + Decryption Test")
    print("=" * 70)

    results = []
    for tc_id, key, pt in tests:
        print(f"\n{tc_id}  key={key[:8]}...  plaintext={pt[:8]}...")

        try:
            ct, enc_trace = encrypt(pt, key, verbose=True)
            enc_status = "PASS"
        except Exception as e:
            print(f"  ENCRYPTION FAILED: {e}")
            results.append({"id": tc_id, "key": key, "plaintext": pt,
                            "ciphertext": None, "decrypted": None,
                            "enc_status": "FAIL", "dec_status": "NOT RUN",
                            "enc_trace": []})
            continue

        try:
            recovered, _ = decrypt(ct, key)
            dec_status = "PASS" if recovered == pt.lower() else "FAIL"
        except Exception as e:
            print(f"  DECRYPTION FAILED: {e}")
            dec_status = "FAIL"
            recovered  = None

        print(f"\n  Ciphertext : {ct}")
        print(f"  Recovered  : {recovered}")
        print(f"  Encryption : {enc_status}   Decryption : {dec_status}")

        results.append({"id": tc_id, "key": key, "plaintext": pt,
                        "ciphertext": ct, "decrypted": recovered,
                        "enc_status": enc_status, "dec_status": dec_status,
                        "enc_trace": enc_trace})

    # bit change comparisons
    print("\n" + "=" * 70)
    print("Single-bit change comparisons (out of 256 ciphertext bits):")
    cts = {r["id"]: r["ciphertext"] for r in results if r["ciphertext"]}
    if "TC-03" in cts and "TC-04" in cts:
        print(f"  TC-03 vs TC-04 (one-bit plaintext change): {bits_changed(cts['TC-03'], cts['TC-04'])} bits changed")
    if "TC-03" in cts and "TC-05" in cts:
        print(f"  TC-03 vs TC-05 (one-bit key change):       {bits_changed(cts['TC-03'], cts['TC-05'])} bits changed")

    # invalid input tests
    print("\n" + "=" * 70)
    print("Invalid input tests:")
    for desc, bad_pt, bad_key in [
        ("plaintext too short",    "abcd",    "00"*32),
        ("plaintext too long",     "00"*33,   "00"*32),
        ("non-hex plaintext",      "g"+"0"*63,"00"*32),
        ("key too short",          "00"*32,   "abcd"),
        ("non-hex key",            "00"*32,   "z"*64),
    ]:
        try:
            encrypt(bad_pt, bad_key)
            print(f"  FAIL  {desc}: input was accepted (should have been rejected)")
        except ValueError as e:
            print(f"  PASS  {desc}: {e}")

    # overall result
    all_pass = all(r["enc_status"] == "PASS" and r["dec_status"] == "PASS" for r in results)
    print("\n" + "=" * 70)
    print(f"OVERALL: {'PASS' if all_pass else 'FAIL'}")

    # write full report to file
    write_report(results)
