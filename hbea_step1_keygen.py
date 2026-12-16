"""
HBEA - Step 1: Key Generation
Author: Hebat
Course: MADR-CS281

Hashes the input string with SHA-256 to get a 256-bit master key,
then splits it into 8 segments of 32 bits each (Key-Seg1 to Key-Seg8).
These segments are used as the key material for the Feistel rounds.

NOTE: hashing a predictable string does not create a secure key in real life.
This is just the method used for this course project.
"""

import hashlib


def generate_master_key(input_string):
    # encode string to bytes first, then hash with SHA-256
    # hexdigest() gives back 64 hex characters = 256 bits
    return hashlib.sha256(input_string.encode("utf-8")).hexdigest()


def split_into_segments(hex_key):
    # cut the 64-char hex string into 8 equal pieces of 8 chars each
    # 8 hex chars = 32 bits, so 8 x 32 = 256 bits total
    return [hex_key[i*8 : i*8+8] for i in range(8)]


def hex_to_bits(hex_str):
    # convert a hex string to a flat list of 0s and 1s
    # each hex character = 4 bits, e.g. "F" -> [1,1,1,1]
    bits = []
    for ch in hex_str:
        bits.extend([int(b) for b in bin(int(ch, 16))[2:].zfill(4)])
    return bits


if __name__ == "__main__":

    # TODO: replace with the instructor's official input string
    INPUT = "HBEA2026"

    master_key = generate_master_key(INPUT)
    segments   = split_into_segments(master_key)

    print("HBEA - Step 1: Key Generation")
    print(f"\nInput        : {INPUT}")
    print(f"SHA-256 hash : {master_key}  ({len(master_key)*4} bits)")

    print("\nKey segments (32 bits each):")
    for i, seg in enumerate(segments, 1):
        bits = hex_to_bits(seg)
        print(f"  Seg{i}: {seg}  ->  {''.join(str(b) for b in bits)}")

    # sanity check: joining all 8 segments should give back the original key
    if "".join(segments) == master_key:
        print("\n✓ segments reassemble correctly")
