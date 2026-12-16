"""
HBEA - Step 1: Key Generation
Course: MADR-CS281
Author: Hebat

WHAT THIS FILE DOES:
  We need a 256-bit key to use in encryption.
  Instead of picking a random key, we take a string (like a course ID),
  run it through SHA-256, and that gives us 256 bits of output.
  Then we chop that output into 8 equal pieces (32 bits each).
  Those 8 pieces become our 8 key segments used later in encryption.

WHY SHA-256:
  SHA-256 is a one-way hash function — you can't reverse it.
  Any change to the input string completely changes the output.
  It always produces exactly 256 bits (64 hex characters) no matter
  how long or short the input string is.

NOTE: hashing a predictable string (like an email or course ID)
  does NOT make a secure key in real life — this is just for the
  class project. In a real system you'd use a proper random key.
"""

import hashlib  # Python's built-in library for hashing


# ─────────────────────────────────────────────
# FUNCTION 1: Generate the master key
# ─────────────────────────────────────────────

def generate_master_key(input_string):
    """
    Takes any string, converts it to bytes, then hashes it with SHA-256.

    SHA-256 always outputs 256 bits = 32 bytes = 64 hex characters.
    We use .hexdigest() so we get a readable hex string back,
    not raw bytes.

    Example:
      input  → "HBEA2026"
      output → "bca40180db9d1052..." (64 hex chars)
    """
    # encode() turns the string into bytes (SHA-256 needs bytes, not a string)
    input_bytes = input_string.encode("utf-8")

    # run SHA-256 on the bytes, return the result as a hex string
    digest = hashlib.sha256(input_bytes).hexdigest()

    return digest  # 64 hex characters = 256 bits


# ─────────────────────────────────────────────
# FUNCTION 2: Split the key into 8 segments
# ─────────────────────────────────────────────

def split_into_segments(hex_key):
    """
    Takes the 64-character hex master key and cuts it into 8 equal pieces.

    Each piece is 8 hex characters = 32 bits.
    8 segments × 32 bits = 256 bits total — matches the full key.

    We just slice the string in steps of 8:
      chars 0–7   → Segment 1
      chars 8–15  → Segment 2
      ...and so on
    """
    # list comprehension: for each i from 0 to 7, grab 8 chars starting at i*8
    return [hex_key[i*8 : i*8+8] for i in range(8)]


# ─────────────────────────────────────────────
# HELPER: Convert hex string to a list of bits
# ─────────────────────────────────────────────

def hex_to_bits(hex_str):
    """
    Converts a hex string into a list of individual 0s and 1s.
    We need this later when applying permutation tables,
    which work bit by bit.

    How it works:
      - Each hex character represents 4 bits (a "nibble")
      - int(ch, 16) converts the hex char to an integer
      - bin(...)[2:] converts that integer to a binary string (removes '0b' prefix)
      - .zfill(4) pads with leading zeros to make sure we always get 4 bits
      - we split that into individual digits and add to our list

    Example: "F" → 15 → "1111" → [1, 1, 1, 1]
    Example: "A" → 10 → "1010" → [1, 0, 1, 0]
    """
    bits = []
    for ch in hex_str:
        # convert one hex character → 4-bit binary string → list of ints
        four_bits = bin(int(ch, 16))[2:].zfill(4)
        bits.extend([int(b) for b in four_bits])
    return bits


# ─────────────────────────────────────────────
# MAIN: Run everything and print the results
# ─────────────────────────────────────────────

if __name__ == "__main__":

    # TODO: replace with the instructor's official input string when you get it
    INPUT = "HBEA2026"

    print("=" * 60)
    print("HBEA - Step 1: Key Generation")
    print("=" * 60)

    # Step 1: hash the input string
    master_key = generate_master_key(INPUT)

    print(f"\nInput string  : {INPUT}")
    print(f"SHA-256 output: {master_key}")
    print(f"Length check  : {len(master_key)} hex chars × 4 bits = {len(master_key)*4} bits")

    # Step 2: split into 8 segments
    segments = split_into_segments(master_key)

    print("\nKey segments (each is 32 bits = 8 hex chars):")
    for i, seg in enumerate(segments, 1):
        bits = hex_to_bits(seg)
        print(f"  Key-Seg{i}: {seg}  →  bits: {''.join(str(b) for b in bits)}")

    # Sanity check: joining all 8 segments back together should give the original key
    if "".join(segments) == master_key:
        print("\n✓ All 8 segments reassemble back to the original master key")
    else:
        print("\n✗ ERROR: segments don't match the master key")
