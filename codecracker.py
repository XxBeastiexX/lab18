from itertools import product

# Read encrypted file
with open("flag.enc", "rb") as file:
    encrypted = file.read()

# Known PNG header
png_header = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452"
)

# Recover the first 16 keystream bytes
keystream = bytes(
    c ^ p for c, p in zip(encrypted, png_header)
)

print("File size:", len(encrypted))
print("Encrypted header:", encrypted[:16].hex())
print("PNG header:", png_header.hex())
print("Keystream:", keystream.hex())


# Perform one LFSR clock cycle
def lfsr_step(state, size, tap1, tap2):
    output = state & 1

    feedback = (
        (state >> (size - tap1)) ^
        (state >> (size - tap2))
    ) & 1

    state = state >> 1
    state |= feedback << (size - 1)

    return state, output


# Generate one byte from an LFSR
def lfsr_byte(state, size, tap1, tap2):
    value = 0

    for i in range(8):
        state, bit = lfsr_step(
            state, size, tap1, tap2
        )

        value |= bit << i

    return state, value


# Generate combined keystream
def generate_keystream(seed1, seed2, length):
    state1 = seed1
    state2 = seed2

    stream = []

    for i in range(length):

        state1, byte1 = lfsr_byte(
            state1, 12, 2, 7
        )

        state2, byte2 = lfsr_byte(
            state2, 19, 5, 11
        )

        random_byte = (byte1 + byte2) % 255

        stream.append(random_byte)

    return bytes(stream)


# Recover the starting states
def crack_lfsr(keystream):

    for seed1 in range(4096):

        if seed1 % 500 == 0:
            print("Testing seed1:", seed1)

        state1 = seed1
        possible_bytes = []

        # Derive the first three bytes of register 2
        for key_byte in keystream[:3]:

            state1, byte1 = lfsr_byte(
                state1, 12, 2, 7
            )

            byte2 = (key_byte - byte1) % 255

            # Handle modulo 255 ambiguity
            if byte2 == 0:
                possible_bytes.append([0, 255])
            else:
                possible_bytes.append([byte2])

        # Test possible byte combinations
        for candidate in product(*possible_bytes):

            bits = []

            for byte in candidate:
                for i in range(8):
                    bits.append((byte >> i) & 1)

            # Reconstruct the 19-bit starting state
            seed2 = 0

            for i in range(19):
                seed2 |= bits[i] << i

            # Verify against the known keystream
            generated = generate_keystream(
                seed1, seed2, len(keystream)
            )

            if generated == keystream:
                return seed1, seed2

    return None


# Execute the attack
result = crack_lfsr(keystream)

if result is None:
    print("Could not crack LFSRs")
    exit()

seed1, seed2 = result

# Display recovered starting states
print("\nLFSRs successfully cracked!")
print("Register 1 seed:", seed1)
print("Register 2 seed:", seed2)
print("Register 1 binary:", format(seed1, "012b"))
print("Register 2 binary:", format(seed2, "019b"))

print("\nKnown keystream:", keystream.hex())

print("Generated keystream:",
      generate_keystream(seed1, seed2, 16).hex())


# Generate the full keystream
full_keystream = generate_keystream(
    seed1, seed2, len(encrypted)
)

# Decrypt the image using XOR
decrypted = bytes(
    c ^ k for c, k in zip(encrypted, full_keystream)
)

# Save the decrypted image
with open("flag.png", "wb") as file:
    file.write(decrypted)

print("\nDecrypted image saved as flag.png")
print("PNG header valid:", decrypted[:16] == png_header)
print("Decrypted file size:", len(decrypted))
