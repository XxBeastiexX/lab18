with open("flag.enc", "rb") as file:
    encrypted = file.read()

png_header = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452"
)

keystream = bytes(
    c ^ p for c, p in zip(encrypted, png_header)
)

print("File size:", len(encrypted))
print("Encrypted header:", encrypted[:16].hex())
print("PNG header:", png_header.hex())
print("Keystream:", keystream.hex())

def lfsr_step(state, size, tap1, tap2):
    output = state & 1

    feedback = (
        (state >> (size - tap1)) ^
        (state >> (size - tap2))
    ) & 1

    state = state >> 1
    state = state | (feedback << (size - 1))

    return state, output

def lfsr_byte(state, size, tap1, tap2):
    value = 0

    for i in range(8):
        state, bit = lfsr_step(
            state, size, tap1, tap2
        )

        value = (value << 1) | bit

    return state, value

def crack_lfsr(keystream):
    bits = []

    for byte in keystream:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)

    for size in range(2, 65):

        print("Testing register size:", size)

        seed = 0

        for i in range(size):
            seed |= bits[i] << i

        for tap1 in range(1, size + 1):
            for tap2 in range(tap1 + 1, size + 1):

                state = seed
                match = True

                for expected in keystream:

                    state, generated = lfsr_byte(
                        state, size, tap1, tap2
                    )

                    if generated != expected:
                        match = False
                        break

                if match:
                    return size, tap1, tap2, seed

    return None

result = crack_lfsr(keystream)

if result is None:
    print("Failed to crack LFSR")
    exit()

size, tap1, tap2, seed = result

print("\nLFSR cracked!")
print("Register size:", size)
print("Tap 1:", tap1)
print("Tap 2:", tap2)
print("Seed:", seed)
print("Seed in hex:", hex(seed))

state = seed
decrypted = bytearray()

for encrypted_byte in encrypted:

    state, key_byte = lfsr_byte(
        state, size, tap1, tap2
    )

    decrypted.append(encrypted_byte ^ key_byte)

with open("flag.png", "wb") as file:
    file.write(decrypted)

print("Decrypted file saved as flag.png")

if decrypted[:16] == png_header:
    print("PNG header successfully recovered!")
else:
    print("Incorrect PNG header")
