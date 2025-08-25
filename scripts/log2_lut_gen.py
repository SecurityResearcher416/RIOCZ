import sys
import math

SCALE = 10000
MAX = 4096

def generate_lut(scale: int, max: int):
    lut = [0]  # entropy(0) is undefined, we store 0 as a safe default

    for i in range(1, MAX + 1):
        p = i / MAX
        entropy = -p * math.log2(p)
        scaled = round(entropy * SCALE)
        lut.append(scaled)

    return lut

def print_rust_array(lut: list[int]):
    print(f"const LOG2_LUT: [u32; {len(lut)}] = [")
    for i in range(0, len(lut), 8):
        chunk = lut[i:i+8]
        values = ", ".join(f"{val:5}" for val in chunk)
        print(f"    {values},")
    print("];")

if __name__ == "__main__":
    argc = len(sys.argv)
    scale = 10000
    max_ = 4096
    if argc == 2:
        scale = int(sys.argv[1])
    elif argc > 2:
        scale = int(sys.argv[1])
        max_ = int(sys.argv[2])
    lut = generate_lut(scale, max_)
    print_rust_array(lut)
