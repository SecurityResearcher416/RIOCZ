# RIO_CZ

## Compilation

1. Install kernel headers for target kernel
2. Install packages necessary for compiling kernel module
3. Install rust
4. Run `./build_rust_lib.sh` to compile the rust portion of the module
5. Run `make` to compile the kernel module itself
6. If successful, there should be a `./build/classifier.ko` file

## How to Run

1. Install [FEMU v9.0.1](https://github.com/MoatLab/FEMU/releases/tag/femu-v9.0.1)
2. Run `run-zns.sh` to start FEMU
3. Compile `RIO_CZ` for the kernel used by FEMU
4. Format the emulate ZNS device with BTRFS
5. Load `classifier.ko` with the emulate ZNS device as the target