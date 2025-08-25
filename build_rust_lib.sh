#!/bin/bash

cargo build --release
objcopy --remove-section .llvmbc --remove-section .llvmcmd target/release/libclassifier.a
cp target/release/libclassifier.a libclassifier.o
touch .libclassifier.o.cmd