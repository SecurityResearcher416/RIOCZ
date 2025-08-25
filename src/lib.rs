#![no_std]
#![no_main]

use core::panic::PanicInfo;

pub mod classifier;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        core::arch::asm!("ud2", options(noreturn)); // cause invalid instruction (safe kernel abort)
    }
}

// https://github.com/rust-lang/rust/issues/106864
#[no_mangle]
extern "C" fn rust_eh_personality() {}

#[allow(non_snake_case)]
#[no_mangle]
extern "C" fn _Unwind_Resume() {}