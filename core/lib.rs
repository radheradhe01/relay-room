#![no_std]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

// Roles: 0 revoked, 1 reader, 2 writer, 3 owner. Actions: read, write, administer.
#[no_mangle]
pub extern "C" fn allowed(role: u32, action: u32) -> bool {
    role <= 3 && action < 3 && role > action
}

// Inputs are comparisons made by the host against the signed envelope.
#[no_mangle]
pub extern "C" fn transition(head: u32, seq: u32, same_project: u32, linked: u32, signed: u32) -> bool {
    head.checked_add(1) == Some(seq) && same_project == 1 && linked == 1 && signed == 1
}

// An existing request ID is immutable within one principal.
#[no_mangle]
pub extern "C" fn append(role: u32, exists: u32, same_body: u32) -> i32 {
    if !allowed(role, 1) { -1 }
    else if exists == 0 { 1 }
    else if same_body == 1 { 0 }
    else { -2 }
}
