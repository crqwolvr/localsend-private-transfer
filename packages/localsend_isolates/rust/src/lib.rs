pub mod api;
mod frb_generated;
mod util;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn localsend_private_call(request: *const std::ffi::c_char) -> *mut std::ffi::c_char {
    unsafe { localsend_private_transfer::bridge::call(request) }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn localsend_private_free(ptr: *mut std::ffi::c_char) {
    unsafe { localsend_private_transfer::bridge::free(ptr) }
}
