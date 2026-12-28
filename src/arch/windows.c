#include <windows.h>

PVOID __stacker_get_current_fiber() {
    return GetCurrentFiber();
}

BOOL __stacker_is_on_thread_stack(const void *sp) {
    // Use the TIB to avoid requiring GetCurrentThreadStackLimits (Windows 8).
    const NT_TIB *tib = (const NT_TIB *)NtCurrentTeb();
    const ULONG_PTR address = (ULONG_PTR)sp;
    return (ULONG_PTR)tib->StackLimit <= address && address < (ULONG_PTR)tib->StackBase;
}
