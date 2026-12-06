/*
 * XREFs of WPP_RECORDER_SF_qc
 * Callers:
 *     HidFdoUpdateIdleEnabledInWmi
 * Callees:
 *     _guard_dispatch_icall_nop
 */

/*
 * Hex-Rays decompilation failed for WPP_RECORDER_SF_qc
 * Reason: call analysis failed
 * Fallback: raw IDA disassembly follows.
 *
 * mov     r11, rsp
 * mov     [r11+8], rbx
 * push    rbp
 * sub     rsp, 50h
 * mov     rbx, rcx
 * mov     ebp, 2Ah ; '*'
 * mov     rcx, cs:WPP_GLOBAL_Control
 * test    dword ptr [rcx+2Ch], 100h
 * jz      short loc_1C002125D
 * cmp     byte ptr [rcx+29h], 4
 * jb      short loc_1C002125D
 * and     qword ptr [r11-18h], 0
 * lea     rdx, [r11+38h]
 * mov     rax, cs:pfnWppTraceMessage
 * lea     r8, WPP_bf5a577156b7397c7ad6ea14446ed258_Traceguids
 * mov     rcx, [rcx+18h]
 * mov     r9d, ebp
 * mov     qword ptr [r11-20h], 1
 * mov     [r11-28h], rdx
 * lea     rdx, [r11+30h]
 * mov     qword ptr [r11-30h], 8
 * mov     [r11-38h], rdx
 * lea     edx, [rbp+1]
 * call    cs:__guard_dispatch_icall_fptr
 * and     [rsp+58h+var_10], 0
 * lea     rax, [rsp+58h+arg_30]
 * mov     [rsp+58h+var_18], 1
 * lea     r9, WPP_bf5a577156b7397c7ad6ea14446ed258_Traceguids
 * mov     [rsp+58h+var_20], rax
 * mov     edx, 4
 * lea     rax, [rsp+58h+arg_28]
 * mov     [rsp+58h+var_28], 8
 * mov     [rsp+58h+var_30], rax
 * mov     rcx, rbx
 * mov     [rsp+58h+var_38], bp
 * lea     r8d, [rdx+5]
 * call    cs:__imp_WppAutoLogTrace
 * nop     dword ptr [rax+rax+00h]
 * mov     rbx, [rsp+58h+arg_0]
 * add     rsp, 50h
 * pop     rbp
 * retn
 */
