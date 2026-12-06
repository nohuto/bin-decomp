/*
 * XREFs of WPP_RECORDER_SF_qD
 * Callers:
 *     HidpFdoConfigureIdleSettings
 *     LogParserError
 * Callees:
 *     _guard_dispatch_icall_nop
 */

/*
 * Hex-Rays decompilation failed for WPP_RECORDER_SF_qD
 * Reason: call analysis failed
 * Fallback: raw IDA disassembly follows.
 *
 * mov     [rsp+arg_0], rbx
 * mov     [rsp+arg_8], rbp
 * mov     [rsp+arg_10], rsi
 * push    rdi
 * sub     rsp, 50h
 * mov     esi, r8d
 * mov     rbp, rcx
 * mov     ebx, r8d
 * shr     rbx, 10h
 * movzx   edi, r9w
 * lea     r11d, [rsi-1]
 * mov     edx, r11d
 * and     r11d, 1Fh
 * shr     rdx, 5
 * lea     rax, [rbx+rbx*4]
 * and     edx, 7FFh
 * lea     r10, [rdx+rax*4]
 * mov     edx, r11d
 * mov     r11, cs:WPP_GLOBAL_Control
 * mov     eax, [r11+r10*4+2Ch]
 * bt      eax, edx
 * jnb     short loc_1C001CE39
 * lea     rcx, [rbx+rbx*4]
 * add     rcx, rcx
 * cmp     byte ptr [r11+rcx*8+29h], 2
 * jb      short loc_1C001CE39
 * and     [rsp+58h+var_18], 0
 * lea     rdx, [rsp+58h+arg_30]
 * mov     rax, cs:pfnWppTraceMessage
 * mov     r9d, edi
 * mov     r8, [rsp+58h+arg_20]
 * mov     rcx, [r11+rcx*8+18h]
 * mov     [rsp+58h+var_20], 4
 * mov     [rsp+58h+var_28], rdx
 * lea     rdx, [rsp+58h+arg_28]
 * mov     [rsp+58h+var_30], 8
 * mov     [rsp+58h+var_38], rdx
 * mov     edx, 2Bh ; '+'
 * call    cs:__guard_dispatch_icall_fptr
 * and     [rsp+58h+var_10], 0
 * lea     rax, [rsp+58h+arg_30]
 * mov     r9, [rsp+58h+arg_20]
 * mov     r8d, esi
 * mov     [rsp+58h+var_18], 4
 * mov     edx, 2
 * mov     [rsp+58h+var_20], rax
 * mov     rcx, rbp
 * lea     rax, [rsp+58h+arg_28]
 * mov     [rsp+58h+var_28], 8
 * mov     [rsp+58h+var_30], rax
 * mov     word ptr [rsp+58h+var_38], di
 * call    cs:__imp_WppAutoLogTrace
 * nop     dword ptr [rax+rax+00h]
 * mov     rbx, [rsp+58h+arg_0]
 * mov     rbp, [rsp+58h+arg_8]
 * mov     rsi, [rsp+58h+arg_10]
 * add     rsp, 50h
 * pop     rdi
 * retn
 */
