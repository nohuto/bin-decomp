/*
 * XREFs of WPP_RECORDER_SF_qd
 * Callers:
 *     GetHIDRawReportDescriptor
 *     HidFdoRunTimePolicyEngine
 *     HidpAddDevice
 *     HidpFdoAllocateIfrRecorderLogs
 *     HidpFdoAllocCollectionResources
 *     HidpFdoAllocDeviceResources
 *     HidpFdoCompleteDevicePresenceNotification
 *     HidpFdoConfigureIdleSettings
 *     HidpFdoGetDeviceProperty
 *     HidpFdoGetDevicePropertyData
 *     HidpFdoInitializeCollection
 *     HidpFdoInitializeDevice
 *     HidpFdoPoFxUpdateIdleTimeout
 *     HidpFdoPower
 *     HidpFdoPowerUpForS0IdlePoCompletion
 *     HidpFdoRegisterWithPoFx
 *     HidpFdoRemoveDevice
 *     HidpFdoSendIdleIrpWorker
 *     HidpFdoSendWaitWakeIrp
 *     HidpFdoStartDevice
 *     HidpFdoUpdatePdosInStableState
 *     HidpGetComboHardwareIdV2Enabled
 *     HidpGetDeviceFlags
 *     HidpGetIoctlSupportabilities
 *     HidpGetPdoReenumerateSelfInterfaceEnabled
 *     HidpGetRetainWWIrpEnabledFromRegistry
 *     HidpGetSessionSecurityState
 *     HidpInterruptReadComplete
 *     HidpIrpMajorClose
 *     HidpRegisterSleepstudyBlockerReasons
 *     HidpSystemInputSuppressionWnfCallbackRoutine
 *     HidRegisterMinidriver
 *     HIDSM_AddEvent
 *     ReadPolledDevice
 *     SetPnpFailureDescription
 * Callees:
 *     _guard_dispatch_icall_nop
 */

/*
 * Hex-Rays decompilation failed for WPP_RECORDER_SF_qd
 * Reason: call analysis failed
 * Fallback: raw IDA disassembly follows.
 *
 * mov     [rsp+arg_0], rbx
 * mov     [rsp+arg_8], rbp
 * mov     [rsp+arg_10], rsi
 * mov     [rsp+arg_18], rdi
 * push    r15
 * sub     rsp, 50h
 * mov     ebx, r8d
 * mov     r15, rcx
 * mov     rcx, cs:WPP_GLOBAL_Control
 * mov     edi, r8d
 * shr     rdi, 10h
 * lea     r11d, [rbx-1]
 * movzx   ebp, r9w
 * mov     r8d, r11d
 * movzx   esi, dl
 * shr     r8, 5
 * and     r11d, 1Fh
 * and     r8d, 7FFh
 * lea     rax, [rdi+rdi*4]
 * lea     r10, [r8+rax*4]
 * mov     eax, [rcx+r10*4+2Ch]
 * bt      eax, r11d
 * jb      loc_1C0017116
 * mov     r9, [rsp+58h+arg_20]
 * lea     rax, [rsp+58h+arg_30]
 * mov     [rsp+58h+var_10], 0
 * mov     r8d, ebx
 * mov     [rsp+58h+var_18], 4
 * mov     edx, esi
 * mov     [rsp+58h+var_20], rax
 * mov     rcx, r15
 * lea     rax, [rsp+58h+arg_28]
 * mov     [rsp+58h+var_28], 8
 * mov     [rsp+58h+var_30], rax
 * mov     word ptr [rsp+58h+var_38], bp
 * call    cs:__imp_WppAutoLogTrace
 * nop     dword ptr [rax+rax+00h]
 * mov     rbx, [rsp+58h+arg_0]
 * mov     rbp, [rsp+58h+arg_8]
 * mov     rsi, [rsp+58h+arg_10]
 * mov     rdi, [rsp+58h+arg_18]
 * add     rsp, 50h
 * pop     r15
 * retn
 * lea     rax, [rdi+rdi*4]
 * shl     rax, 4
 * add     rcx, rax
 * cmp     [rcx+29h], sil
 * jb      loc_1C000C522
 * mov     rax, cs:pfnWppTraceMessage
 * lea     rdx, [rsp+58h+arg_30]
 * mov     r8, [rsp+58h+arg_20]
 * mov     r9d, ebp
 * mov     rcx, [rcx+18h]
 * mov     [rsp+58h+var_18], 0
 * mov     [rsp+58h+var_20], 4
 * mov     [rsp+58h+var_28], rdx
 * lea     rdx, [rsp+58h+arg_28]
 * mov     [rsp+58h+var_30], 8
 * mov     [rsp+58h+var_38], rdx
 * mov     edx, 2Bh ; '+'
 * call    cs:__guard_dispatch_icall_fptr
 * nop
 * jmp     loc_1C000C522
 */
