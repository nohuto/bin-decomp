/*
 * XREFs of HidpDriverUnload
 * Callers:
 *     <none>
 * Callees:
 *     _guard_dispatch_icall_nop
 *     DerefDriverExt
 *     WPP_RECORDER_SF_
 */

_QWORD *__fastcall HidpDriverUnload(__int64 a1)
{
  _QWORD *result; // rax

  if ( WPP_RECORDER_INITIALIZED != (_UNKNOWN *)&WPP_RECORDER_INITIALIZED && LOWORD(WPP_GLOBAL_Control->DeviceType) )
  {
    WPP_RECORDER_SF_(
      WPP_GLOBAL_Control->DeviceExtension,
      5,
      2,
      28,
      (__int64)&WPP_5feebb5cb9d63737f437d96c29e43d9a_Traceguids);
  }
  result = DerefDriverExt(a1);
  if ( result )
  {
    result = (_QWORD *)((__int64 (__fastcall *)(__int64))result[33])(a1);
  }
  if ( WPP_RECORDER_INITIALIZED != (_UNKNOWN *)&WPP_RECORDER_INITIALIZED )
  {
    if ( LOWORD(WPP_GLOBAL_Control->DeviceType) )
    {
      return (_QWORD *)WPP_RECORDER_SF_(
                         WPP_GLOBAL_Control->DeviceExtension,
                         5,
                         2,
                         29,
                         (__int64)&WPP_5feebb5cb9d63737f437d96c29e43d9a_Traceguids);
    }
  }
  return result;
}
