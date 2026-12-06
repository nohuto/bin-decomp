/*
 * XREFs of HidpDriverUnload
 * Callers:
 *     <none>
 * Callees:
 *     _guard_dispatch_icall_nop
 *     DerefDriverExt
 *     WPP_RECORDER_SF_
 */

_LIST_ENTRY **__fastcall HidpDriverUnload(_LIST_ENTRY *a1)
{
  _LIST_ENTRY **result; // rax

  if ( WPP_RECORDER_INITIALIZED != (_UNKNOWN *)&WPP_RECORDER_INITIALIZED && LOWORD(WPP_GLOBAL_Control->DeviceType) )
    WPP_RECORDER_SF_(
      WPP_GLOBAL_Control->DeviceExtension,
      5,
      2,
      28,
      (__int64)&WPP_5feebb5cb9d63737f437d96c29e43d9a_Traceguids);
  result = DerefDriverExt(a1);
  if ( result )
    result = (_LIST_ENTRY **)((__int64 (__fastcall *)(_LIST_ENTRY *))result[33])(a1);
  if ( WPP_RECORDER_INITIALIZED != (_UNKNOWN *)&WPP_RECORDER_INITIALIZED )
  {
    if ( LOWORD(WPP_GLOBAL_Control->DeviceType) )
      return (_LIST_ENTRY **)WPP_RECORDER_SF_(
                               WPP_GLOBAL_Control->DeviceExtension,
                               5,
                               2,
                               29,
                               (__int64)&WPP_5feebb5cb9d63737f437d96c29e43d9a_Traceguids);
  }
  return result;
}
