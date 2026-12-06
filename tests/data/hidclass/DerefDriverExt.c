/*
 * XREFs of DerefDriverExt
 * Callers:
 *     HidpAddDevice
 *     HidpDriverUnload
 *     HidpFdoCreateCollectionPdos
 *     HidpFdoRemoveDevice
 *     HidpPdoRecreateCollectionPdo
 *     HidpQueryWmiRegInfo
 * Callees:
 *     TraceLoggingDerefDriverExtFailed
 */

_LIST_ENTRY **__fastcall DerefDriverExt(_LIST_ENTRY *a1)
{
  _LIST_ENTRY **v2; // rdi
  _LIST_ENTRY *i; // rax
  _LIST_ENTRY **p_Blink; // rbx
  _LIST_ENTRY *Flink; // rdx
  _LIST_ENTRY *Blink; // rcx
  _LIST_ENTRY *v9; // rcx

  v2 = 0LL;
  ExAcquireFastMutex((PFAST_MUTEX)&WPP_MAIN_CB.Queue.Wcb.NumberOfChannels);
  for ( i = WPP_MAIN_CB.Queue.ListEntry.Flink; i != (_LIST_ENTRY *)&WPP_MAIN_CB.Queue; i = i->Flink )
  {
    p_Blink = &i[-18].Blink;
    if ( i[-18].Blink == a1 )
    {
      if ( --*((_DWORD *)p_Blink + 68) < 0 )
      {
        Flink = i->Flink;
        if ( i->Flink->Blink != i || (Blink = i->Blink, Blink->Flink != i) )
          __fastfail(3u);
        Blink->Flink = Flink;
        Flink->Blink = Blink;
        v9 = p_Blink[2];
        if ( v9 )
          ExFreePoolWithTag(v9, 0);
      }
      v2 = p_Blink;
      break;
    }
  }
  ExReleaseFastMutex((PFAST_MUTEX)&WPP_MAIN_CB.Queue.Wcb.NumberOfChannels);
  if ( !v2 )
    TraceLoggingDerefDriverExtFailed();
  return v2;
}
