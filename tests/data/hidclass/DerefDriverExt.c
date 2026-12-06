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

_QWORD *__fastcall DerefDriverExt(__int64 a1)
{
  _QWORD *v2; // rdi
  _QWORD *i; // rax
  _QWORD *v4; // rbx
  _QWORD *v7; // rdx
  _QWORD *v8; // rcx
  void *v9; // rcx

  v2 = 0LL;
  ExAcquireFastMutex(&driverExtListMutex);
  for ( i = (_QWORD *)driverExtList; i != &driverExtList; i = (_QWORD *)*i )
  {
    v4 = i - 35;
    if ( *(i - 35) == a1 )
    {
      if ( --*((_DWORD *)v4 + 68) < 0 )
      {
        v7 = (_QWORD *)*i;
        if ( *(_QWORD **)(*i + 8LL) != i || (v8 = (_QWORD *)i[1], (_QWORD *)*v8 != i) )
        {
          __fastfail(3u);
        }
        *v8 = v7;
        v7[1] = v8;
        v9 = (void *)v4[2];
        if ( v9 )
        {
          ExFreePoolWithTag(v9, 0);
        }
      }
      v2 = v4;
      break;
    }
  }
  ExReleaseFastMutex(&driverExtListMutex);
  if ( !v2 )
  {
    TraceLoggingDerefDriverExtFailed();
  }
  return v2;
}
