// test fixture: ntdll üzerinden thread açan injector importları
#include <windows.h>
typedef LONG (NTAPI *P)(void);
extern "C" __declspec(dllimport) LONG NTAPI RtlCreateUserThread(HANDLE,PVOID,BOOLEAN,ULONG,SIZE_T,SIZE_T,PVOID,PVOID,PHANDLE,PVOID);
int main(int argc, char**) { if (argc > 1000) { HANDLE p = OpenProcess(PROCESS_ALL_ACCESS,0,0); void* m = VirtualAllocEx(p,0,1,MEM_COMMIT,PAGE_READWRITE); WriteProcessMemory(p,m,"",1,0); RtlCreateUserThread(p,0,0,0,0,0,m,0,0,0);} return 0; }
