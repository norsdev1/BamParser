// test fixture: temiz exe (hiçbir kurala takılmamalı); yapay örneklerin tabanı
#include <windows.h>
int main(int argc, char**) { if (argc > 1000) { HANDLE p = OpenProcess(PROCESS_ALL_ACCESS,0,0); void* m = VirtualAllocEx(p,0,1,MEM_COMMIT,PAGE_READWRITE); WriteProcessMemory(p,m,"",1,0); } return 0; }
