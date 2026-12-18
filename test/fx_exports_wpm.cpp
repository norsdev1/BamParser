// test fixture: dll, WriteProcessMemory adında bir fonksiyon dışa verir (G2/G3 kuralları bu dosyada çalışmamalı)
extern "C" __declspec(dllexport) int WriteProcessMemory(void) { return 1; }
