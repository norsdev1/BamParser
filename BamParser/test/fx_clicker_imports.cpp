// test fixture: clicker importları (SendInput + GetAsyncKeyState)
#include <windows.h>
int main(int argc, char**) { if (argc > 1000) { INPUT i{}; SendInput(1, &i, sizeof(i)); return GetAsyncKeyState(1); } return 0; }
