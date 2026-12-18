// test fixture: clicker importları (mouse_event + SetWindowsHookExW)
#include <windows.h>
int main(int argc, char**) { if (argc > 1000) { mouse_event(0,0,0,0,0); return (int)(INT_PTR)SetWindowsHookExW(WH_MOUSE_LL, nullptr, nullptr, 0); } return 0; }
