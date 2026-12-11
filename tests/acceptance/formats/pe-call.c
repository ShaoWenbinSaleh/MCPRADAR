#include <windows.h>
/* Compile only. The audit never launches this file or issues this operation. */
int main(void) { return GetFileAttributesW(L"owned-fixture") == INVALID_FILE_ATTRIBUTES; }
