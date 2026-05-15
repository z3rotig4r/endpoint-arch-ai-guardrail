/*
 * Compatibility shims for __isoc23_* functions (glibc 2.38+, C23 mode).
 *
 * Prebuilt ONNX Runtime binaries compiled with GCC 14 / glibc 2.38+ call
 * __isoc23_strtol and friends instead of the classic strtol.  On Ubuntu 22.04
 * (glibc 2.35) these symbols are absent, causing link failure.
 *
 * Providing them as weak aliases lets the linker resolve them without
 * interfering with systems that already have the real symbols.
 */
#include <stdlib.h>

__attribute__((weak))
long __isoc23_strtol(const char *s, char **e, int b) { return strtol(s, e, b); }

__attribute__((weak))
long long __isoc23_strtoll(const char *s, char **e, int b) { return strtoll(s, e, b); }

__attribute__((weak))
unsigned long __isoc23_strtoul(const char *s, char **e, int b) { return strtoul(s, e, b); }

__attribute__((weak))
unsigned long long __isoc23_strtoull(const char *s, char **e, int b) { return strtoull(s, e, b); }
