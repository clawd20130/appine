// The part of the NDK's <android/log.h> that worker.c uses, for host builds of
// worker_test.c, which implements the functions.
#ifndef APPINE_TEST_LOG_H
#define APPINE_TEST_LOG_H

enum { ANDROID_LOG_WARN = 5 };

int __android_log_write(int prio, const char *tag, const char *text);
int __android_log_print(int prio, const char *tag, const char *fmt, ...);

#endif
