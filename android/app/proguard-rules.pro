# Keep the complete app JNI interface, including console methods used only by instrumentation.
-keepclasseswithmembers,includedescriptorclasses class io.github.mthli.appine.* {
    native <methods>;
}

# The native terminal pump looks these up by name and JVM descriptor (hosts/android/src/vt.rs).
-keepclassmembers class io.github.mthli.appine.VtSession {
    public void on*(...);
}

-keep class io.github.mthli.appine.GpuService { *; }
-keep class io.github.mthli.appine.GpuConnection { public void close(); }
-keep class io.github.mthli.appine.MicrophonePermission { public static boolean granted(); }
-keep class io.github.mthli.appine.BackupProgress { public void onProgress(long, long, long); }
-keep class io.github.mthli.appine.DisplayListener {
    public void onWindowsChanged(int, long);
    public void onFrameRequested();
    public void onImeState(boolean, int, int, int, int);
    public void onGuestClipboard(java.lang.String);
}
