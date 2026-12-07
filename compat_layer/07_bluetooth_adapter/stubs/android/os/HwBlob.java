package android.os;

/** Compile-only declaration. */
public final class HwBlob {
    public HwBlob(int size) {}
    public native long handle();
    public native byte getInt8(long offset);
    public native int getInt32(long offset);
    public native void putInt8(long offset, byte value);
    public native void putInt32(long offset, int value);
    public native void putBlob(long offset, HwBlob value);
    public native void putNativeHandle(long offset, NativeHandle value);
}
