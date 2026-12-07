package android.os;

import java.util.ArrayList;

/** Compile-only declaration. */
public final class HwParcel {
    public native void enforceInterface(String descriptor);
    public native void writeInterfaceToken(String descriptor);
    public native byte readInt8();
    public native void writeInt8(byte value);
    public native long readInt64();
    public native void writeInt64(long value);
    public native HwBlob readBuffer(long size);
    public native HwBlob readEmbeddedBuffer(long size, long handle, long offset, boolean nullable);
    public native NativeHandle readEmbeddedNativeHandle(long handle, long offset);
    public native void writeBuffer(HwBlob blob);
    public native IHwBinder readStrongBinder();
    public native void writeStrongBinder(IHwBinder binder);
    public native void writeStatus(int status);
    public native void writeString(String value);
    public native void writeStringVector(ArrayList<String> values);
    public native void verifySuccess() throws RemoteException;
    public native void send();
    public native void releaseTemporaryStorage();
    public native void release();
}
