package android.os;

/** Compile-only declaration. The runtime uses the device's framework class. */
public abstract class HwBinder implements IHwBinder {
    public static native IHwBinder getService(String iface, String name, boolean retry)
            throws RemoteException;
    public static native void configureRpcThreadpool(long threads, boolean callerWillJoin);
    public static native void joinRpcThreadpool();
    public final native void registerService(String name) throws RemoteException;
    public final native void transact(int code, HwParcel request, HwParcel reply, int flags)
            throws RemoteException;
    public abstract void onTransact(int code, HwParcel request, HwParcel reply, int flags)
            throws RemoteException;
}
