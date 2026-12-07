package android.os;

/** Compile-only declaration. */
public interface IHwBinder {
    void transact(int code, HwParcel request, HwParcel reply, int flags) throws RemoteException;
}
