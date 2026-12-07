package com.magicos.s23fe.compat;

import android.os.HwBinder;
import android.os.HwBlob;
import android.os.HwParcel;
import android.os.IHwBinder;
import android.os.NativeHandle;
import android.os.RemoteException;
import java.util.ArrayList;
import java.util.List;

/** Relays the AOSP HIDL 2.0 software A2DP session to the r11q Samsung HAL. */
public final class SamsungBluetoothAudioBridge {
    private static final String AOSP = "android.hardware.bluetooth.audio@2.0::IBluetoothAudio";
    private static final String SAMSUNG = "vendor.samsung.hardware.bluetooth.audio@2.0::ISehBluetoothAudio";
    private static final String SAMSUNG_FACTORY_21 =
            "vendor.samsung.hardware.bluetooth.audio@2.1::ISehBluetoothAudioProvidersFactory";
    private static final String SAMSUNG_PORT_21 =
            "vendor.samsung.hardware.bluetooth.audio@2.1::ISehBluetoothAudioPort";
    private static final String BASE = "android.hidl.base@1.0::IBase";
    private static final String FACTORY = "ProvidersFactory";

    private static final byte SOFTWARE_A2DP = 1;
    private static final byte OK = 0;
    private static final byte UNSUPPORTED_CONFIGURATION = 1;
    private static final byte FAILED = 2;
    private static final int UNKNOWN_TRANSACTION = -74;

    private static final int OPEN_PROVIDER = 1;
    private static final int GET_CAPABILITIES = 2;
    private static final int START_SESSION = 1;
    private static final int STREAM_STARTED = 2;
    private static final int STREAM_SUSPENDED = 3;
    private static final int END_SESSION = 4;
    private static final int GET_PRESENTATION_POSITION = 4;
    private static final int UPDATE_METADATA = 5;
    private static final int GET_AUDIO_CONFIGURATION = 7;
    private static final int INTERFACE_CHAIN = 256067662;
    private static final int INTERFACE_DESCRIPTOR = 256136003;
    private static final int PING = 256921159;
    private static final int NOTIFY_SYSPROPS_CHANGED = 257120595;

    // HIDL vector headers, configs, and FMQ descriptor wire layouts.
    private static final int VECTOR_HEADER = 16;
    private static final int VECTOR_COUNT = 8;
    private static final int AOSP_CAPABILITY = 24;
    private static final int SAMSUNG_CAPABILITY = 28;
    private static final int CONFIG = 32;
    private static final int PCM_SAMPLE_RATE = 4;
    private static final int PCM_BITS_PER_SAMPLE = 9;
    private static final int SAMSUNG_CONFIG_21 = 64;
    private static final int QUEUE = 32;
    private static final int QUEUE_HANDLE = 16;
    private static final int QUEUE_QUANTUM = 24;
    private static final int QUEUE_FLAGS = 28;
    private static final int GRANTOR = 24;
    private static final int TRACK_METADATA = 12;

    private abstract static class Endpoint extends HwBinder {
        private final String descriptor;
        private final ArrayList<String> interfaces;

        Endpoint(String descriptor, String... parents) {
            this.descriptor = descriptor;
            interfaces = new ArrayList<>(List.of(descriptor));
            interfaces.addAll(List.of(parents));
            interfaces.add(BASE);
        }

        @Override
        public final void onTransact(int code, HwParcel request, HwParcel reply, int flags)
                throws RemoteException {
            switch (code) {
                case INTERFACE_CHAIN:
                    request.enforceInterface(BASE);
                    reply.writeStatus(0);
                    reply.writeStringVector(interfaces);
                    break;
                case INTERFACE_DESCRIPTOR:
                    request.enforceInterface(BASE);
                    reply.writeStatus(0);
                    reply.writeString(descriptor);
                    break;
                case PING:
                    request.enforceInterface(BASE);
                    reply.writeStatus(0);
                    break;
                case NOTIFY_SYSPROPS_CHANGED:
                    request.enforceInterface(BASE);
                    return;
                default:
                    handle(code, request, reply);
                    return;
            }
            reply.send();
        }

        abstract void handle(int code, HwParcel request, HwParcel reply) throws RemoteException;
    }

    private static final class Factory extends Endpoint {
        private final IHwBinder samsung;

        Factory(IHwBinder samsung) {
            super(AOSP + FACTORY);
            this.samsung = samsung;
        }

        @Override
        void handle(int code, HwParcel request, HwParcel reply) throws RemoteException {
            if (code != OPEN_PROVIDER && code != GET_CAPABILITIES) {
                reply.writeStatus(UNKNOWN_TRANSACTION);
                reply.send();
                return;
            }
            request.enforceInterface(AOSP + FACTORY);
            byte session = request.readInt8();
            HwParcel response = new HwParcel();
            HwParcel forward = new HwParcel();
            try {
                if (session != SOFTWARE_A2DP) {
                    reply.writeStatus(0);
                    if (code == OPEN_PROVIDER) {
                        reply.writeInt8(FAILED);
                        reply.writeStrongBinder(null);
                    } else {
                        reply.writeBuffer(vector(new HwBlob(0), 0));
                    }
                    reply.send();
                    return;
                }
                forward.writeInterfaceToken(SAMSUNG + FACTORY);
                forward.writeInt8(session);
                forwardRequest(samsung, code, forward, response);
                if (code == OPEN_PROVIDER) {
                    byte status = response.readInt8();
                    IHwBinder provider = response.readStrongBinder();
                    reply.writeStatus(0);
                    reply.writeInt8(provider == null && status == OK ? FAILED : status);
                    reply.writeStrongBinder(status == OK && provider != null ? new Provider(provider) : null);
                } else {
                    HwBlob caps = capabilities(response);
                    reply.writeStatus(0);
                    reply.writeBuffer(caps);
                }
                reply.send();
            } finally {
                response.release();
                forward.release();
            }
        }
    }

    private static final class Provider extends Endpoint {
        private final IHwBinder samsung;

        Provider(IHwBinder samsung) {
            super(AOSP + "Provider");
            this.samsung = samsung;
        }

        @Override
        void handle(int code, HwParcel request, HwParcel reply) throws RemoteException {
            if (code < START_SESSION || code > END_SESSION) {
                reply.writeStatus(UNKNOWN_TRANSACTION);
                reply.send();
                return;
            }
            request.enforceInterface(AOSP + "Provider");
            HwParcel forward = new HwParcel();
            HwParcel response = new HwParcel();
            try {
                forward.writeInterfaceToken(SAMSUNG + "Provider");
                if (code == START_SESSION) {
                    IHwBinder port = request.readStrongBinder();
                    HwBlob config = request.readBuffer(CONFIG);
                    if (port == null || config.getInt8(0) != 0) {
                        reply.writeStatus(0);
                        reply.writeInt8(UNSUPPORTED_CONFIGURATION);
                        reply.writeBuffer(emptyQueue());
                        reply.send();
                        return;
                    }
                    forward.writeStrongBinder(new Port(port, config));
                    forward.writeBuffer(pcmConfig(config, CONFIG, PCM_SAMPLE_RATE));
                } else if (code == STREAM_STARTED || code == STREAM_SUSPENDED) {
                    forward.writeInt8(request.readInt8());
                }

                forwardRequest(samsung, code, forward, response);
                if (code == START_SESSION) {
                    byte status = response.readInt8();
                    HwBlob queue = status == OK ? queue(response) : emptyQueue();
                    reply.writeStatus(0);
                    reply.writeInt8(status);
                    reply.writeBuffer(queue);
                    // The returned native handle must be sent before the vendor parcel is released.
                    reply.send();
                    return;
                }
                reply.writeStatus(0);
                reply.send();
            } finally {
                response.release();
                forward.release();
            }
        }
    }

    private static final class Port extends Endpoint {
        private final IHwBinder guest;
        private final HwBlob config21;

        Port(IHwBinder guest, HwBlob config) {
            super(SAMSUNG_PORT_21, SAMSUNG + "Port");
            this.guest = guest;
            config21 = pcmConfig(config, SAMSUNG_CONFIG_21, 8);
        }

        @Override
        void handle(int code, HwParcel request, HwParcel reply) throws RemoteException {
            if (code == GET_AUDIO_CONFIGURATION) {
                request.enforceInterface(SAMSUNG_PORT_21);
                reply.writeStatus(0);
                reply.writeInt8(OK);
                reply.writeBuffer(config21);
                reply.send();
                return;
            }
            if (code < 1 || code > UPDATE_METADATA) {
                reply.writeStatus(UNKNOWN_TRANSACTION);
                reply.send();
                return;
            }
            request.enforceInterface(SAMSUNG + "Port");
            HwParcel forward = new HwParcel();
            HwParcel response = new HwParcel();
            try {
                forward.writeInterfaceToken(AOSP + "Port");
                if (code == UPDATE_METADATA) {
                    HwBlob header = request.readBuffer(VECTOR_HEADER);
                    int count = checkedCount(header, 128);
                    HwBlob tracks = request.readEmbeddedBuffer((long) count * TRACK_METADATA,
                            header.handle(), 0, true);
                    HwBlob out = new HwBlob(count * TRACK_METADATA);
                    copy(tracks, 0, out, 0, count * TRACK_METADATA);
                    forward.writeBuffer(vector(out, count));
                }
                forwardRequest(guest, code, forward, response);
                if (code == GET_PRESENTATION_POSITION) {
                    byte status = response.readInt8();
                    long delay = response.readInt64();
                    long bytes = response.readInt64();
                    HwBlob time = new HwBlob(16);
                    copy(response.readBuffer(16), 0, time, 0, 16);
                    reply.writeStatus(0);
                    reply.writeInt8(status);
                    reply.writeInt64(delay);
                    reply.writeInt64(bytes);
                    reply.writeBuffer(time);
                } else {
                    reply.writeStatus(0);
                }
                reply.send();
            } finally {
                response.release();
                forward.release();
            }
        }
    }

    private static void forwardRequest(IHwBinder binder, int code, HwParcel request, HwParcel reply)
            throws RemoteException {
        binder.transact(code, request, reply, 0);
        reply.verifySuccess();
        request.releaseTemporaryStorage();
    }

    private static HwBlob pcmConfig(HwBlob source, int size, int pcmOffset) {
        HwBlob config = new HwBlob(size);
        copy(source, PCM_SAMPLE_RATE, config, pcmOffset, 6);
        return config;
    }

    private static HwBlob capabilities(HwParcel parcel) throws RemoteException {
        HwBlob header = parcel.readBuffer(VECTOR_HEADER);
        int count = checkedCount(header, 32);
        HwBlob entries = parcel.readEmbeddedBuffer((long) count * SAMSUNG_CAPABILITY,
                header.handle(), 0, true);
        byte[] pcm = new byte[count * AOSP_CAPABILITY];
        int outputCount = 0;
        for (int i = 0; i < count; i++) {
            long inputOffset = (long) i * SAMSUNG_CAPABILITY;
            if (entries.getInt8(inputOffset) == 0) {
                int outputOffset = outputCount++ * AOSP_CAPABILITY;
                for (int j = PCM_SAMPLE_RATE; j <= PCM_BITS_PER_SAMPLE; j++) {
                    pcm[outputOffset + j] = entries.getInt8(inputOffset + j);
                }
            }
        }
        int size = outputCount * AOSP_CAPABILITY;
        HwBlob output = new HwBlob(size);
        for (int i = 0; i < size; i++) {
            output.putInt8(i, pcm[i]);
        }
        return vector(output, outputCount);
    }

    private static HwBlob queue(HwParcel parcel) throws RemoteException {
        HwBlob descriptor = parcel.readBuffer(QUEUE);
        int count = checkedCount(descriptor, 4);
        int quantum = descriptor.getInt32(QUEUE_QUANTUM);
        int flags = descriptor.getInt32(QUEUE_FLAGS);
        if (count < 3 || quantum != 1 || flags != 1) {
            throw new RemoteException("Unsupported Samsung software A2DP queue");
        }
        HwBlob grantors = parcel.readEmbeddedBuffer((long) count * GRANTOR,
                descriptor.handle(), 0, false);
        NativeHandle handle = parcel.readEmbeddedNativeHandle(descriptor.handle(), QUEUE_HANDLE);
        HwBlob out = new HwBlob(QUEUE);
        HwBlob grantorCopy = new HwBlob(count * GRANTOR);
        copy(grantors, 0, grantorCopy, 0, count * GRANTOR);
        out.putInt32(VECTOR_COUNT, count);
        out.putBlob(0, grantorCopy);
        out.putNativeHandle(QUEUE_HANDLE, handle);
        out.putInt32(QUEUE_QUANTUM, quantum);
        out.putInt32(QUEUE_FLAGS, flags);
        return out;
    }

    private static HwBlob emptyQueue() {
        HwBlob descriptor = new HwBlob(QUEUE);
        descriptor.putBlob(0, new HwBlob(0));
        descriptor.putNativeHandle(QUEUE_HANDLE, new NativeHandle());
        descriptor.putInt32(QUEUE_FLAGS, 1);
        return descriptor;
    }

    private static HwBlob vector(HwBlob entries, int count) {
        HwBlob header = new HwBlob(VECTOR_HEADER);
        header.putInt32(VECTOR_COUNT, count);
        header.putBlob(0, entries);
        return header;
    }

    private static int checkedCount(HwBlob header, int maximum) throws RemoteException {
        int count = header.getInt32(VECTOR_COUNT);
        if (count < 0 || count > maximum) {
            throw new RemoteException("Invalid HIDL vector count: " + count);
        }
        return count;
    }

    private static void copy(HwBlob from, long input, HwBlob to, long output, int bytes) {
        for (int i = 0; i < bytes; i++) {
            to.putInt8(output + i, from.getInt8(input + i));
        }
    }

    public static void main(String[] args) throws RemoteException {
        IHwBinder samsung = HwBinder.getService(SAMSUNG_FACTORY_21, "default", false);
        if (samsung == null) {
            throw new IllegalStateException("Samsung HIDL Bluetooth audio factory unavailable");
        }
        if (args.length == 1 && "--probe".equals(args[0])) {
            HwParcel request = new HwParcel();
            HwParcel response = new HwParcel();
            try {
                request.writeInterfaceToken(SAMSUNG + FACTORY);
                request.writeInt8(SOFTWARE_A2DP);
                forwardRequest(samsung, GET_CAPABILITIES, request, response);
                int count = capabilities(response).getInt32(VECTOR_COUNT);
                System.out.println("Samsung software A2DP PCM capabilities: " + count);
                if (count == 0) {
                    throw new IllegalStateException("Samsung returned no software A2DP capabilities");
                }
            } finally {
                response.release();
                request.release();
            }
            return;
        }
        HwBinder.configureRpcThreadpool(6, true);
        Factory factory = new Factory(samsung);
        factory.registerService("default");
        System.out.println("Registered AOSP HIDL 2.0 Bluetooth audio factory");
        HwBinder.joinRpcThreadpool();
    }

    private SamsungBluetoothAudioBridge() {}
}
