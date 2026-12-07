package com.magicos.s23fe.switcher;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.OpenableColumns;
import android.widget.Button;
import android.widget.TextView;
import android.database.Cursor;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {
    private static final String STAGE = "/data/local/tmp/magicos10";
    private static final String LOGS_DIR = "/data/local/tmp/magicos10_logs";
    private static final String OXYGEN_STAGE = "/data/local/tmp/oneos";
    private static final int REQ_PICK_IMAGE = 1001;

    private TextView tvStatus;
    private TextView tvSelectedImage;
    private TextView tvLog;
    private Button btnPickImage;
    private Button btnStage;
    private Button btnDryCheck;
    private Button btnSwitch;
    private Button btnLogs;
    private Button btnClean;

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private volatile boolean busy = false;
    private volatile Uri pickedUri = null;
    private volatile String pickedDisplayName = null;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        tvStatus = findViewById(R.id.tvStatus);
        tvSelectedImage = findViewById(R.id.tvSelectedImage);
        tvLog = findViewById(R.id.tvLog);
        btnPickImage = findViewById(R.id.btnPickImage);
        btnStage = findViewById(R.id.btnStage);
        btnDryCheck = findViewById(R.id.btnDryCheck);
        btnSwitch = findViewById(R.id.btnSwitch);
        btnLogs = findViewById(R.id.btnLogs);
        btnClean = findViewById(R.id.btnClean);

        btnPickImage.setOnClickListener(v -> pickImageFile());
        btnStage.setOnClickListener(v -> runTask(this::stageAll));
        btnDryCheck.setOnClickListener(v -> runTask(this::verifyStage));
        btnSwitch.setOnClickListener(v -> runTask(this::launchSwitch));
        btnLogs.setOnClickListener(v -> runTask(this::refreshLogs));
        btnClean.setOnClickListener(v -> runTask(this::cleanMagicOsStage));

        runTask(this::probeEnvironment);
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        executor.shutdownNow();
    }

    private void pickImageFile() {
        if (busy) return;
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        startActivityForResult(intent, REQ_PICK_IMAGE);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_PICK_IMAGE && resultCode == RESULT_OK && data != null && data.getData() != null) {
            pickedUri = data.getData();
            pickedDisplayName = queryDisplayName(pickedUri);
            tvSelectedImage.setText("Selected: " + pickedDisplayName + " (" + pickedUri + ")");
            appendLog("Selected image document: " + pickedDisplayName);
        }
    }

    private String queryDisplayName(Uri uri) {
        try (Cursor c = getContentResolver().query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                return c.getString(0);
            }
        } catch (Exception ignored) {
        }
        String last = uri.getLastPathSegment();
        return last != null ? last : "MagicOS10_S23FE_r11q.img.gz";
    }

    private void runTask(Runnable task) {
        if (busy) {
            appendLog("Another task is already running; please wait.");
            return;
        }
        busy = true;
        setButtonsEnabled(false);
        executor.execute(() -> {
            try {
                task.run();
            } catch (Throwable t) {
                appendLog("ERROR: " + t.getClass().getSimpleName() + ": " + t.getMessage());
            } finally {
                busy = false;
                mainHandler.post(() -> setButtonsEnabled(true));
            }
        });
    }

    private void setButtonsEnabled(boolean enabled) {
        btnPickImage.setEnabled(enabled);
        btnStage.setEnabled(enabled);
        btnDryCheck.setEnabled(enabled);
        btnSwitch.setEnabled(enabled);
        btnLogs.setEnabled(enabled);
        btnClean.setEnabled(enabled);
    }

    private void setStatus(String s) {
        mainHandler.post(() -> tvStatus.setText(s));
    }

    private void appendLog(String line) {
        mainHandler.post(() -> {
            CharSequence cur = tvLog.getText();
            String updated = (cur == null || cur.length() == 0) ? line : cur + "\n" + line;
            if (updated.length() > 24000) {
                updated = updated.substring(updated.length() - 24000);
            }
            tvLog.setText(updated);
        });
    }

    private static class ShellResult {
        final int code;
        final String output;
        ShellResult(int code, String output) {
            this.code = code;
            this.output = output;
        }
    }

    private ShellResult runRoot(String script) throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder("su", "-c", script);
        pb.redirectErrorStream(true);
        Process p = pb.start();
        StringBuilder sb = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line).append('\n');
            }
        }
        int code = p.waitFor();
        return new ShellResult(code, sb.toString().trim());
    }

    private void probeEnvironment() {
        appendLog("Probing root and device properties...");
        try {
            ShellResult res = runRoot(
                    "echo ROOT=$(id -u); " +
                    "echo MODEL=$(getprop ro.product.model); " +
                    "echo DEVICE=$(getprop ro.product.device); " +
                    "echo BOARD=$(getprop ro.board.platform); " +
                    "echo SDK=$(getprop ro.build.version.sdk); " +
                    "echo SELINUX=$(getenforce 2>/dev/null); " +
                    "echo OXYGEN=$([ -d " + OXYGEN_STAGE + " ] && echo PRESENT || echo ABSENT); " +
                    "echo MAGICOS_RAW=$([ -f " + STAGE + "/system.raw ] && stat -c %s " + STAGE + "/system.raw || echo NONE); " +
                    "echo MAGICOS_ID=$([ -f " + STAGE + "/system.raw.id ] && cat " + STAGE + "/system.raw.id || echo NONE)"
            );
            setStatus(res.output);
            appendLog(res.code == 0 ? "Root probe OK." : "Root probe returned exit " + res.code);
        } catch (Exception e) {
            setStatus("Root access unavailable (" + e.getMessage() + ").\nKernelSU / Magisk root grant is required.");
            appendLog("Root probe failed: " + e.getMessage());
        }
    }

    private void stageAll() {
        appendLog("=== [1/4] Extracting embedded container_runtime assets ===");
        File appTmp = new File(getFilesDir(), "runtime_unpack");
        if (!appTmp.exists() && !appTmp.mkdirs()) {
            throw new IllegalStateException("Cannot create " + appTmp);
        }
        String[] assetNames;
        try {
            assetNames = getAssets().list("container");
        } catch (IOException e) {
            throw new IllegalStateException("Missing assets/container", e);
        }
        if (assetNames == null || assetNames.length == 0) {
            throw new IllegalStateException("APK assets/container is empty");
        }
        Arrays.sort(assetNames);
        List<String> stagedNames = new ArrayList<>();
        StringBuilder manifestCheck = new StringBuilder();
        for (String name : assetNames) {
            if ("container_manifest.sha256".equals(name)) continue;
            File outFile = new File(appTmp, name);
            try (InputStream in = getAssets().open("container/" + name);
                 OutputStream out = new FileOutputStream(outFile)) {
                byte[] buf = new byte[65536];
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                    md.update(buf, 0, n);
                }
                manifestCheck.append(toHex(md.digest())).append("  ").append(name).append('\n');
                stagedNames.add(name);
            } catch (Exception e) {
                throw new IllegalStateException("Failed extracting asset " + name, e);
            }
        }
        appendLog("Extracted " + stagedNames.size() + " runtime assets.");

        appendLog("=== [2/4] Staging runtime scripts & patched jars to " + STAGE + " ===");
        String copyCmd =
                "set -e; " +
                "mkdir -p " + STAGE + " " + STAGE + "/data " + LOGS_DIR + "; " +
                "chown 0:0 " + STAGE + " " + STAGE + "/data " + LOGS_DIR + "; " +
                "chmod 0700 " + STAGE + "; " +
                "for b in " + String.join(" ", stagedNames) + "; do " +
                "  f='" + appTmp.getAbsolutePath() + "'/\"$b\"; " +
                "  cp -f \"$f\" \"" + STAGE + "/$b\"; " +
                "  chown 0:0 \"" + STAGE + "/$b\"; " +
                "  case \"$b\" in *.sh|zygote_exec|guest_root|oneos_essential_key|oneos_btaudio) chmod 0755 \"" + STAGE + "/$b\" ;; *) chmod 0644 \"" + STAGE + "/$b\" ;; esac; " +
                "done; " +
                "cd " + STAGE + "; " +
                "sha256sum " + String.join(" ", stagedNames) + " > files.sha256; " +
                "chown 0:0 files.sha256; chmod 0600 files.sha256; " +
                "cat <<'ENVEOF' > session.env\n" +
                "ONEOS_APP=1\n" +
                "ONEOS_RETURN_MODE=reboot\n" +
                "ONEOS_RETURN_KEYS=1\n" +
                "ONEOS_RETURN_MAX=600\n" +
                "ONEOS_RETURN_BLACK=150\n" +
                "ONEOS_LOGCAT=1\n" +
                "ONEOS_GUEST_GMS=1\n" +
                "ONEOS_GUEST_PLAY_STORE_ONLY=1\n" +
                "ONEOS_GUEST_SEC_IMS=1\n" +
                "ONEOS_STOCK_SF=0\n" +
                "ONEOS_KEEP_FOLD_LAYOUT=0\n" +
                "ONEOS_GUEST_FORM=phone\n" +
                "ONEOS_GUEST_A11Y_SHORTCUT=0\n" +
                "ONEOS_SPLASH_COMPONENT=com.magicos.s23fe.switcher/.MainActivity\n" +
                "ENVEOF\n" +
                "chown 0:0 session.env; chmod 0600 session.env; " +
                "echo STAGE_RUNTIME_OK";
        ShellResult rtRes;
        try {
            rtRes = runRoot(copyCmd);
        } catch (Exception e) {
            throw new IllegalStateException("Root runtime install failed", e);
        }
        appendLog(rtRes.output);
        if (rtRes.code != 0) {
            throw new IllegalStateException("Runtime copy exited with " + rtRes.code);
        }

        appendLog("Staging and verifying the MagicOS system image...");
        File selected = null;
        try {
            if (pickedUri != null) {
                String name = pickedDisplayName != null ? pickedDisplayName : "";
                selected = File.createTempFile("magicos-", name.endsWith(".gz") ? ".gz" : ".img", getCacheDir());
                copySelectedImage(selected, name);
            }
            ShellResult result = runRoot("cd " + STAGE + " && /system/bin/sh ./stage-image.sh"
                    + (selected == null ? "" : " '" + selected.getAbsolutePath() + "'"));
            appendLog(result.output);
            if (result.code != 0) throw new IllegalStateException("Image staging failed");
        } catch (IOException | InterruptedException e) {
            throw new IllegalStateException("Image staging failed", e);
        } finally {
            if (selected != null && selected.exists()) selected.delete();
        }
        probeEnvironment();
    }

    private void copySelectedImage(File tmpSrc, String name) {
        appendLog("Copying " + name + " into staging buffer...");
        try (InputStream in = getContentResolver().openInputStream(pickedUri);
             OutputStream out = new FileOutputStream(tmpSrc)) {
            if (in == null) throw new IllegalStateException("Cannot open picked URI");
            byte[] buf = new byte[1024 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
            }
        } catch (Exception e) {
            throw new IllegalStateException("Copy picked image failed", e);
        }
    }

    private void verifyStage() {
        appendLog("Verifying /data/local/tmp/magicos10 stage integrity (OxygenOS /data/local/tmp/oneos untouched)...");
        String cmd =
                "set -e; " +
                "[ -d " + STAGE + " ] || { echo 'Stage missing'; exit 1; }; " +
                "cd " + STAGE + "; " +
                "sha256sum -c files.sha256; " +
                "sed '/^#/d' guards.txt | sha256sum -c -; " +
                "[ -f system.raw ] && [ -f system.raw.id ] && [ -f session.env ] || { echo 'Missing system.raw / id / session.env'; exit 1; }; " +
                "BB=''; for c in /data/adb/ksu/bin/busybox /data/adb/ap/bin/busybox /data/adb/magisk/busybox; do [ -x \"$c\" ] && BB=\"$c\" && break; done; " +
                "[ -n \"$BB\" ] || { echo 'Missing root-manager BusyBox'; exit 1; }; " +
                "/system/bin/sh ./check-magicos-apex.sh " + STAGE + "; " +
                "echo \"Busybox=$BB\"; " +
                "echo 'Preflight runtime files verified OK!'";
        try {
            ShellResult r = runRoot(cmd);
            appendLog(r.output);
        } catch (Exception e) {
            appendLog("Verify failed: " + e.getMessage());
        }
    }

    private void launchSwitch() {
        appendLog("Launching MagicOS 10 container in init mount namespace...");
        String cmd =
                "BB=''; for c in /data/adb/ksu/bin/busybox /data/adb/ap/bin/busybox /data/adb/magisk/busybox; do [ -x \"$c\" ] && BB=\"$c\" && break; done; " +
                "[ -n \"$BB\" ] || { echo 'ERROR: no root busybox found'; exit 1; }; " +
                "[ -f " + STAGE + "/session.env ] || { echo 'ERROR: run Stage first'; exit 1; }; " +
                "mkdir -p " + LOGS_DIR + "; " +
                // Android tears down the switcher app's process group when One UI stops.
                // Follow the OneOS root launcher's session lifetime for the root shell.
                "echo $$ > /sys/fs/cgroup/cgroup.procs || { echo 'Could not detach session from app process group'; exit 1; }; " +
                "set -a; . " + STAGE + "/session.env; set +a; " +
                "exec \"$BB\" nsenter -t 1 -m -- \"$BB\" setsid /system/bin/sh " + STAGE + "/oneos_switch.sh > " + STAGE + "/switch.log </dev/null 2>&1 & " +
                "sleep 2; tail -n 30 " + STAGE + "/switch.log 2>/dev/null || true";
        try {
            ShellResult r = runRoot(cmd);
            appendLog(r.output);
        } catch (Exception e) {
            appendLog("Launch failed: " + e.getMessage());
        }
    }

    private void refreshLogs() {
        try {
            ShellResult r = runRoot(
                    "for f in " + LOGS_DIR + "/boot.log " + LOGS_DIR + ".prev/switch.log " + LOGS_DIR + "/switch.log " + STAGE + "/switch.log " + STAGE + "/guest_prepare.log " + STAGE + "/auto_return.log " + STAGE + "/data/takeover.log; do " +
                    "  [ -f \"$f\" ] && { echo \"=== $f ===\"; tail -n 35 \"$f\"; }; " +
                    "done"
            );
            appendLog(r.output.isEmpty() ? "(no MagicOS 10 logs yet)" : r.output);
        } catch (Exception e) {
            appendLog("Read logs failed: " + e.getMessage());
        }
    }

    private void cleanMagicOsStage() {
        appendLog("Cleaning ONLY " + STAGE + " (OxygenOS /data/local/tmp/oneos NOT touched)...");
        try {
            ShellResult r = runRoot("rm -rf " + STAGE + " " + LOGS_DIR + " && echo 'Cleaned MagicOS stage cleanly.'");
            appendLog(r.output);
            probeEnvironment();
        } catch (Exception e) {
            appendLog("Clean failed: " + e.getMessage());
        }
    }

    private static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) {
            sb.append(String.format("%02x", x & 0xff));
        }
        return sb.toString();
    }
}
