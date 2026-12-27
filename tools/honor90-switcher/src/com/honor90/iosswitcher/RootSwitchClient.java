package com.honor90.iosswitcher;

import android.content.Context;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

public final class RootSwitchClient {
    public static final String STAGE = "/data/local/tmp/oneios";
    public static final String SWITCH_BIN = STAGE + "/bin/honor90_switch.sh";

    public static final class ExecResult {
        public final int code;
        public final String stdout;
        public final String stderr;

        public ExecResult(int code, String stdout, String stderr) {
            this.code = code;
            this.stdout = stdout;
            this.stderr = stderr;
        }
    }

    public static final class Status {
        public boolean rootOk;
        public boolean switchInstalled;
        public String mode = "android";
        public String xnuhostPid = "";
        public boolean monitorEnabled;
        public boolean monitorRunning;
        public String monitorPid = "";
        public boolean ikernelReady;
        public boolean runtimeReady;
        public int panelHz = 60;
        public int renderScale = 2;
        public boolean scanoutUbwc = true;
        public String fbPrimMode = "overlap";
        public String volDevs = "/dev/input/event0 /dev/input/event2";
        public int memAvailMib;
        public String lastEvent = "";
        public String error = "";
    }

    private RootSwitchClient() {}

    public static ExecResult runRoot(String command, byte[] stdinBytes, int timeoutSec) {
        Process proc = null;
        try {
            ProcessBuilder pb = new ProcessBuilder("su", "-c", command);
            proc = pb.start();
            if (stdinBytes != null && stdinBytes.length > 0) {
                try (OutputStream os = proc.getOutputStream()) {
                    os.write(stdinBytes);
                    os.flush();
                }
            } else {
                proc.getOutputStream().close();
            }

            final Process p = proc;
            final ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
            final ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
            Thread tOut = new Thread(() -> copyStream(p.getInputStream(), outBuf));
            Thread tErr = new Thread(() -> copyStream(p.getErrorStream(), errBuf));
            tOut.start();
            tErr.start();

            boolean finished = proc.waitFor(timeoutSec, TimeUnit.SECONDS);
            if (!finished) {
                proc.destroyForcibly();
                tOut.join(1000);
                tErr.join(1000);
                return new ExecResult(-1, outBuf.toString("UTF-8"), "Timed out after " + timeoutSec + "s");
            }
            tOut.join(2000);
            tErr.join(2000);
            return new ExecResult(
                    proc.exitValue(),
                    outBuf.toString("UTF-8"),
                    errBuf.toString("UTF-8"));
        } catch (Exception e) {
            if (proc != null) {
                proc.destroyForcibly();
            }
            return new ExecResult(-1, "", e.getMessage() != null ? e.getMessage() : e.toString());
        }
    }

    private static void copyStream(InputStream in, ByteArrayOutputStream out) {
        byte[] buf = new byte[4096];
        try {
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
        } catch (IOException ignored) {
        }
    }

    private static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(data);
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format("%02x", b & 0xff));
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    public static String ensureScriptInstalled(Context ctx) {
        byte[] scriptBytes;
        try (InputStream is = ctx.getAssets().open("honor90_switch.sh")) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            copyStream(is, bos);
            String normalized = bos.toString("UTF-8").replace("\r\n", "\n");
            scriptBytes = normalized.getBytes(StandardCharsets.UTF_8);
        } catch (IOException e) {
            return "Missing bundled honor90_switch.sh asset: " + e.getMessage();
        }

        String expectedHash = sha256Hex(scriptBytes);
        ExecResult check = runRoot(
                "if [ -x " + SWITCH_BIN + " ]; then sha256sum " + SWITCH_BIN + " | awk '{print $1}'; else echo MISSING; fi",
                null,
                10);
        if (check.code != 0) {
            return "Root access unavailable (" + check.stderr.trim() + ")";
        }
        String currentHash = check.stdout.trim();
        if (expectedHash.equals(currentHash)) {
            return null;
        }

        ExecResult install = runRoot(
                "mkdir -p " + STAGE + "/bin && cat > " + SWITCH_BIN + ".tmp && chmod 755 " + SWITCH_BIN + ".tmp && mv -f " + SWITCH_BIN + ".tmp " + SWITCH_BIN,
                scriptBytes,
                15);
        if (install.code != 0) {
            return "Failed to install switcher script: " + install.stderr.trim();
        }
        return null;
    }

    public static Status queryStatus(Context ctx) {
        Status st = new Status();
        String err = ensureScriptInstalled(ctx);
        if (err != null) {
            st.rootOk = false;
            st.error = err;
            return st;
        }
        st.rootOk = true;
        st.switchInstalled = true;

        ExecResult res = runRoot("/system/bin/sh " + SWITCH_BIN + " status", null, 10);
        if (res.code != 0) {
            st.error = "Status failed: " + res.stderr.trim();
            return st;
        }

        Map<String, String> kv = new HashMap<>();
        for (String line : res.stdout.split("\n")) {
            int idx = line.indexOf('=');
            if (idx > 0) {
                kv.put(line.substring(0, idx).trim(), line.substring(idx + 1).trim());
            }
        }
        st.mode = kv.getOrDefault("mode", "android");
        st.xnuhostPid = kv.getOrDefault("xnuhost_pid", "");
        st.monitorEnabled = "1".equals(kv.get("monitor_enabled"));
        st.monitorRunning = "1".equals(kv.get("monitor_running"));
        st.monitorPid = kv.getOrDefault("monitor_pid", "");
        st.ikernelReady = "1".equals(kv.get("ikernel_ready"));
        st.runtimeReady = "1".equals(kv.get("runtime_ready"));
        st.panelHz = parseIntOr(kv.get("panel_hz"), 60);
        st.renderScale = parseIntOr(kv.get("render_scale"), 2);
        st.scanoutUbwc = !"0".equals(kv.get("scanout_ubwc"));
        st.volDevs = kv.getOrDefault("vol_devs", st.volDevs);
        st.memAvailMib = parseIntOr(kv.get("mem_avail_mib"), 0);
        st.lastEvent = kv.getOrDefault("last_event", "");

        ExecResult confRes = runRoot("cat " + STAGE + "/config/honor90-switch.conf 2>/dev/null || true", null, 5);
        if (confRes.code == 0) {
            for (String line : confRes.stdout.split("\n")) {
                if (line.startsWith("HONOR90_A6XX_FEEDBACK_PRIM_MODE=")) {
                    String v = line.substring("HONOR90_A6XX_FEEDBACK_PRIM_MODE=".length()).trim();
                    if (!v.isEmpty()) {
                        st.fbPrimMode = v;
                    }
                }
            }
        }
        return st;
    }

    public static ExecResult launchIos(Context ctx) {
        String err = ensureScriptInstalled(ctx);
        if (err != null) {
            return new ExecResult(-1, "", err);
        }
        return runRoot("/system/bin/sh " + SWITCH_BIN + " launch", null, 15);
    }

    public static ExecResult setMonitor(Context ctx, boolean enable) {
        String err = ensureScriptInstalled(ctx);
        if (err != null) {
            return new ExecResult(-1, "", err);
        }
        String sub = enable ? "start" : "stop";
        return runRoot("/system/bin/sh " + SWITCH_BIN + " monitor " + sub, null, 15);
    }

    public static ExecResult setConfig(Context ctx, int hz, int scale, String fbPrim) {
        String err = ensureScriptInstalled(ctx);
        if (err != null) {
            return new ExecResult(-1, "", err);
        }
        String safeHz = (hz == 120) ? "120" : ((hz == 90) ? "90" : "60");
        String safeScale = (scale == 3) ? "3" : "2";
        String safePrim = "off".equals(fbPrim) ? "off" : "overlap";
        return runRoot(
                "/system/bin/sh " + SWITCH_BIN + " config hz=" + safeHz + " scale=" + safeScale + " fb_prim=" + safePrim,
                null,
                10);
    }

    public static String readSwitchLog(int lines) {
        ExecResult res = runRoot("/system/bin/sh " + SWITCH_BIN + " log " + lines, null, 8);
        if (res.code == 0 && !res.stdout.trim().isEmpty()) {
            return res.stdout.trim();
        }
        return res.stderr.trim().isEmpty() ? "(no switch logs yet)" : res.stderr.trim();
    }

    public static String readXnuhostSummary() {
        String cmd = "if [ -f " + STAGE + "/logs/xnuhost.log ]; then "
                + "grep -E 'KMS atomic modeset|fps=|wifi: supplicant|bt: init|oneios-audio: speaker|SSC streaming|display: first frame' "
                + STAGE + "/logs/xnuhost.log | tail -n 30; "
                + "else echo 'No xnuhost.log yet'; fi";
        ExecResult res = runRoot(cmd, null, 8);
        return res.stdout.trim().isEmpty() ? "(no iOS session telemetry yet)" : res.stdout.trim();
    }

    private static int parseIntOr(String s, int def) {
        if (s == null || s.isEmpty()) {
            return def;
        }
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return def;
        }
    }
}
