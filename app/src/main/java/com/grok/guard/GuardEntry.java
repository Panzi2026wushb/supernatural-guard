package com.grok.guard;

import android.content.pm.PackageInfo;
import android.content.pm.Signature;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XC_MethodReplacement;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * 超自然 · 防封拦截（LSPosed / Xposed 版）
 * 入口：assets/xposed_init = com.grok.guard.GuardEntry
 */
public class GuardEntry implements IXposedHookLoadPackage {

    private static final String TAG = "SupernaturalGuard";

    /** 要挂的游戏包名，改成真实的 */
    private static final String TARGET_PKG = "com.xxx.supernatural";

    private static final String[] ROOT_PATHS = {
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
            "/data/local/su", "/data/local/bin/su", "/data/local/xbin/su",
            "/system/bin/magisk", "/system/xbin/magisk",
            "/data/adb/magisk", "/data/adb/modules", "/data/adb/su",
            "/system/app/Superuser.apk", "/system/app/SuperSU.apk",
            "/system/bin/daemonsu", "/system/xbin/daemonsu",
            "/system/bin/frida-server", "/data/local/tmp/frida-server",
            "/data/local/tmp/re.frida.server", "/data/local/tmp/frida"
    };

    private static final String[] BAD_PKG_WORDS = {
            "magisk", "supersu", "superuser", "xposed", "lsposed", "edxposed",
            "frida", "rootbeer", "busybox", "gameguardian", "riru", "kernelsu", "apatch"
    };

    private static final Pattern SUSPECT = Pattern.compile(
            "frida|xposed|lsposed|riru|magisk|lineage|substrate|randgrid|re\\.frida",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern BAD_CMD = Pattern.compile(
            "\\bsu\\b|magisk|getprop\\s+ro\\.(debuggable|secure|build\\.tags)|which\\s+su|daemonsu|frida",
            Pattern.CASE_INSENSITIVE);

    private static final Pattern REPORT_HOST = Pattern.compile(
            "report\\.|anti\\.|sec\\.|guard\\.|tp\\.|sentry\\.|bugly\\.", Pattern.CASE_INSENSITIVE);

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!TARGET_PKG.equals(lpparam.packageName)) return;

        l("start hook: " + lpparam.packageName);

        hookDebugger();
        hookFileAndExec();
        hookMapsRead();
        hookBuild();
        hookInstalledPackages();
        hookSignature();
        hookFrameworkClassLookup();
        hookOkHttp();
        hookHttpUrlConnection();
    }

    /* 1. 调试检测 */
    private void hookDebugger() {
        try {
            XposedHelpers.findAndHookMethod("android.os.Debug", null, "isDebuggerConnected",
                    new XC_MethodReplacement() {
                        @Override protected Object replaceHookedMethod(MethodHookParam p) { return false; }
                    });
        } catch (Throwable t) { l("debugger: " + t); }
        try {
            XposedBridge.hookAllMethods(XposedHelpers.findClass("android.os.Debug", null),
                    "waitForDebugger", new XC_MethodReplacement() {
                        @Override protected Object replaceHookedMethod(MethodHookParam p) { return null; }
                    });
        } catch (Throwable t) { l("waitForDebugger: " + t); }
    }

    /* 2. su / magisk 文件与命令 */
    private void hookFileAndExec() {
        try {
            XposedHelpers.findAndHookMethod(File.class, "exists", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    File f = (File) p.thisObject;
                    if (isBadPath(f.getAbsolutePath())) p.setResult(false);
                }
            });
            XposedHelpers.findAndHookMethod(File.class, "canRead", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    File f = (File) p.thisObject;
                    if (isBadPath(f.getAbsolutePath())) p.setResult(false);
                }
            });
            XposedHelpers.findAndHookMethod(File.class, "canExecute", new XC_MethodHook() {
                @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                    File f = (File) p.thisObject;
                    if (isBadPath(f.getAbsolutePath())) p.setResult(false);
                }
            });
        } catch (Throwable t) { l("file: " + t); }

        try {
            XposedHelpers.findAndHookMethod(Runtime.class, "exec", String.class,
                    new XC_MethodHook() {
                        @Override protected void beforeHookedMethod(MethodHookParam p) {
                            String cmd = (String) p.args[0];
                            if (cmd != null && BAD_CMD.matcher(cmd).find()) {
                                l("block cmd: " + cmd);
                                p.args[0] = "echo";
                            }
                        }
                    });
            XposedHelpers.findAndHookMethod(Runtime.class, "exec", String[].class, new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam p) {
                    String[] arr = (String[]) p.args[0];
                    if (arr == null) return;
                    StringBuilder sb = new StringBuilder();
                    for (String s : arr) sb.append(s).append(' ');
                    if (BAD_CMD.matcher(sb.toString()).find()) {
                        l("block cmds: " + sb);
                        p.args[0] = new String[]{"echo"};
                    }
                }
            });
        } catch (Throwable t) { l("exec: " + t); }

        try {
            XposedHelpers.findAndHookMethod("java.lang.ProcessBuilder", null, "start",
                    new XC_MethodHook() {
                        @Override protected void beforeHookedMethod(MethodHookParam p) {
                            try {
                                Object pb = p.thisObject;
                                @SuppressWarnings("unchecked")
                                List<String> cmd = (List<String>) XposedHelpers.getObjectField(pb, "command");
                                String s = String.valueOf(cmd);
                                if (BAD_CMD.matcher(s).find()) {
                                    l("block pb: " + s);
                                    XposedHelpers.callMethod(pb, "command", new ArrayList<String>());
                                }
                            } catch (Throwable ignored) {}
                        }
                    });
        } catch (Throwable t) { l("pb: " + t); }
    }

    /* 3. /proc/self/maps 过滤 */
    private void hookMapsRead() {
        try {
            XposedHelpers.findAndHookMethod(BufferedReader.class, "readLine",
                    new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam p) throws Throwable {
                            Object res = p.getResult();
                            while (res instanceof String && SUSPECT.matcher((String) res).find()) {
                                res = XposedBridge.invokeOriginalMethod(p.method, p.thisObject, p.args);
                                if (res == null) break;
                            }
                            p.setResult(res);
                        }
                    });
        } catch (Throwable t) { l("readLine: " + t); }
    }

    /* 4. 机型伪装 */
    private void hookBuild() {
        try {
            Class<?> build = XposedHelpers.findClass("android.os.Build", null);
            setStatic(build, "MODEL", "SM-S9280");
            setStatic(build, "FINGERPRINT", "samsung/dm3qxxx/dm3q:14/UP1A.231005.007/S9280ZHU2AXK4:user/release-keys");
            setStatic(build, "BRAND", "samsung");
            setStatic(build, "MANUFACTURER", "samsung");
            setStatic(build, "DEVICE", "dm3q");
            setStatic(build, "PRODUCT", "dm3qxxx");
            setStatic(build, "HARDWARE", "qcom");
            setStatic(build, "BOOTLOADER", "S9280ZHU2AXK4");
        } catch (Throwable t) { l("build: " + t); }
    }

    private static void setStatic(Class<?> cls, String name, String val) {
        try {
            Field f = cls.getDeclaredField(name);
            f.setAccessible(true);
            f.set(null, val);
        } catch (Throwable t) { l("set " + name + ": " + t); }
    }

    /* 5. 已装应用过滤 */
    private void hookInstalledPackages() {
        String[] methods = {"getInstalledPackages", "getInstalledApplications"};
        for (String m : methods) {
            try {
                XposedBridge.hookAllMethods(
                        XposedHelpers.findClass("android.app.ApplicationPackageManager", null),
                        m, new XC_MethodHook() {
                            @Override protected void afterHookedMethod(MethodHookParam p) {
                                Object res = p.getResult();
                                if (!(res instanceof List)) return;
                                @SuppressWarnings("unchecked")
                                List<Object> list = new ArrayList<>((List<Object>) res);
                                list.removeIf(o -> {
                                    String pkg = "";
                                    try { pkg = String.valueOf(XposedHelpers.getObjectField(o, "packageName")); }
                                    catch (Throwable ignored) {}
                                    String low = pkg.toLowerCase();
                                    for (String w : BAD_PKG_WORDS) if (low.contains(w)) return true;
                                    return false;
                                });
                                p.setResult(list);
                            }
                        });
            } catch (Throwable t) { l(m + ": " + t); }
        }
    }

    /* 6. 签名校验 */
    private void hookSignature() {
        try {
            XposedHelpers.findAndHookMethod(Signature.class, "toByteArray",
                    new XC_MethodReplacement() {
                        @Override protected Object replaceHookedMethod(MethodHookParam p) {
                            byte[] b = new byte[256];
                            for (int i = 0; i < b.length; i++) b[i] = (byte) i;
                            return b;
                        }
                    });
            XposedHelpers.findAndHookMethod(Signature.class, "hashCode",
                    new XC_MethodReplacement() {
                        @Override protected Object replaceHookedMethod(MethodHookParam p) { return 123456789; }
                    });
        } catch (Throwable t) { l("signature: " + t); }

        try {
            XposedBridge.hookAllMethods(
                    XposedHelpers.findClass("android.app.ApplicationPackageManager", null),
                    "getPackageInfo", new XC_MethodHook() {
                        @Override protected void afterHookedMethod(MethodHookParam p) {
                            Object res = p.getResult();
                            if (!(res instanceof PackageInfo)) return;
                            try {
                                PackageInfo pi = (PackageInfo) res;
                                Signature fake = (Signature) XposedHelpers.newInstance(Signature.class,
                                        (Object) new byte[]{1, 2, 3, 4});
                                pi.signatures = new Signature[]{fake};
                            } catch (Throwable ignored) {}
                        }
                    });
        } catch (Throwable t) { l("pki: " + t); }
    }

    /* 7. 框架类名探测 */
    private void hookFrameworkClassLookup() {
        try {
            XposedHelpers.findAndHookMethod(Class.class, "forName", String.class,
                    new XC_MethodHook() {
                        @Override protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                            String n = (String) p.args[0];
                            if (n != null && Pattern.compile("xposed|lsposed|edxposed|de\\.robv|frida",
                                    Pattern.CASE_INSENSITIVE).matcher(n).find()) {
                                throw new ClassNotFoundException(n);
                            }
                        }
                    });
        } catch (Throwable t) { l("forName: " + t); }
    }

    /* 8. 上报拦截 */
    private void hookOkHttp() {
        try {
            Class<?> client = XposedHelpers.findClass("okhttp3.OkHttpClient", null);
            XposedBridge.hookAllMethods(client, "newCall", new XC_MethodHook() {
                @Override protected void beforeHookedMethod(MethodHookParam p) {
                    try {
                        Object req = p.args[0];
                        Object url = XposedHelpers.callMethod(req, "url");
                        String u = String.valueOf(url);
                        if (REPORT_HOST.matcher(u).find()) {
                            l("drop report: " + u);
                            Object nb = XposedHelpers.callMethod(req, "newBuilder");
                            XposedHelpers.callMethod(nb, "url", "http://127.0.0.1:9/void");
                            p.args[0] = XposedHelpers.callMethod(nb, "build");
                        }
                    } catch (Throwable ignored) {}
                }
            });
        } catch (Throwable t) { l("okhttp: " + t); }
    }

    private void hookHttpUrlConnection() {
        try {
            XposedHelpers.findAndHookMethod("java.net.URL", null, "openConnection",
                    new XC_MethodHook() {
                        @Override protected void beforeHookedMethod(MethodHookParam p) {
                            try {
                                String u = String.valueOf(p.thisObject);
                                if (REPORT_HOST.matcher(u).find()) {
                                    l("drop url: " + u);
                                    Object url = XposedHelpers.newInstance(java.net.URL.class,
                                            "http://127.0.0.1:9/void");
                                    p.setResult(XposedHelpers.callMethod(url, "openConnection"));
                                }
                            } catch (Throwable ignored) {}
                        }
                    });
        } catch (Throwable t) { l("url: " + t); }
    }

    private static boolean isBadPath(String p) {
        if (p == null) return false;
        for (String s : ROOT_PATHS) if (p.contains(s)) return true;
        return p.contains("/maps");
    }

    private static void l(String s) {
        try { XposedBridge.log(TAG + ": " + s); } catch (Throwable ignored) {}
    }
}
