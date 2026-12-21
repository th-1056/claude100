package com.th1056.claudeenvcheck.probe;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.ActivityManager;
import android.app.AlarmManager;
import android.app.ApplicationExitInfo;
import android.app.KeyguardManager;
import android.app.WallpaperManager;
import android.app.admin.DevicePolicyManager;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothManager;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.hardware.Sensor;
import android.hardware.SensorManager;
import android.hardware.camera2.CameraManager;
import android.hardware.usb.UsbManager;
import android.media.AudioManager;
import android.media.MediaCodecInfo;
import android.media.MediaCodecList;
import android.media.MediaDrm;
import android.media.MicrophoneInfo;
import android.net.TrafficStats;
import android.opengl.EGL14;
import android.opengl.EGLConfig;
import android.opengl.EGLContext;
import android.opengl.EGLDisplay;
import android.opengl.EGLSurface;
import android.opengl.GLES20;
import android.os.Build;
import android.os.PowerManager;
import android.os.UserManager;
import android.os.Vibrator;
import android.view.Display;
import android.view.DisplayCutout;
import android.view.RoundedCorner;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityManager;
import com.th1056.claudeenvcheck.core.ProbeGroup;
import com.th1056.claudeenvcheck.core.ProbeItem;
import com.th1056.claudeenvcheck.core.RiskLevel;
import java.io.BufferedReader;
import java.io.FileReader;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.FloatBuffer;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;
import java.util.UUID;

/**
 * Secondary / Anti-Emulator / Real-Human Usage probes covering all remaining Claude Android
 * hardware, graphics, DRM, audio/vibrator, display, usage, and accessibility dimensions.
 */
public final class HardwareUsageProbe implements EnvProbe {

    private static final UUID WIDEVINE_UUID = new UUID(0xEDEF8BA979D64ACEL, 0xA3C827DCD51D21EDL);

    @Override
    public List<ProbeItem> run(Context context, ProbeContext shared) {
        List<ProbeItem> items = new ArrayList<>();
        items.add(checkBuildAndCpu());
        items.add(checkEglGpuFingerprint());
        items.add(checkDrmAndCodecs());
        items.add(checkVibratorSensorsPeripherals(context));
        items.add(checkDisplayCharacteristics(context));
        items.add(checkRealHumanUsage(context));
        items.add(checkAccessibilityAndAutomation(context));
        return items;
    }

    private ProbeItem checkBuildAndCpu() {
        StringBuilder details = new StringBuilder();
        details.append("MODEL / DEVICE: ").append(Build.MODEL).append(" / ").append(Build.DEVICE).append("\n");
        details.append("BRAND / MANUFACTURER: ").append(Build.BRAND).append(" / ").append(Build.MANUFACTURER).append("\n");
        details.append("BOARD / HARDWARE: ").append(Build.BOARD).append(" / ").append(Build.HARDWARE).append("\n");
        details.append("BOOTLOADER: ").append(Build.BOOTLOADER).append("\n");
        details.append("TYPE / TAGS: ").append(Build.TYPE).append(" / ").append(Build.TAGS).append("\n");
        details.append("Android / SDK / Patch: ").append(Build.VERSION.RELEASE)
                .append(" (API ").append(Build.VERSION.SDK_INT).append(") / ").append(Build.VERSION.SECURITY_PATCH).append("\n");
        details.append("FINGERPRINT: ").append(Build.FINGERPRINT).append("\n");
        details.append("SUPPORTED_ABIS: ").append(String.join(", ", Build.SUPPORTED_ABIS)).append("\n");

        if (Build.VERSION.SDK_INT >= 29) {
            try {
                List<Build.Partition> parts = Build.getFingerprintedPartitions();
                details.append("FingerprintedPartitions 数量: ").append(parts.size()).append("\n");
            } catch (Throwable ignored) {}
        }

        // Read /proc/cpuinfo summary (exact same fields as Claude Lh24/l;)
        int cores = Runtime.getRuntime().availableProcessors();
        String cpuImpl = "";
        String cpuPart = "";
        String cpuHw = "";
        try (BufferedReader br = new BufferedReader(new FileReader("/proc/cpuinfo"))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (cpuImpl.isEmpty() && line.startsWith("CPU implementer")) cpuImpl = line.trim();
                else if (cpuPart.isEmpty() && line.startsWith("CPU part")) cpuPart = line.trim();
                else if (cpuHw.isEmpty() && line.startsWith("Hardware")) cpuHw = line.trim();
            }
        } catch (Throwable ignored) {}
        details.append("CPU 核心数: ").append(cores).append("\n");
        if (!cpuImpl.isEmpty()) details.append("/proc/cpuinfo -> ").append(cpuImpl).append("\n");
        if (!cpuPart.isEmpty()) details.append("/proc/cpuinfo -> ").append(cpuPart).append("\n");
        if (!cpuHw.isEmpty()) details.append("/proc/cpuinfo -> ").append(cpuHw).append("\n");

        String fpLow = (Build.FINGERPRINT + " " + Build.HARDWARE + " " + Build.MODEL).toLowerCase(Locale.ROOT);
        boolean looksEmulator = fpLow.contains("goldfish") || fpLow.contains("ranchu")
                || fpLow.contains("generic") || fpLow.contains("sdk_gphone") || fpLow.contains("emulator");

        return ProbeItem.of(
                "hw_build_cpu",
                ProbeGroup.HARDWARE,
                "ROM 指纹、Build 属性与 CPU 信息",
                looksEmulator ? RiskLevel.HIGH : RiskLevel.INFO,
                looksEmulator
                        ? "检测到模拟器/通用镜像 Build 特征 (" + Build.HARDWARE + ")"
                        : Build.BRAND + " " + Build.MODEL + " · Android " + Build.VERSION.RELEASE + " (" + cores + " 核)",
                details.toString(),
                "Claude 静态探针（Lh24/n）采集全套 Build 字段、分区指纹与 /proc/cpuinfo，用于区分物理真机与模拟器/云手机，以及核验系统安全补丁级别。",
                "物理真机保持原厂 Build 属性最自然；切勿随意全盘魔改 Build.MODEL，以免与 GPU、传感器、Widevine 产生交叉矛盾。"
        );
    }

    private ProbeItem checkEglGpuFingerprint() {
        EGLDisplay display = EGL14.EGL_NO_DISPLAY;
        EGLContext eglCtx = EGL14.EGL_NO_CONTEXT;
        EGLSurface surface = EGL14.EGL_NO_SURFACE;
        StringBuilder details = new StringBuilder();
        try {
            display = EGL14.eglGetDisplay(EGL14.EGL_DEFAULT_DISPLAY);
            int[] ver = new int[2];
            if (!EGL14.eglInitialize(display, ver, 0, ver, 1)) {
                throw new IllegalStateException("eglInitialize 失败");
            }
            int[] cfgAttr = {
                    EGL14.EGL_RENDERABLE_TYPE, EGL14.EGL_OPENGL_ES2_BIT,
                    EGL14.EGL_SURFACE_TYPE, EGL14.EGL_PBUFFER_BIT,
                    EGL14.EGL_RED_SIZE, 8, EGL14.EGL_GREEN_SIZE, 8,
                    EGL14.EGL_BLUE_SIZE, 8, EGL14.EGL_ALPHA_SIZE, 8,
                    EGL14.EGL_NONE
            };
            EGLConfig[] configs = new EGLConfig[1];
            int[] numCfg = new int[1];
            EGL14.eglChooseConfig(display, cfgAttr, 0, configs, 0, 1, numCfg, 0);
            if (numCfg[0] <= 0) throw new IllegalStateException("未找到可用 EGLConfig");

            int[] ctxAttr = {EGL14.EGL_CONTEXT_CLIENT_VERSION, 2, EGL14.EGL_NONE};
            eglCtx = EGL14.eglCreateContext(display, configs[0], EGL14.EGL_NO_CONTEXT, ctxAttr, 0);
            int[] surfAttr = {EGL14.EGL_WIDTH, 16, EGL14.EGL_HEIGHT, 16, EGL14.EGL_NONE};
            surface = EGL14.eglCreatePbufferSurface(display, configs[0], surfAttr, 0);
            EGL14.eglMakeCurrent(display, surface, surface, eglCtx);

            String vendor = GLES20.glGetString(GLES20.GL_VENDOR);
            String renderer = GLES20.glGetString(GLES20.GL_RENDERER);
            String glVersion = GLES20.glGetString(GLES20.GL_VERSION);

            // Render a deterministic 16x16 shader triangle and hash glReadPixels (mirrors Claude Lh24/q)
            String pixelHash = renderAndHashTriangle();

            details.append("GL_VENDOR: ").append(vendor).append("\n");
            details.append("GL_RENDERER: ").append(renderer).append("\n");
            details.append("GL_VERSION: ").append(glVersion).append("\n");
            details.append("离屏 16x16 Shader 像素指纹 (SHA-256 前缀): ").append(pixelHash).append("\n");

            String low = ((vendor == null ? "" : vendor) + " " + (renderer == null ? "" : renderer)).toLowerCase(Locale.ROOT);
            boolean softwareGpu = low.contains("swiftshader") || low.contains("llvmpipe")
                    || low.contains("softpipe") || low.contains("android emulator") || low.contains("mesa offscreen");

            return ProbeItem.of(
                    "hw_egl_gpu",
                    ProbeGroup.HARDWARE,
                    "GPU 离屏渲染指纹 (EGL14 + GLES20)",
                    softwareGpu ? RiskLevel.HIGH : RiskLevel.PASS,
                    softwareGpu ? "检测到软件渲染 / 模拟器 GPU (" + renderer + ")" : "硬件 GPU 正常 (" + renderer + ")",
                    details.toString(),
                    "Claude 探针会在后台无界面创建一个 EGL Pbuffer，编译 GLSL 着色器并用 glReadPixels 读回像素生成硬件 GPU 指纹，专门抓云手机、模拟器与软件渲染。",
                    "物理真机（Adreno / Mali / Immortalis / PowerVR）天然通过此项。"
            );
        } catch (Throwable t) {
            return ProbeItem.of(
                    "hw_egl_gpu",
                    ProbeGroup.HARDWARE,
                    "GPU 离屏渲染指纹 (EGL14 + GLES20)",
                    RiskLevel.INFO,
                    "EGL 离屏初始化受限: " + t.getMessage(),
                    details.toString(),
                    "Claude 探针通过后台 EGL14 离屏渲染采集 GPU 硬件指纹。",
                    "少数特殊环境可能禁止后台线程创建 EGL 上下文。"
            );
        } finally {
            try {
                if (display != EGL14.EGL_NO_DISPLAY) {
                    EGL14.eglMakeCurrent(display, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_CONTEXT);
                    if (surface != EGL14.EGL_NO_SURFACE) EGL14.eglDestroySurface(display, surface);
                    if (eglCtx != EGL14.EGL_NO_CONTEXT) EGL14.eglDestroyContext(display, eglCtx);
                    EGL14.eglTerminate(display);
                }
            } catch (Throwable ignored) {}
        }
    }

    private static String renderAndHashTriangle() throws Exception {
        String vsh = "attribute vec2 p; void main(){ gl_Position = vec4(p, 0.0, 1.0); }";
        String fsh = "precision mediump float; void main(){ gl_FragColor = vec4(0.27, 0.51, 0.89, 1.0); }";
        int vs = GLES20.glCreateShader(GLES20.GL_VERTEX_SHADER);
        GLES20.glShaderSource(vs, vsh);
        GLES20.glCompileShader(vs);
        int fs = GLES20.glCreateShader(GLES20.GL_FRAGMENT_SHADER);
        GLES20.glShaderSource(fs, fsh);
        GLES20.glCompileShader(fs);
        int prog = GLES20.glCreateProgram();
        GLES20.glAttachShader(prog, vs);
        GLES20.glAttachShader(prog, fs);
        GLES20.glLinkProgram(prog);
        GLES20.glUseProgram(prog);

        GLES20.glViewport(0, 0, 16, 16);
        GLES20.glClearColor(0.05f, 0.07f, 0.11f, 1.0f);
        GLES20.glClear(GLES20.GL_COLOR_BUFFER_BIT);

        float[] verts = {-0.8f, -0.7f, 0.8f, -0.6f, 0.1f, 0.9f};
        FloatBuffer fb = ByteBuffer.allocateDirect(verts.length * 4).order(ByteOrder.nativeOrder()).asFloatBuffer();
        fb.put(verts).position(0);
        int loc = GLES20.glGetAttribLocation(prog, "p");
        GLES20.glEnableVertexAttribArray(loc);
        GLES20.glVertexAttribPointer(loc, 2, GLES20.GL_FLOAT, false, 0, fb);
        GLES20.glDrawArrays(GLES20.GL_TRIANGLES, 0, 3);
        GLES20.glFinish();

        ByteBuffer pixels = ByteBuffer.allocateDirect(16 * 16 * 4).order(ByteOrder.nativeOrder());
        GLES20.glReadPixels(0, 0, 16, 16, GLES20.GL_RGBA, GLES20.GL_UNSIGNED_BYTE, pixels);
        byte[] raw = new byte[16 * 16 * 4];
        pixels.get(raw);

        GLES20.glDeleteProgram(prog);
        GLES20.glDeleteShader(vs);
        GLES20.glDeleteShader(fs);

        byte[] digest = MessageDigest.getInstance("SHA-256").digest(raw);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 8; i++) sb.append(String.format(Locale.US, "%02x", digest[i] & 0xFF));
        return sb.toString();
    }

    private ProbeItem checkDrmAndCodecs() {
        StringBuilder details = new StringBuilder();
        String secLevel = "不支持";
        MediaDrm drm = null;
        try {
            drm = new MediaDrm(WIDEVINE_UUID);
            secLevel = drm.getPropertyString("securityLevel");
            String vendor = drm.getPropertyString("vendor");
            String version = drm.getPropertyString("version");
            details.append("Widevine securityLevel: ").append(secLevel).append("\n");
            details.append("Widevine vendor / version: ").append(vendor).append(" / ").append(version).append("\n");
            if (Build.VERSION.SDK_INT >= 28) {
                details.append("HDCP Connected / Max: ").append(drm.getConnectedHdcpLevel())
                        .append(" / ").append(drm.getMaxHdcpLevel()).append("\n");
            }
            byte[] uid = drm.getPropertyByteArray(MediaDrm.PROPERTY_DEVICE_UNIQUE_ID);
            if (uid != null && uid.length > 0) {
                byte[] hash = MessageDigest.getInstance("SHA-256").digest(uid);
                StringBuilder hs = new StringBuilder();
                for (int i = 0; i < 6; i++) hs.append(String.format(Locale.US, "%02x", hash[i] & 0xFF));
                details.append("Widevine DeviceUniqueId (持久设备 ID): 可获取（长度 ").append(uid.length)
                        .append(" 字节，SHA-256 脱敏摘要 ").append(hs).append("...）\n");
            }
        } catch (Throwable t) {
            details.append("Widevine MediaDrm 查询失败: ").append(t.getMessage()).append("\n");
        } finally {
            if (drm != null) {
                try {
                    if (Build.VERSION.SDK_INT >= 28) drm.close();
                    else {
                        @SuppressWarnings("deprecation")
                        Runnable r = drm::release;
                        r.run();
                    }
                } catch (Throwable ignored) {}
            }
        }

        int totalCodecs = 0;
        int hwCodecs = 0;
        try {
            MediaCodecList mcl = new MediaCodecList(MediaCodecList.ALL_CODECS);
            MediaCodecInfo[] infos = mcl.getCodecInfos();
            totalCodecs = infos.length;
            for (MediaCodecInfo info : infos) {
                if (Build.VERSION.SDK_INT >= 29) {
                    if (info.isHardwareAccelerated()) hwCodecs++;
                } else {
                    String n = info.getName().toLowerCase(Locale.ROOT);
                    if (!n.startsWith("omx.google.") && !n.startsWith("c2.android.")) hwCodecs++;
                }
            }
            details.append("MediaCodecList 总数: ").append(totalCodecs)
                    .append("（硬件加速 ").append(hwCodecs).append(" 个）\n");
        } catch (Throwable ignored) {}

        RiskLevel level = "L1".equalsIgnoreCase(secLevel) ? RiskLevel.PASS : RiskLevel.WARN;
        String summary = "Widevine " + secLevel + " · 编解码器 " + totalCodecs + " 个（硬解 " + hwCodecs + "）";

        return ProbeItem.of(
                "hw_drm_codecs",
                ProbeGroup.HARDWARE,
                "Widevine DRM 持久标识与编解码器画像",
                level,
                summary,
                details.toString(),
                "Claude 探针会读取 Widevine MediaDrm（含跨卸载重装不变的 deviceUniqueId 与 L1/L3 等级）以及全部 MediaCodecList，用于识别真机持久标识与硬件解码能力。",
                "Widevine L1 为原厂真机常见状态；若解锁或刷机导致 Widevine 降级到 L3 或无法读取，会提高被归类为异常设备的概率。"
        );
    }

    private ProbeItem checkVibratorSensorsPeripherals(Context context) {
        StringBuilder details = new StringBuilder();
        int sensorCount = 0;
        int cameraCount = 0;
        int micCount = 0;

        try {
            Vibrator vib = (Vibrator) context.getSystemService(Context.VIBRATOR_SERVICE);
            if (vib != null) {
                details.append("马达 hasVibrator / AmplitudeControl: ")
                        .append(vib.hasVibrator()).append(" / ").append(vib.hasAmplitudeControl()).append("\n");
                if (Build.VERSION.SDK_INT >= 34) {
                    details.append("马达共振频率 / Q 值: ")
                            .append(vib.getResonantFrequency()).append(" Hz / Q=").append(vib.getQFactor()).append("\n");
                }
            }
        } catch (Throwable ignored) {}

        try {
            SensorManager sm = (SensorManager) context.getSystemService(Context.SENSOR_SERVICE);
            if (sm != null) {
                List<Sensor> sensors = sm.getSensorList(Sensor.TYPE_ALL);
                sensorCount = sensors.size();
                boolean hasAccel = sm.getDefaultSensor(Sensor.TYPE_ACCELEROMETER) != null;
                boolean hasGyro = sm.getDefaultSensor(Sensor.TYPE_GYROSCOPE) != null;
                boolean hasMag = sm.getDefaultSensor(Sensor.TYPE_MAGNETIC_FIELD) != null;
                details.append("传感器总数: ").append(sensorCount)
                        .append("（加速度=").append(hasAccel)
                        .append(", 陀螺仪=").append(hasGyro)
                        .append(", 磁力计=").append(hasMag).append("）\n");
            }
        } catch (Throwable ignored) {}

        try {
            CameraManager cam = (CameraManager) context.getSystemService(Context.CAMERA_SERVICE);
            if (cam != null) {
                cameraCount = cam.getCameraIdList().length;
                details.append("物理/逻辑摄像头 ID 数量: ").append(cameraCount).append("\n");
            }
        } catch (Throwable ignored) {}

        try {
            if (Build.VERSION.SDK_INT >= 28) {
                AudioManager am = (AudioManager) context.getSystemService(Context.AUDIO_SERVICE);
                if (am != null) {
                    List<MicrophoneInfo> mics = am.getMicrophones();
                    micCount = mics.size();
                    details.append("麦克风数量 (MicrophoneInfo): ").append(micCount).append("\n");
                }
            }
        } catch (Throwable ignored) {}

        try {
            BluetoothManager bm = (BluetoothManager) context.getSystemService(Context.BLUETOOTH_SERVICE);
            BluetoothAdapter ba = bm != null ? bm.getAdapter() : null;
            if (ba != null) {
                details.append("蓝牙 LE 2M PHY / Coded PHY / ExtendedAdv: ")
                        .append(ba.isLe2MPhySupported()).append(" / ")
                        .append(ba.isLeCodedPhySupported()).append(" / ")
                        .append(ba.isLeExtendedAdvertisingSupported()).append("\n");
            }
        } catch (Throwable ignored) {}

        try {
            UsbManager um = (UsbManager) context.getSystemService(Context.USB_SERVICE);
            if (um != null) {
                details.append("已连接 USB Host 设备数: ").append(um.getDeviceList().size()).append("\n");
            }
        } catch (Throwable ignored) {}

        try {
            if (Build.VERSION.SDK_INT >= 30) {
                PowerManager pm = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
                if (pm != null) {
                    details.append("热余量 (ThermalHeadroom 10s): ")
                            .append(String.format(Locale.US, "%.2f", pm.getThermalHeadroom(10))).append("\n");
                }
            }
        } catch (Throwable ignored) {}

        RiskLevel level = (sensorCount < 5 || cameraCount == 0) ? RiskLevel.WARN : RiskLevel.INFO;
        return ProbeItem.of(
                "hw_vibrator_sensors",
                ProbeGroup.HARDWARE,
                "马达声学、传感器、相机、蓝牙与外设",
                level,
                "传感器 " + sensorCount + " 个 · 摄像头 " + cameraCount + " 个 · 麦克风 " + micCount + " 个",
                details.toString(),
                "Claude 探针采集振动马达物理共振频率/Q 值、麦克风频响参数、传感器列表、相机特征、蓝牙 LE 能力与热余量，专门用于区分物理真机与无物理传感器的云手机/模拟器。",
                "物理真机通常拥有十余个以上传感器与完整相机/马达参数；该维度仅作真机参考，无需修改。"
        );
    }

    private ProbeItem checkDisplayCharacteristics(Context context) {
        StringBuilder details = new StringBuilder();
        String summary = "已读取屏幕参数";
        try {
            WindowManager wm = (WindowManager) context.getSystemService(Context.WINDOW_SERVICE);
            Display display = null;
            if (Build.VERSION.SDK_INT >= 30) {
                try { display = context.getDisplay(); } catch (Throwable ignored) {}
            }
            if (display == null && wm != null) {
                @SuppressWarnings("deprecation")
                Display d = wm.getDefaultDisplay();
                display = d;
            }
            if (display != null) {
                Display.Mode mode = display.getMode();
                summary = mode.getPhysicalWidth() + "×" + mode.getPhysicalHeight()
                        + " @ " + Math.round(mode.getRefreshRate()) + "Hz";
                details.append("物理分辨率与刷新率: ").append(summary).append("\n");
                details.append("支持显示模式数: ").append(display.getSupportedModes().length).append("\n");
                Display.HdrCapabilities hdr = display.getHdrCapabilities();
                if (hdr != null) {
                    details.append("HDR 能力类型数: ").append(hdr.getSupportedHdrTypes().length)
                            .append("，最高亮度 ").append(Math.round(hdr.getDesiredMaxLuminance())).append(" nits\n");
                }
                if (Build.VERSION.SDK_INT >= 29) {
                    DisplayCutout cutout = display.getCutout();
                    details.append("屏幕挖孔/刘海 (DisplayCutout): ").append(cutout != null).append("\n");
                }
                if (Build.VERSION.SDK_INT >= 31) {
                    RoundedCorner tl = display.getRoundedCorner(RoundedCorner.POSITION_TOP_LEFT);
                    details.append("屏幕物理圆角半径 (Top-Left): ").append(tl == null ? 0 : tl.getRadius()).append(" px\n");
                }
            }
        } catch (Throwable t) {
            details.append("屏幕参数读取异常: ").append(t.getMessage()).append("\n");
        }

        return ProbeItem.of(
                "hw_display_screen",
                ProbeGroup.HARDWARE,
                "屏幕分辨率、挖孔、圆角与 HDR",
                RiskLevel.INFO,
                summary,
                details.toString(),
                "Claude 探针会读取 Display、DisplayCutout、RoundedCorner 与 HdrCapabilities，结合高刷/物理圆角特征进一步区分真机与云手机虚拟屏。",
                "物理手机无需任何调整，纯信息参考项。"
        );
    }

    private ProbeItem checkRealHumanUsage(Context context) {
        StringBuilder details = new StringBuilder();
        List<String> flags = new ArrayList<>();

        try {
            WallpaperManager wp = WallpaperManager.getInstance(context);
            int sysId = wp.getWallpaperId(WallpaperManager.FLAG_SYSTEM);
            int lockId = wp.getWallpaperId(WallpaperManager.FLAG_LOCK);
            details.append("壁纸 ID (桌面 / 锁屏): ").append(sysId).append(" / ").append(lockId).append("\n");
        } catch (Throwable ignored) {}

        try {
            AlarmManager am = (AlarmManager) context.getSystemService(Context.ALARM_SERVICE);
            AlarmManager.AlarmClockInfo nextAlarm = am != null ? am.getNextAlarmClock() : null;
            if (nextAlarm != null) {
                SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US);
                sdf.setTimeZone(TimeZone.getDefault());
                details.append("下一个系统闹钟: ").append(sdf.format(new Date(nextAlarm.getTriggerTime()))).append("\n");
            } else {
                details.append("下一个系统闹钟: 未设置\n");
            }
        } catch (Throwable ignored) {}

        try {
            ClipboardManager cbm = (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
            ClipDescription desc = cbm != null ? cbm.getPrimaryClipDescription() : null;
            if (desc != null) {
                int mimes = desc.getMimeTypeCount();
                String firstMime = mimes > 0 ? desc.getMimeType(0) : "(无)";
                long ts = Build.VERSION.SDK_INT >= 26 ? desc.getTimestamp() : 0L;
                details.append("剪贴板元数据（仅类型与时间，绝不读明文）: mime=")
                        .append(firstMime).append(", timestamp=").append(ts).append("\n");
            } else {
                details.append("剪贴板元数据: 无内容或后台受限\n");
            }
        } catch (Throwable ignored) {}

        try {
            KeyguardManager km = (KeyguardManager) context.getSystemService(Context.KEYGUARD_SERVICE);
            boolean secure = km != null && km.isDeviceSecure();
            details.append("锁屏密码/生物识别保护 (isDeviceSecure): ").append(secure).append("\n");
            if (!secure) flags.add("未设锁屏密码");
        } catch (Throwable ignored) {}

        try {
            UserManager um = (UserManager) context.getSystemService(Context.USER_SERVICE);
            if (um != null) {
                boolean managed = Build.VERSION.SDK_INT >= 30 && um.isManagedProfile();
                boolean demo = um.isDemoUser();
                details.append("工作资料 / 演示模式 (ManagedProfile / Demo): ")
                        .append(managed).append(" / ").append(demo).append("\n");
                if (managed) flags.add("位于工作资料/多开空间");
                if (demo) flags.add("演示模式");
            }
        } catch (Throwable ignored) {}

        try {
            DevicePolicyManager dpm = (DevicePolicyManager) context.getSystemService(Context.DEVICE_POLICY_SERVICE);
            List<ComponentName> admins = dpm != null ? dpm.getActiveAdmins() : null;
            details.append("已激活设备管理器数量: ").append(admins == null ? 0 : admins.size()).append("\n");
        } catch (Throwable ignored) {}

        try {
            long rxMb = TrafficStats.getTotalRxBytes() / (1024L * 1024L);
            long txMb = TrafficStats.getTotalTxBytes() / (1024L * 1024L);
            details.append("开机以来累计总流量 (TrafficStats): 下行 ").append(rxMb).append(" MB / 上行 ").append(txMb).append(" MB\n");
        } catch (Throwable ignored) {}

        RiskLevel level = flags.isEmpty() ? RiskLevel.INFO : RiskLevel.WARN;
        String summary = flags.isEmpty() ? "符合正常日常个人设备使用特征" : String.join("；", flags);

        return ProbeItem.of(
                "hw_human_usage",
                ProbeGroup.HARDWARE,
                "真人日常使用痕迹画像",
                level,
                summary,
                details.toString(),
                "Claude 探针会读取壁纸 ID、闹钟、剪贴板元数据、锁屏保护、工作资料（ManagedProfile）及流量统计，用来识别“零使用痕迹的批量养号机”和多开分身容器。",
                "日常主力机保持设置锁屏密码、在主用户空间直接安装使用即可自然通过。"
        );
    }

    private ProbeItem checkAccessibilityAndAutomation(Context context) {
        StringBuilder details = new StringBuilder();
        List<String> enabledServices = new ArrayList<>();
        boolean touchExploration = false;
        boolean isMonkey = ActivityManager.isUserAMonkey();
        boolean isHarness = Build.VERSION.SDK_INT >= 29 && ActivityManager.isRunningInUserTestHarness();

        try {
            AccessibilityManager am = (AccessibilityManager) context.getSystemService(Context.ACCESSIBILITY_SERVICE);
            if (am != null) {
                touchExploration = am.isTouchExplorationEnabled();
                List<AccessibilityServiceInfo> list =
                        am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
                details.append("无障碍服务总开关: ").append(am.isEnabled()).append("\n");
                details.append("触摸浏览 (TouchExploration): ").append(touchExploration).append("\n");
                details.append("已启用无障碍服务数: ").append(list.size()).append("\n");
                for (AccessibilityServiceInfo info : list) {
                    String id = info.getId();
                    enabledServices.add(id);
                    details.append("  - ").append(id).append("\n");
                }
            }
        } catch (Throwable t) {
            details.append("读取无障碍服务异常: ").append(t.getMessage()).append("\n");
        }

        details.append("ActivityManager.isUserAMonkey: ").append(isMonkey).append("\n");
        details.append("ActivityManager.isRunningInUserTestHarness: ").append(isHarness).append("\n");

        if (Build.VERSION.SDK_INT >= 30) {
            try {
                ActivityManager actMgr = (ActivityManager) context.getSystemService(Context.ACTIVITY_SERVICE);
                if (actMgr != null) {
                    List<ApplicationExitInfo> exits = actMgr.getHistoricalProcessExitReasons(context.getPackageName(), 0, 5);
                    details.append("历史进程退出记录数 (ExitReasons): ").append(exits.size()).append("\n");
                }
            } catch (Throwable ignored) {}
        }

        RiskLevel level;
        String summary;
        if (isMonkey || isHarness) {
            level = RiskLevel.HIGH;
            summary = "检测到自动化测试框架标志（Monkey / TestHarness）";
        } else if (!enabledServices.isEmpty()) {
            level = RiskLevel.WARN;
            summary = "当前启用了 " + enabledServices.size() + " 个无障碍服务（如跳广告/自动点击工具）";
        } else {
            level = RiskLevel.PASS;
            summary = "未启用无障碍服务，无自动化测试框架标志";
        }

        return ProbeItem.of(
                "hw_accessibility_auto",
                ProbeGroup.HARDWARE,
                "无障碍服务与自动化控制检测",
                level,
                summary,
                details.toString(),
                "Claude 探针（含 android_tawny_lichen 触摸采样与 AccessibilityManager）会检测已启用的无障碍服务与 Monkey/TestHarness 标志，用来识别自动点击脚本与群控软件。",
                "若安装了跳开屏广告或自动连点类无障碍工具，注册或支付等敏感操作时可考虑临时关闭。"
        );
    }
}
