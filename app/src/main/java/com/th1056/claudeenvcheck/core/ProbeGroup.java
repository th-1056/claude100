package com.th1056.claudeenvcheck.core;

public enum ProbeGroup {
    NETWORK("网络、代理与 DNS 泄露", "检测 VPN、虚拟网卡、本机代理端口、代理配置与国内 DNS / IPv6 泄露"),
    REGION("地区、运营商与一致性", "检测 SIM/运营商、韩国豁免门控、国行 WAPI、语言时区输入法与跨源一致性"),
    INTEGRITY("Root、调试与硬件证明", "检测 Root 文件/挂载/包名、ADB 调试开关与 AndroidKeyStore 离线硬件证明"),
    HARDWARE("真机特征与使用痕迹", "检测 GPU/EGL、振动马达、Widevine DRM、传感器及壁纸/闹钟/无障碍状态"),
    EXIT_IP("出口 IP 一致性（手动联网）", "仅在用户手动点击后查询出口 IPv4 / IPv6 归属国，与本机环境做交叉核验");

    public final String title;
    public final String subtitle;

    ProbeGroup(String title, String subtitle) {
        this.title = title;
        this.subtitle = subtitle;
    }
}
