# Skyward for REDMI K80 Ultra (dali)

一个基于 [kirklin/skyward](https://github.com/kirklin/skyward) v0.6.1 的 **REDMI K80 Ultra（代号 `dali`，联发科天玑 9400+ / MT6991）** 移植版 recovery。Skyward 是一个用 Rust 从零写成的 recovery：解密 data、安装与 OTA 更新、备份、WLAN、MTP、adb 与 fastbootd，直接运行手机原厂固件里的驱动和服务。完整功能与原理见上游文档：[README-upstream.md](README-upstream.md) | [README-upstream.zh-CN.md](README-upstream.zh-CN.md)。

dali 的 Skyward 0.3.1 移植最初由 [localhosts-A](https://github.com/localhosts-A/skyward) 完成并在真机验证；本仓库把这套经过验证的设备配置与修复带到了 0.6.1，并在此之上持续修问题。

**当前版本：v0.6.1 正式版**（对应上游 v0.6.1，测试基线 OS4.0.4.0.XONCNXM，也适配 OS4.0.3.0）。见 [Releases](https://github.com/KohomDon/skyward-dali/releases)。

## 与官方 0.6.1 的差异

本仓库在官方源码之上带了这些改动（完整 diff 见 release 附件 `skyward-v0.6.1-dali.patch`）：

### 设备支持
- `devices/dali.toml`：dali 的完整设备配置（天玑 9400+、无 EDL、A/B 双槽、1280×2772 @520dpi）；
- `devices/dali.d/`：
  - `twrp_usb_otg_offload.ko` —— USB OTG offload provider 内核模块（源自 0.3.1 移植包，对齐原厂内核 6.6.118）。dali 的 xHCI 需要它才会切 host 模式，官方架构里没有这一层；
  - `dali-otg.sh` + rc —— OTG 插入时加载模块并切 host，U 盘即可被识别；
- `devices/dali-wlan.sh` —— WLAN 脚本，recovery 里的 Wi-Fi 由它拉起。

### 自更新修复
- `crates/skyward-install/src/image.rs`：重写 device_config 解析——同时解析 boot / vendor_boot 头、vendor_ramdisk 按多段独立 LZ4 流逐段解、内含 LZ4 legacy 大块解码。修复自更新刷入报「the image is not Skyward」的三层根因（dali 的 recovery 在 vendor_boot，打包格式与官方机型不同）；
- `crates/skyward-net/`（github.rs / http.rs / download.rs）：自更新下载链路修复与提速。

### data 解密
- 「记住 data 解密」开关（设置页，默认关）：首次输入锁屏密码成功解锁后，把 CE 密钥缓存到 `/metadata/skyward/data-ce.bin`；之后每次开机**自动解密 data**，不用再去挂载页点；锁屏密码修改后缓存仍有效；
- 自动解密失败时自动重试（5 秒间隔、最多 8 次）。

### 其他
- 开机补建 `/linkerconfig/ld.config.txt`（缺失时），消除终端里的 linker 警告；
- MTP、状态栏与界面边距修复；关于页保持官方 0.6.1 原版渲染与数值；
- `crates/skyward-pack/src/main.rs`：打包器支持 vendor_boot 镜像的 fragment 重建与多 LZ4 流 ramdisk 打包（构建 dali 镜像必需）；
- 15 种语言新增文案（自动解密等新功能）。

## 安装

需要已解锁 bootloader。从 [Releases](https://github.com/KohomDon/skyward-dali/releases) 下载 zip，核对 SHA-256 后解压。

> **注意**：dali 的 recovery 位于 **vendor_boot** 分区（不是 recovery 分区）。

fastboot 方式（手机在 fastboot 模式）：

```sh
unzip skyward-v0.6.1-dali-OS4.0.4.0.zip
fastboot flash vendor_boot skyward-v0.6.1-dali-OS4.0.4.0.img
fastboot reboot recovery
```

或从已 root 的系统 / TWRP / Skyward 里：

```sh
adb push skyward-v0.6.1-dali-OS4.0.4.0.img /tmp/recovery.img
adb shell dd if=/tmp/recovery.img of=/dev/block/by-name/vendor_boot
adb reboot recovery
```

装好之后，在「设置 → Skyward 更新」里可以直接从本仓库的 release 在线自更新。

## 构建

按上游构建方式：`rust-toolchain.toml` 指定的 Rust 版本 + `aarch64-linux-android` target + Android NDK r29 + cargo-ndk。

```sh
export ANDROID_NDK_HOME=/path/to/android-ndk-r29

cargo ndk -t arm64-v8a --platform 30 build --release -p skyward
RUSTFLAGS="-C target-feature=+crt-static" cargo ndk -t arm64-v8a --platform 30 build --release -p skyward-system-init --target-dir target/system-init
cargo build --release -p skyward-pack
```

stock 基底是 dali 官方全量包里的 vendor_boot 分区镜像，打包：

```sh
target/release/skyward-pack recovery \
  --stock <dali 原厂 vendor_boot.img> \
  --binary target/aarch64-linux-android/release/skyward \
  --system-init target/system-init/aarch64-linux-android/release/system-init \
  --config devices/dali.toml \
  --font resources/fonts/MiSansVF.ttf \
  --mono resources/fonts/KirkMono-Regular.ttf \
  --mono-license resources/fonts/KirkMono-OFL.txt \
  --out skyward-v0.6.1-dali.img
```

测试与 lint 同上游：`cargo test --workspace`、`cargo clippy --workspace --all-targets -- -D warnings`（详见 [README-upstream.md](README-upstream.md) 的 Building 一节）。

## 仓库结构

| 路径 | 说明 |
| --- | --- |
| `crates/` | 全部 Rust 源码（recovery 本体、UI、打包器、解密、MTP、网络等），结构与上游一致 |
| `devices/dali.toml` | dali 设备配置 |
| `devices/dali.d/` | dali 专属文件（OTG 内核模块、脚本、init rc） |
| `devices/dali-wlan.sh` | WLAN 脚本 |
| `resources/fonts/` | UI / 终端字体 |
| `README-upstream.md` / `README-upstream.zh-CN.md` | 上游原版说明（功能、双系统原理、构建细节） |
| `assets/` `slides/` | 上游截图与介绍图 |

## 许可与致谢

- Skyward 本体以 **AGPL-3.0-or-later** 许可发布，作者 [kirklin](https://github.com/kirklin/skyward) 及贡献者；
- dali 的 0.3.1 移植与真机验证来自 [localhosts-A](https://github.com/localhosts-A/skyward)，`twrp_usb_otg_offload.ko` 亦出自该移植包（TWRP USB OTG offload provider，针对 dali 原厂内核构建）；
- 本仓库的移植与后续修复由 [KohomDon](https://github.com/KohomDon) 维护。
