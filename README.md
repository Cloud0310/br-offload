# br-offload

兼容官方 OpenWrt 25.12 的 Linux Bridge 硬件卸载模块，支持 MTK PPE、Airoha PPE 等提供 `TC_SETUP_FT` 的硬件，不需要用户态守护进程、eBPF 或 Conntrack。

## 工作原理

1. 在 `NF_BR_FORWARD` 观察网桥已选定的入、出端口和出口 VLAN，使用 256 槽静态有损准入/退避表过滤短流，达到命中阈值后向 32 槽有界环形队列提交不可变候选快照。
2. 工作线程持有 RTNL 与 `state_mutex`，复核出口 VLAN 标志和双端 FDB 后通过 `TC_SETUP_FT` 提交五元组规则；流表仅保存真正已安装的不可变硬件流，开启 VLAN 过滤且出口不带标签时按需通过 `switchdev_bridge_port_replay()` 刷新端口唯一 untagged VID。
3. `observe()` 与 `fdb_notify()` 对流表全程无锁（纯 RCU 读侧）；FDB 迁移/老化与 TCP `FIN`/`RST` 无锁置位 `revoked` 并交由工作线程撤销硬件规则，端口和 VLAN 配置变化递增 `config_gen` 并批量撤流。
4. 空闲回收与自然老化：软件活动时间（`sw_last_seen`）与硬件统计时间（`hw_last_seen`）分离无写冲突，通过 `FLOW_CLS_STATS` 仅回收停流超时的条目，不强拆活跃长流；源 MAC 老化完全交给 Linux Bridge 自然处理（300s 老化后经 `switchdev` 撤流，下 30 包回原生网桥重学重绑），不用硬件计数刷新 FDB。

## 编译与安装

在仓库根目录执行。使用与目标固件的架构、内核版本和 ABI 匹配的 SDK 或已配置的 OpenWrt 源码树。

### OpenWrt 包（推荐）

```sh
OWRT=/path/to/openwrt
mkdir -p "$OWRT/package/br-offload"
ln -s "$PWD/openwrt/Makefile" "$OWRT/package/br-offload/Makefile"
make -C "$OWRT" menuconfig
# 在 Kernel modules → Network Support 中将 kmod-br-offload 选为 M
make -C "$OWRT" package/br-offload/compile V=s
find "$OWRT/bin" -name 'kmod-br-offload-*.apk'
```

将生成的包复制到路由器的 `/tmp/`，在路由器上执行：

```sh
apk add --allow-untrusted /tmp/kmod-br-offload-*.apk
modprobe br_offload
```

### 直接树外编译

以 MT7622 为例，使用 SDK 或 OpenWrt 树中已准备好的内核和交叉工具链：

```sh
OWRT=/path/to/sdk
export STAGING_DIR="$OWRT/staging_dir"
export PATH="$(echo "$STAGING_DIR"/toolchain-aarch64*/bin):$PATH"
KDIR=$(echo "$OWRT"/build_dir/target-aarch64*/linux-mediatek_mt7622/linux-6.12.*/)
make -C "$KDIR" ARCH=arm64 CROSS_COMPILE=aarch64-openwrt-linux-musl- M="$PWD/kmod" modules
```

若树中有多个版本，手动指定对应路径。将 `kmod/br_offload.ko` 复制到路由器，用 `insmod /tmp/br_offload.ko` 临时加载。

## 参数与状态

加载模块时可指定 `idle_sec`（空闲回收超时，默认 30 秒）、`hit_thresh`（准入命中次数，默认 8）、`max_flows`（已安装单向硬件流上限，默认 1024）和 `bridges`（逗号分隔的网桥名白名单，默认空即全部网桥）。收到已加速 TCP 流的 `FIN`/`RST` 时也会立即触发撤销。挂载 debugfs 后查看状态：

```sh
cat /sys/kernel/debug/br_offload/status
```

## 可选增强

- **上游 PPE 二层桥接 TTL 补丁**：原版 MTK 与 Airoha PPE 驱动在二层模板（`MTK_PPE_PKT_TYPE_BRIDGE` / `PPE_PKT_TYPE_BRIDGE`）初始化时误置 `BIND_TTL`，对应的最小上游修复见 [975 补丁（MTK）](patches/975-net-ethernet-mtk-ppe-preserve-l2-bridge-ttl.patch) 与 [977 补丁（Airoha）](patches/977-net-ethernet-airoha-ppe-preserve-l2-bridge-ttl.patch)。注意这两份补丁仅作用于原生 TC Flower 二层模板（如 `bridger`），不改变 `br-offload` 五元组规则在原版驱动下的 TTL −1 行为；若需同时覆盖 `ramips/mt7621`，将 MTK 补丁放入 `target/linux/generic/patches-6.12/`。另外，[978 补丁](patches/978-net-ethernet-mtk-ppe-clear-hash-on-expired-flow-update.patch) 修复了 OpenWrt `736-04` 在 L4 硬件条目老化后重复累加 `FLOW_CLS_STATS` 计数的 Bug（仅面向 OpenWrt 上游提交，`br-offload` 本身已改用 `lastused` 免疫）。
- **快速过滤泛洪**：内核开启 `CONFIG_NET_TC_SKB_EXT=y` 后可用 `l2_miss` 提前排除未知单播泛洪。未开启时仍有双端 FDB 复验。

## 性能验收与边界

验收硬件转发时，在相同负载下对比加载前后，按接收端实际收到的 GiB 折算整机 cycles 和 instructions（AX6S 实测结果见 [investigated.md](investigated.md#35-br-offload-ax6s-实机验收数据)）。持续打流时在路由器上执行：

```sh
perf stat -a -e cycles,instructions -- sleep 30
cat /sys/kernel/debug/ppe0/bind
```

在 MTK 上确认目标五元组为 `BND`，出口、VLAN 和 WDMA 信息正确，软件接口计数不再随业务量快速增长。接收端同时检查吞吐、丢包和 TTL；仅有 `in_hw` 不算通过。

模块不另建 FDB，也不提供软件快路径。AX6S 的 WED v1 只能加速 LAN → WLAN，反向仍走 Bridge。MTK/Airoha PPE 硬件五元组表不隔离入口端口、MAC 或 VID；遇到跨 VLAN/单臂路由同五元组回流时，模块通过精确比对二层路径（入/出端口、`out_vid` 与源/目的 MAC）自动检测冲突并撤销退回原生网桥，无法对该类冲突流同时硬件加速两跳；Airoha 原版驱动的 IPv6 五元组以太网出口会将源 MAC 写为路由器接口 MAC（不保留桥接原源 MAC）。详见 [investigated.md](investigated.md)。
