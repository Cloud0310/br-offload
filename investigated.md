# br-offload 已验证技术结论

本文汇总已通过实机实验、内核源码和上游资料核实的事实与设计边界，供后续设计与开发直接引用，避免重复排查。**不把历史原型或实验性实现视为既定架构。**

## 1. 目标设备与运行环境

### Redmi AX6S

| 项目 | 已核实配置 |
|---|---|
| SoC | MediaTek MT7622，Netsys v1（`version=1`，`offload_version=2`） |
| 交换机 | MT7531，DSA，共用 `eth0`（GMAC0） |
| 物理端口 | `wan` = port 1，`lan1` = 2，`lan2` = 3，`lan3` = 4 |
| 无线 | MT7915（`mt7915e`），5 GHz `wl1-ap0`，`wed_enable=Y`，`wed0` 活跃 |
| 系统基线 | OpenWrt 25.12-SNAPSHOT，Linux 6.12.122（`perf` + ARM PMUv3 可用） |
| 网桥 | `br-lan`，`vlan_filtering=1`，`ageing_time=300s`，`stp_state=0`，`mcast_snooping=0` |
| 无线桥端口 | `wl1-ap0 hairpin on`（OpenWrt 默认行为） |
| 包分发 | `packet_steering=1`（RPS） |
| 路由卸载 | `fw4` 的 `table inet fw4 / flowtable ft` 已启用硬件卸载 |

### VLAN 与实际业务拓扑

| VID | 成员 | 三层接口 |
|---|---|---|
| 1 | `lan1`、`lan2`、`lan3`、`wl1-ap0`（均 PVID、untagged） | `br-lan.1`，`198.51.100.1/24` |
| 20 | `lan2` tagged | `br-lan.20`，`203.0.113.1/24` |

- 有线主机接在 `lan2`，**同一 MAC**（如 `02:00:00:00:00:02`）同时存在于 VLAN 1（`198.51.100.2`）和 VLAN 20（`203.0.113.2`）。
- 无线主机（`198.51.100.10`）访问有线主机的 VLAN 1 地址属于**桥接**；访问其 VLAN 20 地址属于**路由**。
- `fw4` 的 `ft` 绑定 `lan1`、`lan2`、`lan3`、`pppoe-wan`、`wan`、`wl1-ap0`，实机 PPE 同时承载 PPPoE、VLAN 20 和 WED 路由流。

**直接架构约束：**
- 区分**入口原始标签、Bridge 有效 VID、出口最终标签**，三者不一定相同。
- 不能因端口开了 `BR_HAIRPIN_MODE` 就排除整口（会误杀 `wl1-ap0`）；真正需排除的是同口转发 `in == out`。
- 开启 RPS（`packet_steering=1`）后 Ethernet RX 与 Bridge 处理可跨核，不能用 per-CPU 变量跨层关联报文。
- 桥接卸载必须与 `fw4` 路由卸载安全共存，绝不能误清或接管整个 PPE 表。

---

## 2. MT7622 PPE 与 WED 硬件真相

### 2.1 转发方向边界

| 路径 | 实际硬件能力 |
|---|---|
| LAN ↔ LAN（同 MT7531） | MT7531 + `switchdev` 已硬件线速交换，无需软件介入 |
| LAN → WLAN（`lan2 → wl1-ap0`） | PPE → WDMA → WED v1 TX → MT7915 TX，已实测硬件转发 |
| WLAN → LAN（`wl1-ap0 → lan2`） | **MT7622 WED v1 不支持 WED RX**（`mtk_wed_setup_tc()` 明确拒绝），始终经由软件 Bridge |
| WAN ↔ LAN/WLAN 路由 | 由现有 `fw4` flowtable 负责 |

### 2.2 FOE 表项布局（`pahole` 核实）

| 属性 | MT7622 实测值 |
|---|---|
| `version` / `offload_version` | `1` / `2`（注意勿把 `offload_version=2` 当成 Netsys v2） |
| 硬件 FOE 槽位大小（`soc->foe_entry_size`） | **80 字节** |
| `sizeof(struct mtk_foe_entry)` | **128 字节** |
| `sizeof(struct mtk_foe_mac_info)` | **32 字节**（IPv6 L2 从偏移 60 开始，直接整块写入 DMA 会越界踩坏下槽 12 字节） |
| 哈希桶结构（`hash_offset`） | `2`（每桶 2 槽） |
| TTL 控制位 | `MTK_FOE_IB1_BIND_TTL`（`BIT(24)`） |
| WED v1 无线信息存放位置 | PSE port 3；WINFO/device 位在 `ib2`；BSS/WCID/ring 复用 `l2->vlan2`（单 VLAN 标签可用 `vlan1`，双 VLAN 与 WED v1 冲突） |

### 2.3 硬件匹配语义（不是原生 MAC FDB）

- MediaTek 已在上游明确该硬件不支持纯 MAC 硬件流；上游 `MTK_FLOW_TYPE_L2` 只是**软件父模板**，实际写入硬件的仍是 IPv4/IPv6 五元组子流。
- TCP/UDP 硬件流按 **IP 五元组**匹配；源/目的 MAC、入口 DSA 端口、入口 VID 均不参与硬件哈希，**不得假设硬件提供额外的二层入口隔离**。
- `MTK_PPE_CPU_REASON_HIT_BIND_VLAN_VIOLATION`（`0x12`）与 VLAN 替换限制相关，不是入口 VID 校验机制。

### 2.4 Bridge 转发必须保持 TTL

- [Linux 主线 `mtk_foe_entry_prepare()`](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/drivers/net/ethernet/mediatek/mtk_ppe.c#L212-L257) 与 Airoha `airoha_ppe_foe_entry_prepare()` 对 IP 规则和 L2 模板都启用 TTL 递减，派生子流时继承该位。因此 [975 补丁（MTK）](patches/975-net-ethernet-mtk-ppe-preserve-l2-bridge-ttl.patch) 与 [977 补丁（Airoha）](patches/977-net-ethernet-airoha-ppe-preserve-l2-bridge-ttl.patch) 仅在 `BRIDGE` 模板分支清除本代 TTL 位（MediaTek 自家 `mtk_hnat/hnat_nf_hook.c:1979` 同样清零 `ttl` 位）。`br-offload` 下发的五元组规则不走 L2 模板分支，在未改驱动的内核上与 OpenWrt PR #24038 相同存在 TTL −1。
- **AX6S 实测清除 `MTK_FOE_IB1_BIND_TTL`（975 补丁，L2 桥接模板）**：
  - IPv4 UDP：PPE `BND` `ib1=60400114`（bit 24 = 0），发送 200 包 `TTL=37` + 10 包 `TTL=1`，接收端 **210/210 全部保持原值（200×37 + 10×1）**，0 丢包；
  - IPv6 UDP：PPE `BND` `ib1=6a400116`（bit 24 = 0），发送 200 包 `Hop Limit=37` + 10 包 `Hop Limit=1`，接收端 **210/210 全部保持原值（200×37 + 10×1）**，0 丢包；TC 硬件计数确认 347/420 包经 PPE + WED 硬件转发。

### 2.5 Keepalive `0x15`：已实测，但不采用

原版 `mtk_ppe_start()` 默认关闭 Keepalive。AX6S 实机探针结果：

| 测试项 | AX6S 实测结果 |
|---|---|
| `SCAN_MODE=2`（上游宏 `KEEPALIVE_AGE`） | 30 秒内 `0x15` 始终为 **0**（MT7622 不触发） |
| `SCAN_MODE=3`（AGE + KA 同时置位） | 可触发 `0x15`，无需开 `MCAST_TB_EN`；`KA_T=1` 单位约为秒 |
| `KA_CFG=3`（`DUP_OLD_HDR`） | 保留原始 MAC、DSA 端口和 VLAN（含 `lan2` VID 20、`wan` PPPoE），但**全局生效，会对 `fw4` 路由流同步产生 `0x15`** |
| 间歇流（包间隔 ≥ KA 秒） | 可触发 `0x15`，测试终止式学习 5/5 成功，无重发 |
| **持续满速无间断长流** | `timestamp` 持续刷新，**硬件扫描器永不自动置 `ib1.ka=1`，永不触发 `0x15`** |

**结论**：最需要保活的持续长流恰好无法靠硬件 Keepalive 扫描器自然触发，且 `KA_CFG=3` 会污染 `fw4` 并强耦合侵入式底包。**不建设 Keepalive `0x15` 管线**；活跃长流直接交给原生 300s Bridge FDB 自然老化（每 300s 仅回流 30 包 ≈ 0.0001%，大多数主机因 ARP/心跳等普通包根本不会老化），同时用 `FLOW_CLS_STATS` 按空闲超时（`idle_sec=30`）仅回收已停流的死条目（如短 UDP 流），绝不无故强拆活跃长流。

### 2.6 WED 引用接口陷阱

- `mtk_wed_flow_add()` 管理 WED 实例的全局启用引用（仅 `num_flows: 0 → 1` 时睡眠），不是逐流硬件资源。
- 目标构建 `mt76-2026.03.19/wed.c:81-90` 中 `mt76_wed_offload_enable()` 使用 `return !wait_event_timeout(...)`，**超时返回正数 `+1` 而非负数**——调用方必须以 `ret == 0` 判成功，不可仅判 `ret < 0`。

---

## 3. 性能基线与验收铁律

### 3.1 PPE 硬件卸载收益（AX6S，有线主机 → 无线主机，`lan2 → wl1-ap0` TCP 下行）

| 负载 | 原版 `bridger`（实际未绑定 PPE） | `bridger-ng`（已绑定 PPE） | CPU-s/GiB 变化 |
|---|---:|---:|---:|
| 500 Mbps 等速 | 13.94 CPU-s/GiB | 5.09 CPU-s/GiB | **−63.5%** |
| 不限速安静复测 | 10.52 CPU-s/GiB（844.73 Mbps，最忙核 77.1%） | 2.05 CPU-s/GiB（863.82 Mbps，最忙核 15.0%） | **−80.5%** |

### 3.2 纯软件桥接快速路径不值得维护（24 组受控 A/B 实测）

排除双向 PPE 卸载，直接比较原生 Linux Bridge 与高度优化的 `bridger-ng r6` eBPF 直发（16-bucket per-CPU L1 缓存 + 48B 紧凑决策结构，3 次中位数）：

| 指标 | 原生 Linux Bridge | 优化后 eBPF | 变化 |
|---|---:|---:|---:|
| Wi-Fi 上传满速（`wl1-ap0 → lan2`） | 848.59 Mbps | 841.65 Mbps | −0.82% |
| Wi-Fi 下载满速（`lan2 → wl1-ap0`） | 828.65 Mbps | 828.00 Mbps | −0.08% |
| 500M 上传 CPU-s/GiB | 16.17 | 15.92 | −1.51% |
| 500M 下载 CPU-s/GiB | 13.33 | 13.04 | −2.17% |

**结论**：原生 Linux Bridge 在 AX6S 上并非瓶颈，独立软件桥接快路径收益仅 1.5–2% 且无吞吐提升，**不值得维护**；全部收益 100% 来自让硬件 PPE 真正转发。

### 3.3 家庭路由真实流量稀疏度

15 分钟实网观测：动态 FDB **6 条**，不同单向键 **15 条**，候选峰值 **10 条**，正式活跃加速流峰值仅 **3 条**。数据结构与撤销策略应匹配这一稀疏量级。

### 3.4 验收硬标准

- **TC Flower 报 `in_hw` 不是实际硬件转发的证明**（原版 `bridger` 曾报 `in_hw` 但 PPE 始终 `UNB`）。
- 验收必须同时核实：
  1. `/sys/kernel/debug/ppe0/bind` 目标五元组为 `BND` 且出口/VLAN/WDMA 正确；
  2. 持续打流期间软件接口计数停止随业务量暴涨；
  3. 接收端吞吐、丢包与报文语义（如 TTL）正确；
  4. 用 `perf stat -a -e cycles,instructions` 测整机计数并按**实际接收 GiB** 归一化。

### 3.5 `br-offload` AX6S 实机验收数据

测试拓扑：有线主机（`lan2`）→ AX6S（`br-lan` VLAN 1，`vlan_filtering=1`，`ondemand` 调频 600 MHz–1.35 GHz）→ 无线主机（`wl1-ap0`），单流 `iperf3 -R`，取稳态 12 秒以 `perf stat -a -e cycles,instructions` 按接收端实际 GiB 归一化；另补跑 20s `-O 3` 核实稳态零重传：

| 场景（`lan2 → wl1-ap0`） | 稳态吞吐 | 整机 `cycles/GiB` | 整机 `inst/GiB` | 12s 软件 `lan2 RX` | PPE 状态与稳态重传（`-O 3`） |
|---|---:|---:|---:|---|---|
| **IPv4 原生 Bridge（卸载关闭）** | 871.59 Mbps | 13.14 G | 6.73 G | 906,972 包（1,373.8 MB） | 无 |
| **IPv4 `br_offload` 开启** | 866.75 Mbps（`-O 3` 870.16 Mbps） | **1.23 G（−90.6%，10.7×）** | **0.61 G（−91.0%，11.1×）** | **254 包（32.9 KB，−99.998%）** | `BND IPv4 5T`（WED `ib2=007e0460`），**0 重传** |
| **IPv6 `br_offload` 开启** | 858.67 Mbps（`-O 3` 855.86 Mbps） | **1.37 G（−89.6%，9.6×）** | **0.66 G（−90.2%，10.2×）** | **475 包（56.4 KB，−99.996%）** | `BND IPv6 5T`（WED `ib2=007e0460`），**0 重传** |

- **调频口径说明**：AX6S 开启 `ondemand` 调频，硬件接管后 CPU 频率由 1.35 GHz 降至 600 MHz（`1.23 Gcycles/GiB ÷ 0.60 GHz = 2.05 CPU-s/GiB`，与 §3.1 硬件路径一致），`perf cycles` 相比 `/proc/stat` 忙时更准确反映真实硬件算力降幅（−90.6%）。
- **内存占用**：相比 `bridger-ng`（守护进程 VmRSS ~1.9 MiB + BPF memlock 172 KiB + 多个 `kmod-sched-*`），`br-offload` 仅单个 25.3 KB 模块（`lsmod` 28 KiB，静态 `.bss = 8,184B`），零用户态进程与上下文切换。

### 3.6 极简缓存架构（单写者 RCU + 有损准入器）

- **核心取舍**：面向家庭路由稀疏负载（§3.3 峰值仅 3 条活跃流），流表仅存储真正已安装到硬件的 `installed` 流（128 桶 RCU 哈希表 + RCU 链表），由 `state_mutex` 单写者维护、发布后不可变；不维护流表写锁、多状态机、`GFP_ATOMIC` 流分配或反向索引，改用 256 槽静态有损准入/退避表（`SKETCH_SIZE=256`，`ADMIT_THROTTLE=HZ/4`，`REJECT_TIMEOUT=15*HZ`）+ 32 槽 `admit_ring` + `config_gen` 代际失效，并以 `sw_last_seen` / `hw_last_seen` 双时间戳消除热路径与硬件统计写冲突。
- **并发与读侧保障**：`nf_hook()` 与 `atomic_notifier_call_chain()`（`kernel/notifier.c:230`）均在 RCU 读临界区内调用 `observe()` 与 `fdb_notify()`；两函数对流表均 0 写锁。准入窗口内通过 `admitting` + `fdb_gen`（配 `smp_mb()`）覆盖并发 FDB 迁移，RTNL 侧复核 `br_vlan_get_info()` 确保出口标签与已提交配置一致。硬件撤销仍同步执行，仅内存通过 `kfree_rcu()` 延后释放。
- **同五元组精确二层路径冲突检测（单臂/跨 VLAN 回流防环路）**：`struct admit_slot`（40B，由 `admit_lock` 保护，与 `admit_ring` 共锁）直接保存完整二层路径（`in_ifindex`、`out_ifindex`、`out_vid` 与源/目的 MAC），通过 `same_l2_path()` 精确比对（无哈希碰撞、无位拼装）。准入计数期（`hits > 0`）撞见不同路径直接退避；已安装流撞见不同路径则无锁置位 `revoked` 撤流并退避（正常 MAC 迁移后 `hits == 0` 不误触发 15s 退避）。已安装流命中与 `fdb_notify()` 仍全程无锁 RCU。
- **编译与布局核实（MT7622 6.12.112 & 6.12.122）**：`br_offload.o` 的 `.text = 12,031B`、`.bss = 14,328B`；`struct br_flow` 为 **168 字节**（`node..v4addrs` 位于前 44 字节单 64B 缓存行，L2 字段 + `list` 位于第二缓存行）；`struct br_offload_port` 为 **104 字节**（热字段 0–59B 落单 64B 缓存行）。`observe()` 在不支持入端口上为 25 指令零栈帧/零金丝雀叶函数；`observe_eligible()` 在已安装命中路径零锁、零 `memset`、零查表 `memcmp`、零 `br_vlan_enabled()`；`fdb_notify()` 零自旋锁、零分配。

---

## 4. 官方 OpenWrt 25.12 内核事实与上游边界

核查基线：官方 OpenWrt 25.12.6 MT7622 SDK（Linux 6.12.112）与 OpenWrt 25.12-SNAPSHOT（Linux 6.12.122）。

### 4.1 官方内核已有的可用接口（无需改内核即可调用）

| 机制 / 符号 | 状态与关键特性 |
|---|---|
| `CONFIG_NETFILTER_FAMILY_BRIDGE=y` | **官方内核内置**（不依赖 `kmod-nft-bridge` / `ebtables` / `br_netfilter`） |
| `NF_BR_FORWARD` | 同时可见真实入端口 `state->in`、出端口 `state->out`、已排除本机流量（`NF_BR_POST_ROUTING` 时 `state->in == NULL`）；出口 VLAN 已处理；未知单播泛洪也会经过此处 |
| `CONFIG_NET_TC_SKB_EXT` | 官方 25.12.6 SDK 默认关闭（关闭时 `br_tc_skb_miss_set` 为空操作）；开启后可在 `NF_BR_FORWARD` 区分 `l2_miss` |
| `br_fdb_find_port()` | GPL 导出，要求持有 RTNL（可在 workqueue 复验已知单播） |
| `register_switchdev_notifier()` / `_blocking_notifier()` | 覆盖常规 FDB 学习/迁移（旧口 DEL → 新口 ADD）/老化 DEL、VLAN 与端口属性变化；判断失效时应按 `(br, mac, vid)` 核对而非假定每次替换都有 DEL |
| `register_netdevice_notifier()` | 覆盖设备删除、链路/载波、上下层拓扑变化 |
| `ndo_setup_tc(TC_SETUP_FT)` | DSA 用户口（`lan2`）转发至 `eth0`；MTK `mtk_eth_setup_tc_block()` 按 `flow_block` 查找，**支持独立 `flow_block` 与 `fw4` 并存**，无需用户态 `tc` / `cls_flower` / eBPF |
| `KPROBES` / `FTRACE` / `KALLSYMS` | 官方 25.12.6 SDK 均关闭，不可依赖 |

### 4.2 零内核补丁路径（路线 X）已核实工程细节

- **`bridge_vid` 恢复（`NF_BR_FORWARD`）**：`br_handle_vlan()` 会在该 hook 之前清掉 untagged 出口包的 `skb->vlan_all`，不能回退查入向 PVID（tagged-in → untagged-out 时会算错）。关闭 VLAN 过滤时有效 VID 为 0；开启时优先使用出口标签，否则使用该出口唯一的 `BRIDGE_VLAN_INFO_UNTAGGED` VID。无标签且无法唯一确定 VID 时不加速。
- **按桥回放 VLAN**：6.12.112、6.12.122 的 `Module.symvers` 均有 GPL 导出的 `switchdev_bridge_port_replay()`。6.12.122 的 `net/bridge/br_switchdev.c` 中，`nbp_switchdev_sync_objs()` 通过私有 blocking 回调回放 master 和全部成员的实际 VLAN，传空 atomic 回调跳过 FDB；开启组播侦听时仍可能遍历 MDB。每座有变更的桥只需选一个成员调用一次（未开启 `br_vlan_enabled()` 时跳过回放直接清 dirty），回放报错时丢弃部分结果，退回按端口 `br_vlan_get_info()` 枚举。`vlan_notify()` 区分组播/老化属性（忽略）、非 VLAN 转发属性（仅撤流不标脏）与 VLAN 属性/对象（标脏并刷新）。§1 的四端口配置正常刷新时不再做 4 × 4,094 次 VID 探测。
- **刷新时序**：`net/bridge/br_if.c` 的 `netdev_master_upper_dev_link()` 早于端口加入桥的 `port_list` 和 VLAN 初始化。新端口和 VLAN 变更清除 `PORT_VLAN_VALID` 并递增 `config_gen`，待持有 RTNL 的准入线程按需回放并复核 `br_vlan_get_info()` 与出口标签一致性。
- **`CONFIG_NET_TC_SKB_EXT=y`**：开启后还必须在模块加载时调 `tc_skb_ext_tc_enable()`（卸载时 `disable()`）才能激活 `br_tc_skb_miss_set()`；`ext->l2_miss` 仅作快速拒绝未知单播泛洪的过滤条件，仍保留 RTNL worker 下的 `br_fdb_find_port()` 双端点复验以兼顾未开启该选项的官方内核。
- **Mode 1（L4 五元组重定向）精确编码（MTK 与 Airoha 通用）**：
  - 绑定一次：对入端口（`lan2`）调 `ndo_setup_tc(TC_SETUP_FT, FLOW_BLOCK_BIND)`，DSA 自动转 `eth0`（两者默认均开 `NETIF_F_HW_TC`）。
  - 匹配键：`META` + `CONTROL` + `BASIC` + `IPV4_ADDRS/IPV6_ADDRS` + `PORTS` + 精确 `FLOW_DISSECTOR_KEY_ETH_ADDRS`。
  - 原样 MAC mangle：把 `dst[6] + src[6]` 拼为 12 字节，发 **3 条 `mask=0` 的 32 位写入**（offset 0/4/8，不 `htonl()`），已证实 **MTK 与 Airoha（`048-13-v6.15-net-airoha`）解析器完全一致**，零内核补丁即可在官方 OpenWrt 25.12 上卸载（代价是五元组规则由原版驱动按路由默认处理，TTL −1，与 PR #24038 一致）。
  - VLAN 动作：仅出口带标时加 1 条 `FLOW_ACTION_VLAN_PUSH(ETH_P_8021Q, vid)`；不带标不加任何 VLAN 动作。
  - 生命周期：`FLOW_CLS_REPLACE` 写入 `foe_flow[]` 等硬件 30 pps `0x0f` 自动 `BIND`；`FLOW_CLS_DESTROY` 同步清槽 + 刷 cache + 释放 WED 计数（但卸载/离线时必须先 `DESTROY` 再解绑 `flow_block`）。
- **975 / 977 上游二层模板 TTL 补丁（修法 C）**：MTK（`mtk_ppe.c`，2 行）与 Airoha（`airoha_ppe.c`，1 行）在 `MTK_PPE_PKT_TYPE_BRIDGE` / `PPE_PKT_TYPE_BRIDGE` 初始化时清掉 `BIND_TTL`，仅用于上游原生 L2 桥接 Bug 修复（舍弃五元组启发式补丁，保持上游可合入性）。
- **Airoha IPv6 出口至以太网源 MAC 限制（源码核实）**：上游 `airoha_ppe.c:416,458` 对 `PPE_PKT_TYPE_IPV6_ROUTE_5T` 的以太网/DSA 出口填入 `smac_id = port->id`（路由器接口 MAC），而非 `0xf`（保留原始源 MAC；仅 L2 子流路径显式设为 `0xf`）。因此零补丁五元组卸载在 Airoha 上对发往以太网口的 IPv6 桥接流不会保留原始源 MAC。
- **硬件空闲检测必须以 `stats.lastused` 为准（不依赖 `stats.pkts`）**：不仅 Airoha Wi-Fi 与 MT7621 的 `stats.pkts` 恒为 0，实机还证实 OpenWrt 6.12 的 `736-04` 补丁在 L4 硬件条目老化后（`STATE != BIND`）未清 `entry->hash` 且每次 `FLOW_CLS_STATS` 重复累加旧 `acct->packets`，若以 `stats.pkts > 0` 续期会导致已停流条目永不回收。改为仅用 `stats.lastused`（同 `nf_flow_table`）后，AX6S 实机验证 18s 活跃流在 `idle_sec=10` 下持续存活且停流后准确回收。
- **GRO**：绝不全局关闭 GRO（本机业务、`wl1-ap0 → lan2` 软转发和 RPS 均依赖 GRO）；原生 `TC_SETUP_FT` 路线完全兼容 GRO 无需改动。

### 4.3 上游驱动已知差异（不为上游 Bug 买单）

- 官方 25.12.6（6.12.112）的 `mtk_ppe.c` 缺少 25.12-SNAPSHOT（6.12.122）已包含的 `736-03` 同桶追踪修复（`entry->hash == hash`）和 `736-06` 过期 L2 子流回收修复。
- **MT7531 DSA CPU 口标签堆叠（源码核实）**：`drivers/net/dsa/mt7530.c:1740–1748` 在开启 VLAN 过滤时对 CPU 口配置 `MT7530_VLAN_EGRESS_STACK`（在 DSA special tag 后插入 802.1Q 标签），使 L2 模板依赖交换机芯片对 CPU 口的实际打标行为；L4 五元组路线完全不受此影响。
- **Airoha L2 子流所有权缺陷（源码核实）**：OpenWrt 6.12 补丁 `068-01`/`068-02`/`073-02` 中，Airoha L2 键仅含 `(dst_mac, src_mac)` 不含 VLAN，且派生的 `FLOW_TYPE_L2_SUBFLOW` 未加入 `ppe->foe_flow[]` 也未保存硬件五元组；槽位老化被 `fw4` 路由流复用后，销毁旧 L2 父项可能误杀无关路由流。L4 五元组路线不走 L2 子流路径，规避了该问题。
- **原则**：不为上游驱动缺陷编写绕过代码或兼容层，由上游补丁解决。

### 4.4 OpenWrt PR #24038 调研结论

- PR #24038（Eric Woudstra 桥接 fastpath + `firewall4`，+2,744 行，Linux 6.18）通过 `nf_conntrack_bridge` + `table bridge fw4` 复用 `nf_flow_table`，兼顾软件 fastpath 与多厂商硬件。
- **不采用原因**：给全桥流量增加 Conntrack 开销、强耦合 `firewall4` 与 hotplug，且同样未解决源 MAC FDB 老化；其 W1700K 实测报告（#5790185621）证实了外置单臂路由器跨 VLAN 同五元组回灌会导致 PPE 五元组环路。

---

## 5. 已排除的死路与明确边界

### 不再采用的机制
- 用户态守护进程 / Netlink FDB 镜像 / sysfs 探测 PVID
- eBPF redirect 软件桥接快速路径（已实测收益不足 2%）
- TC Flower L2 父模板表（引入父子生命周期、子流复活与入向 PVID 反推）
- 凭硬件流量计数调 `NTF_USE` 伪造刷新 FDB（会拉回已迁移 MAC）
- MT7622 Keepalive `0x15` 副本学习链路（持续长流不触发且污染 `fw4`）
- `nf_conntrack_bridge` + `firewall4` 耦合路线
- 上游内核/驱动 Bug 的私有兼容层

### 明确不专门堆砌防御的场景
- STP、MST、逐 VLAN 特殊转发状态
- MAB、locked ports、特殊人工动态 FDB、外部硬件学习机制
- 无线 WCID 释放与复用的微竞态
- 外置单臂路由 / 重叠地址空间跨 VLAN 同五元组回流
