# Mesh V2 内核融合设计与审计

## 基线

对照内核修订 `f1303b38` 与配套的 FlClash `95f9d90f`，本设计以自托管签名目录为控制面。

## 改动前的真实依赖

```mermaid
flowchart TD
  F[Flutter HubSync / request] -->|hubRoute| M[本机 mixed-port]
  K[裸核 startHubProfile] -->|同步 Pull| D[dialer.DialContext]
  M --> T[tunnel.resolveMetadata]
  H[Hub 公网控制 API] -->|profile / watch| F
  H --> K
  F --> P[storeHubVersion / applyProfile]
  K --> P
  P --> R[ParseRawConfig / expandMesh]
  R --> G[普通代理表与 DOMAIN 规则]
  R --> L[通用 VLESS mesh-in]
  L --> T
  T -->|仅 Rule 保证命中生成规则| G
  G --> A[TailnetPeer]
  A -->|缓存未命中| Q[PeerDirectory.lookup]
  Q -->|directory-via-proxy| M
  Q --> D
  D -->|普通解析器或接口策略| T
  D --> H
  A -->|复制 proxy 再 ParseProxy| D
  A -->|VLESS| L
  A -->|本机失败回退原地址| D
```

- 已在基线修复。`hubprofile.commitProfile` 在回调成功后更新内存 ETag，旧版本先更新的说法已过时。`tailnet_peer.go` 每次构造内部实例，`ForgetEndpoint` 已比较时间、地址、端口、UUID 和 encryption。TCP、UDP 建连均有 `peerServiceMetadata`，已有本机 ICMP 分支。`core/hub_profile_store.go` 已隔离可见 YAML 与目录资料。设备密钥、审批、地址缓存、网络变化触发、物理接口探测已有实现。
- 已确认。`hubprofile.applyYAML` 在回调成功后才 rename，最后一步失败可分裂磁盘与运行态。`Start` 先等网络。`executor.ApplyConfig` 每次换掉会话。`config/mesh.go` 依赖生成规则，空名单无旧名称防护。`tunnel/tunnel.go` 的 SpecialProxy、模式、hosts 和嗅探可先取得所有权。`dns/middleware.go` 跳过 Fake-IP 时可进入上游。`adapter/tailnet_peer.go` 复制任意代理字段，回环失败还原始直拨。`tunnel/connection.go` 后续 UDP 包能再解析地址。`listener.PatchInboundListeners` 在绑定失败前已关旧监听，且错误只记日志。
- 已确认。选择本机 mixed-port 和带规则的 DNS 都有通向原解析链的边，触发依赖具体策略。`peer_directory_defaultroute.go` 上报所用的网卡不等于数据拨号所用网卡。Hub `profiles.render` 未把完整公钥纳入已发布名单，`_report` 的地址变化不能触发名单推送。`mesh_endpoint._serve_peer` 未校验请求中的 UUID，`__main__._build_mesh` 可以因 ALLOW_PRIVATE_ADDR 放开任意目标。旧客户端发送接收者 UUID，名单里的公开 UUID 不能证明来访设备身份。
- 待实机验证。真实 Android 回收、锁屏、双栈切换，Windows 登录前接口与服务时序，光猫容器权限和现网路由。这些是风险，不能从静态依赖推断发生过故障。

## Concord 对照

只读参考 [concord-net/concord b7828ab3](https://github.com/concord-net/concord/tree/b7828ab388e230a3cb85219d937a35a52be93cb7/crates)，与调查日 main 一致。

|参考源码|行为与本项目取舍|
|---|---|
|[common/src/mesh.rs](https://github.com/concord-net/concord/blob/b7828ab388e230a3cb85219d937a35a52be93cb7/crates/common/src/mesh.rs#L95-L177) 的 MeshClaims、resolve_name_claim 和 [dns/src/mesh.rs](https://github.com/concord-net/concord/blob/b7828ab388e230a3cb85219d937a35a52be93cb7/crates/dns/src/mesh.rs#L20-L81)|Yes、No、Guarded、Unsettled 统一归属，超时和撤回不转公共 DNS。本项目保留精确名称、既有 Fake-IP 池与旧名保护，未就绪立即失败。公共端点 IP 可能共用 NAT、Hub 或 CDN，不能当作虚拟目的地址。|
|[config/src/mesh.rs](https://github.com/concord-net/concord/blob/b7828ab388e230a3cb85219d937a35a52be93cb7/crates/config/src/mesh.rs#L32-L96)、[engine/src/apply.rs](https://github.com/concord-net/concord/blob/b7828ab388e230a3cb85219d937a35a52be93cb7/crates/engine/src/apply.rs#L480-L634)、[apply/env.rs](https://github.com/concord-net/concord/blob/b7828ab388e230a3cb85219d937a35a52be93cb7/crates/engine/src/apply/env.rs#L27-L131)、[common/src/outbound.rs](https://github.com/concord-net/concord/blob/b7828ab388e230a3cb85219d937a35a52be93cb7/crates/common/src/outbound.rs#L524-L548)|预检自引用，内外两种拨号环境与禁用节点向下传递。这里数据面仅能拿到 IP 和端口，控制面只能走独立直连或显式的非本地 HTTP(S) CONNECT，均没有代理组解析能力。|
|[mesh/src/service_stage.rs](https://github.com/concord-net/concord/blob/b7828ab388e230a3cb85219d937a35a52be93cb7/crates/mesh/src/service_stage.rs#L120-L166)、[service_active.rs](https://github.com/concord-net/concord/blob/b7828ab388e230a3cb85219d937a35a52be93cb7/crates/mesh/src/service_active.rs)、[slot_names.rs](https://github.com/concord-net/concord/blob/b7828ab388e230a3cb85219d937a35a52be93cb7/crates/mesh/src/slot_names.rs#L25-L61)、[remembered.rs](https://github.com/concord-net/concord/blob/b7828ab388e230a3cb85219d937a35a52be93cb7/crates/mesh/src/remembered.rs)|候选令牌、作用域视图、撤回与持久记忆。Go 复用现有 MeshSession，准备阶段不启动上报和监听，提交时串行替换，既有连接按身份差集撤销。|
|[engine/src/engine/mesh_tests.rs](https://github.com/concord-net/concord/blob/b7828ab388e230a3cb85219d937a35a52be93cb7/crates/engine/src/engine/mesh_tests.rs#L149-L268) 的 `a_connection_the_network_makes_for_itself_stays_out_of_the_network` 和 `a_connection_the_network_makes_for_itself_is_refused_the_networks_policy`|自建 TCP、UDP、嵌套跳和动态组均不能进入网络自身。测试应观察目标和诱饵端口收到的实际流量。|
|[同文件的热更新测试](https://github.com/concord-net/concord/blob/b7828ab388e230a3cb85219d937a35a52be93cb7/crates/engine/src/engine/mesh_tests.rs#L504-L639) `live_reload_keeps_old_runtime_claims_intact_and_stages_new_profile_claims` 和 `failed_mesh_same_config_reload_settles_without_hanging`|旧视图不能借用新身份，候选不提前接管，失败不悬挂且普通 DNS 可用。这里用显式拒绝、版本比较和旧状态保留实现，不引入另一套组网协议。|

## 目标依赖与启动顺序

```mermaid
flowchart LR
  App[应用] --> Claims[只读名称与授权快照]
  DNS[DNS / Fake-IP 反查] --> Claims
  Claims -->|NotMine| Rules[普通代理策略]
  Claims -->|Guarded 或 Unsettled| Err[明确拒绝]
  Claims -->|Claimed| Peer[PeerStore]
  Peer -->|自身| Local[固定回环服务]
  Peer -->|对端| V[VLESS 直达对端]
  V --> U[绑定物理接口或 VPN Protect]
  U --> I[远端专用认证入口]
  I --> Local
  Client[HubClient] --> Control[独立控制面拨号]
  Control --> API[Hub 公网 API]
  API -->|已审批名单与版本| Stage[候选配置]
  Stage -->|校验和提交| Claims
```

```mermaid
sequenceDiagram
  participant P as 平台
  participant K as 内核
  participant M as MeshSession
  participant H as Hub 控制面
  P->>K: 初始化目录、网络接口或 Protect
  K->>K: 读取本机密钥及最后有效配置
  K->>M: 暂存名称、授权、端点和监听参数
  M->>M: 校验并绑定，发布快照
  K->>P: 启用普通代理与 TUN
  par 独立同步
    M->>H: 注册、上报、拉取与订阅
    H-->>M: 审批、版本或拒绝
  and 已有业务
    P->>M: 仅使用有效授权及端点直拨
  end
  M->>M: 串行提交、差量撤销、关闭淘汰资源
```

首次安装无名单时只可注册，待审批不给业务权限。离线使用最后有效授权和仍有效的地址，过期名称继续保护。显式拒绝优先于缓存。普通代理可单独工作。成员更新不能重启 TUN 或全量重载。保留签名 HTTP 与 WebSocket 路由、单 VPN 和 VLESS 加密。访问私有面板是到该设备本地 HTTP 服务的终点，不允许任何再转发。身份长期不变，授权另设期限。

## 实施后的所有权

|职责|代码落点|生效边界|
|---|---|---|
|配置编译|`config.PrepareMesh`、`MeshBlocked`、`ProfileWithoutMesh`|解析只读本地身份和配置。顶层 Mesh 不再插入普通代理、入站或规则。校验重复 ID、域名、公钥、设备端口、控制域名冲突和不支持的链式字段。普通代理组引用 `tailnet-peer` 不再被接受。|
|运行管理|`adapter.MeshSession.Commit`、`hub/executor.ApplyStaged`、`ApplyMesh`|候选在发布前完成校验、可用端口预绑定与持久化。新监听器没有生效视图时拒绝连接。相同身份的上报器和同地址、端口、密钥的监听器复用。失败时关闭候选，保留旧视图。单独更新成员时不走 updateProxies、updateDNS、TUN 或控制器重建。|
|名称及成员|`component/meshclaims.View`、`mesh.PeerAnswer`、`adapter/outbound.PeerDirectory`|一次发布精确名称、设备 ID、授权期限、端点、传输公钥及入站凭据。`mesh-names.json` 只记保护名称，不含访问授权。被删除和改名的旧名继续拒绝，避免 DNS 泄漏。长期未用的名称不会自动恢复成公网名称。|
|路由和 DNS|`dns.newHandler`、`dns.Resolver.ExchangeContext`、`component/resolver`、`tunnel.meshRoute`、`listener/sing_tun`|DNS 先检查全部问题，再处理 hosts、Fake-IP 排除和上游。复用已配置池，A/AAAA 缺池时该地址族返回空答案，其他类型不转发。未授权或撤回返回 SERVFAIL。Fake-IP 反查和输入域名先于嗅探、规则与模式。已归属的地址不能再交给 SpecialProxy 或内部连接。|
|业务连接|`adapter.TailnetPeer`、`pinnedDialer`、`adapter/mesh_inbound.go`|固定端点、方向性 VLESS UUID 和原生加密参数直接构造 VLESS。仅允许 TCP 物理拨号，UDP 使用标准 VLESS 固定目标帧。无重定向、无 XUDP 多目标、无普通代理解析。UDP NAT 键区分域名、设备、地址、对端端口及服务端口。|
|本机终点|`meshInbound.serve`、`serveMeshUDP`、`peer-directory/selfhost/app/mesh_endpoint.py`|独立 VLESS 解密和认证后仅接收回环 IP，限定单一 TCP/UDP 目标。拒绝域名、任意 IP、Mux 和内核代理、控制器、隧道等已知监听端口。运行时更新普通监听和控制端口时同步保留新端口并中止指向该端口的本地分发。自身访问失败不重试原域名。Hub 的管理入口只能连接进程实际监听的本机面板端口，ALLOW_PRIVATE_ADDR 不更改这一点。|
|物理网络|`component/dialer/underlay.go`、`physical_windows.go`、`core/protect.go`、`NetworkObserver.kt`|物理端点使用数字 IP。Windows 检查适配器类型和描述，Linux 依赖接口绑定、路由标记及权限。Android 复用原 VPN，Protect 不可用或失败时拒绝 Mesh socket。链路地址变化也刷新 DNS 和目录，突发事件保留末次更新，旧网络查找不能回填新缓存。|
|控制面|`component/hubprofile`、`adapter/hub_control.go`、`lib/providers/hub_sync.dart`|应用的 Hub HTTP/WebSocket 不再指定本地 mixed-port。捕获到的公网控制 TCP 域名和端口走独立直连。Go 通过独立解析和绑定拨号，可配置明确的非本机 HTTP(S) 代理。禁止本机代理 URL、已归属主机、嵌套组和自动重定向。解析物理 DNS 服务器不可用时使用内核已有的默认引导 DNS 列表。|
|事务|`component/hubprofile/transaction.go`、`core/hub_profile_store.go`|裸核先读配置与 .version，校验源、摘要和版本，再异步连接。候选提交钩子保留 .pending 恢复日志。失败恢复 YAML 及版本，成功后提交内存版本。同一内容的更新不必重装内核。Flutter 继续将 YAML 和私有目录分开保存，用已有配置摘要绑定。|
|撤销|`meshclaims.Track`、`TrackRemote`、`Withdraw`、`MeshEndpoint.revalidate`|按授权主体、设备、UUID 和传输公钥检查存量连接。仅端口、地址或名称变化保留已有 TCP，后续新拨号读取新视图。撤销、换钥或授权到期关闭相关连接。明确的 HTTP 拒绝与网络失败分开处理。|

### 运行状态与边界

- `/mesh/status` 在已有状态上增加 `authorization` 和 `authorizationUntil`。控制通道错误、最近上报和对端拨号错误分别观察。常见状态有 pending、approved、revoked、expired。初次注册前没有运行目录时可显示 disabled。
- 域名归属只覆盖内核接收的 DNS、带主机名的代理流量和可还原的 Fake-IP。未被系统送进内核的独立 DNS、浏览器自带解析或纯公网 IP 不能从名称表反推设备。不要将整段私网或任意公网地址归入 Mesh。
- 控制面失联不会清除记忆。已授权且地址仍有效时允许直接尝试。缓存地址失效、未授权、保护失败或对端连接失败均不尝试代理或 Hub。ICMP 保留本机回显和对端同地址族的直接诊断路径，失败不由其他设备代答。ICMP 不是 VLESS 内的新增 IP 隧道。
- 终点只开放本机服务，内核会拒绝自身已知的代理端口。管理员仍需限制机器上独立运行的转发服务和敏感回环服务。对端本机程序的后续行为无法通过 VLESS 端口推断。
- 跨进程崩溃恢复使用文件同步、临时文件替换和恢复日志。实际断电、文件系统损坏和控制器之外的普通代理子系统异步启动失败，不能由这次事务测试证明具备整机回滚能力。

## 协议、升级和回滚

保留 `/register`、`/report`、`/lookup`、`/profile`、`/profile/watch`、设备签名、HTTP ETag 和版本头。自托管 Hub 在签名托管配置中追加 `peer-auth: pair-v1`、`valid-until`、每设备的 `encryption`、`addr` 和 `addr-until`。时间为 UTC Unix 秒，分别以生成时间和地址上报时间向下取整到小时再加 24 小时，实际剩余约 23 至 24 小时。按小时续授权会改变渲染 ETag，不改变身份密钥。地址更新、端口和传输公钥变化也会触发名单发布。托管模板不下发本机专用 ID、名称、系统字段和共享目录令牌。Hub 原有服务器私有种子仅在服务端使用。

旧 UUID 是公开资料，不能作为访问证明。双方使用已有 VLESS X25519 私钥和对方公钥计算共享值，以 HMAC-SHA256 绑定固定用途标签与有方向的两端 ID，截取 16 字节作为 VLESS 请求 UUID。实现见 `component/mesh/pair.go` 与 `selfhost/app/mesh_keys.py`。方向相反使用不同凭据。未引入新的隧道封装或定期换钥。初始信任仍依赖正确的 Hub、正常 TLS 校验、设备审批和本地密钥保护。新凭据派生尚需独立密码学复核。

**兼容边界。** V1 对端与 V2 的来访凭据不互认。旧签名配置仍能解析和注册，缺少有效配对授权时只保护名称，等待 Hub 更新。手写 `tailnet-peer` 代理、任意传输子树、共享令牌驱动的成员信任和 `directory-via-proxy` 本地回接不再提供业务连接。显式选择直连 VLESS 的简单模板、设备级端口和回环监听配置可继续使用。需要代理访问控制面时用独立的 `directory-proxy` 或 `hub.proxy`，不要使用包含本机端口的代理链。托管 YAML 不填设备私钥。未改动旧 Workers 实现作为 V2 发证端。

**升级演练。** 先在隔离环境保存各端有效配置、版本、`mesh-key.json`、缓存和 Hub 数据库一致性备份，确保另有可信管理通道。检查 V1 手写代理、端口冲突、重复公钥和控制域名重叠。先验证自托管 Hub 的渲染，再在同一维护窗口更新通信双方和管理终点。保留签名身份，确认审批和首次上报，核对授权截止时间与成员表，再检查私有面板。FlClash 需要同时使用匹配的内核源码和新应用，不能仅更新父仓库的文件。裸核显式局部监听沿用 `MESH_STANDALONE=1`，普通应用仍由生命周期管理器控制监听。

**回滚演练。** 停止候选副本的同步后，使用匹配的旧客户端、内核和 Hub 版本及其上次有效数据。按备份恢复应用侧可见配置与对应私有目录，裸核恢复同一版本的 YAML、版本信息和本机身份，隔离 V2 的恢复日志与名称记忆。先检查撤销清单，禁止用备份重新授权已撤销设备。不可恢复安全授权时保持 Mesh 关闭并使用普通代理。旧版本存在本次识别出的认证和转发风险，不应长期依赖。未对真实设备执行升级或回滚。

## 复核索引

|历史项|本轮实际查验|剩余验证|
|---|---|---|
|M01、02、03、14、16、17|单调版本、同 ETag 重试、崩溃日志恢复、默认模板名单变化、推送与条件请求的一致性、离线启动和状态中的真实 ETag|长时间断网和强制掉电恢复|
|M04、05、08、11、12|审批名单与地址联动，渲染以签名托管来源为准，控制面使用独立拨号，公开 UUID 无法代替双端身份。重名、重复公钥、撤销均有显式处理|真实反向代理的 TLS 信任链、不同版本迁移与备份恢复|
|M06、07、09、15、18|按本机 ID 选端口，新连接读取新端点和完整身份。空名单仅启动控制面，已知旧名称保留。脚本和 UI 配置与目录分离|光猫只读文件系统及应用升级后权限|
|M10、13、19、20|链路变化丢弃旧异步结果，Android 同网络地址变化触发刷新。TCP/UDP 真实回环测试、ICMP 归属、状态统计和关闭路径。全量 race 另列|真实原始 ICMP、锁屏恢复、长时内存和日志增长|

## 真机验收顺序

1. 在测试网先构造一个普通服务、一个普通代理、一个只接受控制 API 的测试 Hub。记录匿名计数，分别使三个服务不可达，检查 Mesh 数据只出现在目标终端。观察授权有效、离线、过期、撤销四种状态。
2. 在 Android 上确认单个 VpnService 和每个 Mesh socket 的 Protect 成功。依次测试 Wi-Fi、移动网、同 SSID IPv6 重分配、飞行模式、休眠和唤醒。验证新地址推送，保留原 TCP 或在物理链路中断时明确报错。连续运行至少 24 小时。异常时记录系统退出原因、VPN 授权变化和通知事件。
3. 在可回滚的 Windows 测试机以服务账号启动，重启后先不登录，检查身份目录、服务启动顺序、网卡出现与 TUN 初始化，再登录接管。测试服务重启、休眠恢复及双网卡切换。
4. 在独立 Linux/光猫测试容器中检查物理网卡绑定权限、持久卷和镜像空间，禁止 GUI 依赖。在断开公网控制 API 的条件下冷启动，验证旧成员可访问、授权到期拒绝、新成员待审批。使用本机抓包仅检查对端五元组与 DNS 出口。
5. 在真实 SSH 与 RDP 会话中分别修改普通规则、成员名、对端端口和密钥。前几项保留原连接，换钥或撤销应关闭受影响的连接。再核对同地址族 ICMP 与 UDP 回包，验证无法通过入站访问本机代理端口或第三台设备。
