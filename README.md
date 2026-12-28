# ThingsPanel GoodWe WiFi AA55 本地只读插件 (P018)

TP-819-v2 免费基础采集，独立 UDP 8899 AA55 接口，不重复 GoodWe Modbus/TCP 模板（现有 T003/T010）或云服务。支持固定任务三系列 SDT/DT、ES/EM、ET/EH/BT/BH 的指定 read-only profiles，使用 ThingsPanel Connector Kit service-go 与 SDK v1.1.0。**不提供控制、写寄存器、限功率、充放电指令、电池模式或无线配置；ET 模板中控制部分明确排除。**

## 配置
选择逆变器实际系列 `profile=dt/es/et`，输入已获本地访问授权的 IPv4/DNS 主机 `host`。生产端口固定 8899（自定义端口只接受 loopback 测试）。`usage=pv/grid/battery/all`（DT仅PV；ES/ET选择实际具有的能力，无电池请不要选择 battery/all），默认 DT pv、混合 all。timeout_seconds 1..10 默认2秒每次UDP应答；interval_seconds 默认15秒，2..3600。无厂家用户名密码的协议本身没有远端身份认证/加密，必须可信隔离网络且运营方配置 `GOODWE_AA55_ALLOWED_CIDRS` 精确获准设备 IP/CIDR（例如 /32）。禁止广播/扫描、链路本地/组播、全开放 /0、DNS混合IPv6或不获准之目标。未配置 allowlist managed 模式拒绝启动。

设备发现不是凭名称伪造：DT/ET 按已知只读设备信息寄存器取16字节序列，ES 固定 AA55 version-info 只读查询取序列。每次采集重新核对同一实物序列散列，不明身份、序列不符则不产生测量；原始序列不上传、不出现在协议配置或日志。协议数据里的 `remote_id` 与 `device_number` 必须完全等于发现外部号，平台命名空间设备号另存 `platform_device_number`。设备级配置不覆盖接入点 host/profile/usage。使用实际厂家固件支持的系列；不自动尝试控制或探测其他命令。不同租户绑定通过平台唯一设备 ID、不同 MQTT 用户名区分。

## 协议及字段

只发送已知 03 read holding register 请求或 ES 只读 0102 版本查询；不允许配置任意寄存器或功能码。Modbus RTU CRC16 little endian，请求 CRC 覆盖地址/功能/寄存器/count，响应 CRC 覆盖 AA55 magic 后的地址/功能/长度/数据；ES 版本查询使用厂商公开参考的16位加和 big-endian 校验。严格核对 magic、源地址、功能、payload count、精确报文长度和校验值，拒绝坏帧/异常报文。在单独 connected UDP socket 内每次请求仅接受对应目标主机端口的数据；解析同 IP 多绑定时按采集周期串行同 peer 发送，每次间隔至少100ms；不跨租户共享 payload。部分 GoodWe WiFi dongle 可能将另一客户端的同长度响应送错，协议无事务 ID；无法完全识别不同程序发来的同样合法帧，要求单采集器、不得多应用同时轮询同一 dongle。采集失败不补造测量，尝试设备离线；恢复有效读取才上线。UDP不联接的事实不意味着物理真机验证。

| 字段 | 含义 |
|---|---|
| pv_power_w | 光伏功率 W；ET是有效MPPT通道功率和（与 pv_valid_channels 一起解释） |
| pv_valid_channels | ET 有效通道数量，明确记录 sentinel 缺失而不是假定0 |
| pv_energy_kwh | 累计PV发电量，DT/ET原始×0.1 kWh |
| grid_power_w | 净电网功率 W，正购电/负馈电；ET 35140 int16取反，35139是保留字 |
| grid_import_energy_kwh | ET meter total energy import，36017 float32 /1000 |
| battery_power_w | 充放电功率 W，负充电/正放电 |
| battery_discharge_energy_kwh | ET 累计放电量 raw×0.1 |
| battery_soc_pct | 必须0..100%；ET 37007，ES29966；无效/缺失不上报 |
| observed_at | UTC采集时间，无上游时间戳保证 |

详细寄存器和来源见 docs/sources-and-dedup.md。缺失 optional energy 与有效0区分，ET 0xffffffff 无效PV通道明确不计并记录有效数量，全部无效则失败；SOC无效时请求电池采集失败。原生寄存器帧验证基于已公开上游样本语义和合成测试报文，未连接任何真实逆变器。

## 安装与测试

```bash
go mod verify
go test -race -v ./...
go vet ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o /tmp/goodwe-aa55-amd64 .
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o /tmp/goodwe-aa55-arm64 .
docker build -t goodwe-aa55-local:lab .
CONNECTOR_SERVICE_IDENTIFIER=goodwe-aa55-local CONNECTOR_INSTANCE_ID=local-demo \
 CONNECTOR_LISTEN_ADDR=127.0.0.1:9001 GOODWE_AA55_ALLOWED_CIDRS=127.0.0.1/32 go run .
curl http://127.0.0.1:9001/health
```

平台正式安装需官方签名目录、真实镜像摘要、对应架构、启动身份服务标识/实例ID/后端URL/托管 runtime token、设备 MQTT broker；示例清单使用占位镜像和文档网段，不可当正式资源。租户保存接入点，发现选中设备，绑定实际物模型使用 examples/thing-model.json 初始化字段，运行 MQTT 上报 `devices/telemetry` 和 `devices/status/<设备ID>`。独立隔离平台安装后确认官方 Agent enabled、三型号发现绑定、精确当前/历史、在线与解绑，并另行核对真实固件与设备。无真机、正式镜像/资源中心发布尚未验收。代码与模拟验收见 docs/acceptance.md。

## 1.0.1 原版目录兼容性测试候选（非正式发布）

仅测试独立分支，不改变已审批 1.0.0 镜像或正式目录。按原版打包器要求使用 UID/GID 65534:65534，运营方必须显式填写 GOODWE_AA55_ALLOWED_CIDRS 精确批准的设备目标 CIDR，无默认值、拒绝 /0，未配置时不启动托管插件。隔离实验台经官方 API 显式提供 fixture CIDR，非生产默认配置。Go 业务源代码不变。正式目录白名单扩展、签名与平台发布须另行验证。
