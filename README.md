# ASM 认证与准入自动化

工程支持环境预检、后台创建用户、Portal 认证（正向与负向）、客户端部署与安检结果校验、终端准入观测。详细判断依据见 [验收方案](ASM-认证与准入验收.md)，功能和认证方式见 [用例清单](cases.csv)。

## 一键执行

切换「服务器 IP」时，管理端和 Portal 地址会保留协议、端口、路径及查询参数并替换主机。将已核验的管理端服务器证书放在配置文件同级的 `certs/<服务器IP>.pem`，例如 `certs/192.0.2.10.pem`。切换时自动匹配文件，执行时校验证书内容和有效期。找不到对应文件时使用系统信任链。设备编号、部门、场景和账号可能因服务器而异，执行前请核对。

双击 asm-test.exe，填写配置后点击“开始执行”。命令行等价入口为 .\asm-test.exe -mode all -config config.local.json。切到单项后用“仅执行当前项”调试。主按钮始终执行整套流程。

- 全部用例使用已有本地测试账号进行正向认证。另建一个随机 asmtest- 临时账号，申请有效期四小时，用于重名与错误密码验证。请填写角色和部门。不要勾选单项认证的自动创建账号选项。
- 配置 sceneName、scenePriority 和 expectedScene。首次创建禁用测试场景，后续回读同名场景，不改动生效策略。未安装客户端时会从当前 ASM 自动下载并尝试静默安装。
- 勾选“本地入网前退出同名账号”才会主动断开同名测试会话，验证阻断和重新放行。认证前后采用 networkTest，按同一设备、账号和会话检查两轮自然准入计算。需正确配置 SSH 及日志才能验证服务端事件链，建议超时 900 秒。
- 结果按检查项统计，环境检查、认证阶段和周期采样都会记录。未具备独立身份、外设、扫码或不合规环境的用例会列出阻塞原因。一键执行会先验证已配置的 AD 域账号，再验证本地账号并保留本地会话。飞书继续使用单项或批量执行入口。
- 自签证书环境填写管理端证书 PEM 路径。更换服务器时同步核对管理地址、Portal、SSH、证书及设备和场景 ID。

### 设备注册与审核

AD 或本地浏览器认证建立新会话后，程序读取设备注册状态。未注册时通过当前 Portal 会话提交注册表单。设备注册部门留空时沿用所属部门，设备使用人默认为“测试用户”。重名部门请填写完整路径或部门 ID。可在配置文件中补充 `registerPhone`、`registerEmail` 和 `registerRemark`。

待审核时核对设备编号、源 IP、账号、认证时间、场景及申请中的姓名和部门，再通过管理端提交限时 4 小时的审核申请。选择“仅提交注册，保留人工审核”时保留待审状态。已注册设备不重复登记。报告用 REG-01 和 AUD-01 分别记录两步，回读已注册状态后继续检查安检与放行。

注册前等待本机命中预期场景。设备处于重注册状态时也会提交表单。若 ASM 对已审核设备免审，报告会标明无需人工审核，不重复审批。已注册且安检未上报时，浏览器流程可通过管理端的设备检查功能向本机下发一次安检。该操作可能重新认证，并按 ASM 行为解除扫码绑定。仅在下发后 45 秒内接续同账号、同认证来源、同设备、同场景的新会话。最终仍须核对本次安检时间和网络放行结果。

### 客户端自动安装

“开始执行”和“客户端安装”均会核对设备与本机源 IP，检查 Windows 进程、卸载注册表以及 ASM 的安装记录。发现已有安装时跳过全新安装，整套流程仍会核对实际在线状态与版本。

默认留空 `installerPath` 和 `installerSHA256`。程序读取 Portal 的 `winClientNameStr` 和 `SpecialInstall`，从同一服务器下载对应的普通或特殊安装包。通过已验证主机密钥的 SSH 读取服务器下载目录中对应文件的 SHA256。校验失败、下载重定向或地址不一致时停止安装。Windows 返回错误 740 时，测试台会为已校验的安装程序请求 UAC 授权。确认后等待安装退出并核验上线，取消时记录阻塞。程序不会自动重启终端。

默认传入 `/S`，识别到 Inno Setup 标记时改用 `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART`。这些参数是否适用取决于实际发行包，可用 `installerArgs` 数组指定厂商参数。安装完成后等待当前 ASM 上报已安装、在线及版本，受 `timeoutSeconds` 限制。显式填写本地 EXE 绝对路径时仍须提供对应 SHA256。

### AD 域认证

在 ASM 的用户名密码认证设置中保留本地为默认，启用 AD 域并配置独立的 Portal 别称。测试台填写 AD 账号（后台记录名）、AD 登录名、Portal 认证方式及测试账号自己的密码。若后台会话和七天快照都使用 UPN，则两栏都填完整 UPN。命令行通过 ASM_AD_TEST_PASSWORD 提供凭据。测试程序不需要域管理员密码。

勾选允许退出指定测试账号。整套流程只切换匹配的测试身份，使用其他账号时会停止切换。每个身份单独采集基线、安检、networkTest、两轮准入及 TAS 证据。报告中 AUTH-03 为 AD，AUTH-01 为本地。自动流程不向 AD 提交错误密码，以免触发域锁定策略。

## Windows 本地账号测试

在 Windows 10/11 x64 的测试终端解压，在解压目录运行。双击 asm-test.exe 可打开配置界面，也可以复制 config.example.json 为 config.local.json，按实际环境修改。界面中选择“接口认证”仅测试认证，选择“浏览器入网”验证需要小助手的场景。原有 authenticate、suite 模式保留 SSH 日志与 TCP 联合验收。

1. 填写 adminUrl、adminAccount、portalUrl、terminalName、sourceIp 和 deviceId。Portal 与后台应为同一台 ASM。使用受信任的证书，或把核对过的管理端 PEM 路径填入 adminCaFile。HTTP Portal 仅限隔离测试网络。expectedVersion 用于 SSH 预检，expectedAgentVersion 用于客户端版本核对。
2. 填写 username、authProfiles.AUTH-01.username 及认证方式。命令行通过进程环境变量 ASM_ADMIN_PASSWORD 和 ASM_TEST_USER_PASSWORD 读取密码。界面可直接填写。不要将真实密码写入 JSON。
3. 完整入网还需要填写 targetIp、expectedSceneId、expectedDomainIds 和 expectedScene。示例中的 ID 按本机实际场景替换。auth 是认证开关，agent 是安装配置 ID，installClientFirst 是首页先安装开关，policy 是安检规范 ID，beforeRegion 和 afterRegion 是前后安全域 ID，多项用英文逗号分隔。networkTest 使用源与目的 IPv4，不探测 TCP。
4. 终端已在线时，仅在同名测试账号下开启 logoutBeforeAuth 以验证先阻断再放行。退出会短暂断网。一次只运行一个测试。需要小助手时先准备匹配 Edge 版本的驱动，填写 edgeDriverPath，或运行 driver 模式。

| 命令 | 验收范围 |
|---|---|
| .\asm-test.exe -mode auth-api | 仅通过 HTTP 完成设备识别、本地口令认证和后台新会话核验。无需 Edge、SSH、目标 IP。不主动退出。需要验证码或二次验证时需人工完成。 |
| .\asm-test.exe -mode local | Edge 提交并联动真实小助手。核对认证前后策略、新会话、安检时间、设备在线、版本、场景和安全域。 |
| .\asm-test.exe -mode local-api | HTTP 认证后等待独立客户端上报安检。不会唤醒小助手。开启退出选项后若无独立上报可能持续受限，可使用 local 恢复。 |
| .\asm-test.exe -mode create-user | 新建 asmtest- 前缀账号并回读。配置未占用的用户名、角色和部门，后台方式申请四小时有效期。 |
| .\asm-test.exe -mode apply-scene | 新建仅匹配指定设备的禁用测试场景，回读六项配置及范围。填写 asmtest- 开头的 sceneName 和未占用的 scenePriority（101 至 1999）。不会替换现有生效策略。 |
| .\asm-test.exe -mode scene | 只读核验生效场景和当前终端命中的域。 |
| .\asm-test.exe -mode install | 自动获取当前 ASM 安装包，校验后静默安装，并轮询上线及版本。 |
| .\asm-test.exe -mode deploy | 核验已有安装和在线状态。 |
| .\asm-test.exe -mode check -expect pass | 核对本次安检汇总、明细、放行状态。反向用例使用 -expect fail。 |

每次运行生成 outputs 下的独立目录，含 cases.csv、report.html、results.json。PASS 仅代表对应检查通过，NOT_RUN 代表未执行。退出码 0 为本轮通过，1 为失败，2 为条件不足。专用账号和场景在后台保留，测试结束后按需清理。构建交付包需 Go 和 PowerShell，运行 build.ps1。开发用的 live_tmp_test.go 包含固定的旧环境登记操作，不随包分发。

## 构建和配置

在装有 Go 1.25 的开发机运行 `powershell -ExecutionPolicy Bypass -File .\build.ps1`。构建生成 `dist\asm-test.exe` 与 `dist\asm-test-windows-x64.zip`。使用 Windows 10/11 x64 的目标版本运行。`authenticate` 使用本机 Microsoft Edge 和匹配版本的 `msedgedriver.exe`，可用 `-mode driver` 按 Edge 主版本自动下载到 `tools\`。

把 `config.example.json` 复制为 `config.local.json` 并填写环境参数。注入 `ASM_SSH_PASSWORD` 等环境变量的实际值由内部凭据管理方式提供，也可以在配置界面直接录入。SSH 主机密钥从配置的 `sshKnownHosts` 或当前用户的 `known_hosts` 验证。管理 API 使用系统信任的 HTTPS 证书，可填写证书对应的主机名。

```powershell
./dist/asm-test.exe -mode readiness -config ./config.local.json
./dist/asm-test.exe -mode preflight -config ./config.local.json
./dist/asm-test.exe -mode driver -config ./config.local.json
./dist/asm-test.exe -mode create-user -config ./config.local.json
./dist/asm-test.exe -mode authenticate -case AUTH-01 -config ./config.local.json
./dist/asm-test.exe -mode authenticate -case AUTH-03 -config ./config.local.json
./dist/asm-test.exe -mode authenticate -case AUTH-16 -config ./config.local.json
./dist/asm-test.exe -mode authenticate -case AUTH-02 -config ./config.local.json
./dist/asm-test.exe -mode deploy -config ./config.local.json
./dist/asm-test.exe -mode check -expect fail -config ./config.local.json
./dist/asm-test.exe -mode suite -cases AUTH-01,AUTH-03,AUTH-16 -config ./config.local.json
```

## 配置界面

批量执行默认界面顺序为本地、AD、飞书。切换账号时，请按提示在终端退出上一账号。程序按 `pollSeconds` 轮询，连续两次确认原会话已结束、源 IP 未放行、testIp 阻断且 TCP 不可达后，再为下一条建立独立日志和快照基线。切换单独使用一次 `timeoutSeconds`。如超时或接口报错，剩余认证标为 BLOCKED。程序不会强制下线。

每次认证使用各自的测试账号。AD 与飞书需要在对应配置中填写身份，避免误用本地账号。等待放行时程序分别记录 testIp、ASM 源 IP 状态和 TCP 探测。认证会话确认后可独立开始准入观察，TAS 接收、EventBroker 确认和七天准入快照按同一事件 ID 关联。NAC 结构化日志按 traceid 配对并去重。超时应覆盖认证、安检、策略生效和随后两个完整周期，示例为 900 秒。

不想手改 JSON 时，用界面配置：

```powershell
./dist/asm-test.exe -mode ui
```

启动后自动打开 `http://127.0.0.1:17650/`（只监听本机）。页面上填写服务器 IP、SSH 端口与账号密码，点“保存并预检”即可验证连通性；右侧按“环境预检 / 认证配置检查 / 驱动安装 / 客户端部署 / 终端安检 / 认证观察 / 批量执行”切换任务，执行过程实时输出，结束后显示逐项结果并可打开 `report.html`。

界面上可填写的配置分四组：服务器连接（IP、SSH 端口、账号、密码）、认证账号（本地测试账号与密码、角色、部门、是否自动创建，AD 账号、登录名与密码，飞书账号，以及三者的 Portal 认证方式名称）、测试环境（管理端地址与令牌、终端名、设备 ID、接入源 IP、受控目标 IP 与端口、轮询与超时）、高级设置（版本期望、Portal 地址、驱动路径、准入账号、日志目录与三类日志文件名、testIp 路径、版本文件、SSH 主机密钥文件）。保存时只覆盖界面上实际提交的字段，直接改 `config.local.json` 的其它内容不会被清掉。

SSH 密码、管理员密码、管理端令牌、本地账号密码与 AD 密码都在录入后用当前 Windows 用户的 DPAPI 密钥加密保存到同目录的 `secrets.json`（已加入 `.gitignore`），不写入 `config.local.json`；换机器或换 Windows 账户后需要重新录入。界面只监听回环地址，写操作要求 `application/json` 并拒绝其他站点发起的跨站提交。`-addr` 可改端口，`-open=false` 可禁止自动打开浏览器。不带任何参数运行 `asm-test.exe` 也会直接进入界面。

## 默认值

界面打开时，可用默认值已经填好，只剩密码、设备号和测试账号这类只有现场才知道的内容需要录入。

| 项目 | 默认值 | 说明 |
|---|---|---|
| 管理端地址 | `https://172.20.29.126:8443` | 与示例配置一致，换环境时改这一项 |
| SSH 地址、账号 | `172.20.29.126:22`、`root` | 只填主机名时自动补 `:22` |
| 服务端路径 | `/opt/SJRJ/InG/tmp/logs`、`/opt/SJRJ/InG/asm/sbin/testIp`、`/opt/SJRJ/InG/etc/version.ini` | 三类日志名分别是 `nacserviced.log`、`tas-serviced.log`、`eventbroker.log` |
| 环境变量名 | `ASM_ADMIN_PASSWORD`、`ASM_ADMIN_TOKEN`、`ASM_SSH_PASSWORD`、`ASM_CLIENT_TOKEN`、`ASM_TEST_USER_PASSWORD`、`ASM_AD_TEST_PASSWORD` | 只是变量名，实际值在 `secrets.json` |
| 认证方式名称 | `用户名密码`、`AD域`、`飞书认证` | 对应 Portal 上显示的名称 |
| 端口与时限 | 目标端口 `445`、轮询 `5` 秒、超时 `900` 秒 | 目标端口仅用于可达性探测 |
| 终端名 | 当前计算机名 | 在测试终端上打开时自动正确 |
| 接入源 IP | 本机到服务器的出口地址 | 用 UDP 路由查询取得，不发包 |
| Edge 驱动 | `tools\msedgedriver.exe` | 不存在时按 Edge 主版本自动下载，也可运行 `-mode driver` |

默认值只在字段为空时补，不会覆盖已经填过的内容。设备 ID、受控目标 IP、测试账号与密码没有可推断的来源，保持为空并由使用者在界面上填写。保存时默认值会写进 `config.local.json`，之后命令行运行读到的就是同一份值。

## 执行模式

| 模式 | 作用 | 依赖 |
|---|---|---|
| `ui` | 启动本地配置界面，填写连接参数并触发各模式执行 | 无 |
| `readiness` | 离线检查终端、服务端配置、本地、AD 和飞书账号的必填项。仅检查当前进程能否读取凭据，不校验密码或令牌有效性。飞书仍需测试人员扫码。 | 本机 |
| `preflight` | 校验 SSH、服务端版本、`testIp` 和三类日志；配置齐全时另查管理端设备接口、Portal 入口、本机 Edge 与驱动版本 | SSH |
| `driver` | 按本机 Edge 主版本下载并安装匹配的 `msedgedriver.exe`，已匹配时直接复用 | 外网或内网镜像 |
| `create-user` | 用后台会话或第三方集成令牌创建 `asmtest-` 前缀测试用户并回读 | 管理端 API |
| `authenticate` / `observe` | 自动认证或由测试人员手工认证后，统一执行 `testIp`、TCP 探测、七天准入、TAS 消费与两轮 NAC 观察 | SSH + 终端 |
| `deploy` | 校验小助手安装结果、`AgentVersion`、设备在线状态，比对 `expectedAgentVersion` | 管理端 API |
| `check` | 校验安检汇总、逐项结果与源 IP 放行状态，`-expect pass/fail` 声明本用例期望 | 管理端 API |
| `suite` | 按 `-cases` 依次执行多个认证用例，共用一次预检并汇总到一份报告 | SSH + 终端 |

`preflight` 的 ENV-07 至 ENV-09 只记录本机观测结果，不改变远端就绪结论；ENV-02 至 ENV-06 任一不通过则不继续执行后续步骤。

## 认证用例配置

`authProfiles` 按用例 ID 配置。`optionLabel` 填 Portal 实际显示的名称。`username` 是 ASM 七天准入记录里的真实认证账号，`loginUsername` 可指定不同的 Portal 登录名，例如 AD UPN，`sessionUsername` 可指定设备当前准入会话使用的账号名。`sources` 一般使用内置值，本地为 `AuthUser` 或 `AuthLocalhost`，AD 为 `AuthAdDomain`，飞书为 `AuthFeiShu`。如果三条用例的入口不同，可各自覆盖 `portalUrl`。

这些字段同样可以在界面“认证账号”卡片中填写：本地测试账号与密码、AD 账号与登录名、飞书账号，以及三者在 Portal 上显示的认证方式名称。界面写入时会把本地账号同步到 `AUTH-01` 与 `AUTH-02`，AD 账号同步到 `AUTH-03` 与 `AUTH-04`，`sources` 与密码环境变量名保持原值。

- 本地密码使用 `ASM_TEST_USER_PASSWORD`，可单独执行 `create-user`，或对新账号设 `createLocalUser` 为 `true`。候选账号需带 `asmtest-` 前缀，并填写部门全路径和角色。成功创建后，后续复跑使用同一账号时将该开关设为 `false`。
- AD 域账号密码使用 `ASM_AD_TEST_PASSWORD`。先确认 ASM 选择的是目标 AD 源，已具备登录所需的域测试身份。
- 飞书自动选中认证方式并展示二维码，使用授权测试账号完成扫码。若 Portal 要求人工验证码、首次绑定或本机客户端交互，可使用 `-mode observe` 由测试人员完成相关页面操作，后续采用同样的检查。`observe` 会自动打开 Portal 并尽量选中 `optionLabel` 指定的认证方式，不填写也不提交任何凭据。

## 负向用例

`AUTH-02` 和 `AUTH-04` 复用已配置账号，工具在提交前派生一个必定不同的密码，不额外保存错误凭据。提交后等待 30 秒，判定依据是服务端状态：未出现新的认证会话、`testIp` 仍阻断、指定接入网卡仍无法连接受控目标；Portal 页面提示作为证据记录，不作为唯一判据。

AD 负向用例会消耗一次域账号的失败登录计数。若域策略会在多次失败后锁定账号，请先确认测试账号的锁定阈值，或使用专用测试账号。

## 客户端部署与安检

`deploy` 只读核验安装标记、在线状态和版本。需要自动安装时使用 `install` 或 `all`。

`check` 读取安检汇总（`success`/`fault`/`false`/`no`）、策略名称、安检时间与逐项结果，并在配置了 `sourceIp` 时核对源 IP 放行状态。`fault` 与 `false` 都算不通过；`no` 表示尚未安检，按阻塞处理。期望与实测不一致、汇总与明细矛盾、源 IP 放行状态与期望不符都判为失败。

## 观察与判定

在配置中指定的测试终端运行 `authenticate`，保持 SSH 和 HTTPS 管理网络可用。将探测源 IP 配为受准入策略控制的接入网卡地址，目标 IP 和端口配为认证前受限、认证后应放行的资源。每个用例从清理上一轮会话后的终端开始。优先在独立、支持三种认证方式的测试场景运行。Edge 驱动可填绝对路径或放在 `PATH`。

工具核对本次真实认证来源和在线会话，自动执行 `testIp`、绑定接入源 IP 的 TCP 探测、七天准入认证快照读取、TAS 接收和 EventBroker 确认。两轮周期内独立采样连通性，并在每轮完成时复核原认证会话、源 IP 放行状态及实际连通性。日志轮转或无法逐轮复核会记录为阻塞。跨日查询使用 ASM 服务端日期。Windows 安装及安检动作另按测试场景执行。

## 报告

报告每次写入新的 `outputs` 时间戳目录，包含 `cases.csv`、`report.html` 与 `results.json`。报告顶部给出通过、失败、阻塞、未执行的数量，表格按用例分组显示检查项、状态、证据和时间。退出码 0 表示本次执行的检查通过，1 表示存在失败，2 表示存在阻塞或报告写入失败。`NOT_RUN` 表示该用例未在本次命令中运行。

### 认证后联调回归

在源码目录运行 `go test -run TestAdmissionPipeline -count=1 -v`。测试使用本机 HTTPS 模拟管理端、回环 TCP 服务和预设的日志序列，无需连接 ASM。覆盖三种认证成功、场景变化、可访问域变化、第二轮撤销放行、会话替换、缺少消费确认、缺少 TAS 接收日志、仅有旧快照。异常分支会输出预期的 FAIL 或 BLOCKED，测试断言核对这些结果。

七天准入报告展示认证事件发生时指定源 IP 的通断状态。快照可能早于放行，最终放行和持续在线由 NAC-01、NAC-02 分别验证。若只有唯一新快照而缺少 TAS 日志，快照可单独通过，TAS 消费仍为 BLOCKED。快照无法唯一关联时不计通过。

### 管理员登录、校时与临时本地用户

在配置界面填写 ASM 管理员账号和密码。会话令牌留空，程序才会用密码自动登录。命令行通过 `adminPasswordEnv` 指定的环境变量读取密码，默认 `ASM_ADMIN_PASSWORD`。管理员登录只通过受信任 HTTPS 或指定的管理端证书进行。自动取得的令牌仅在当次任务的内存中使用。验证码、二次认证、必须修改密码（业务码 301）会停止自动登录，不会重试或修改密码。准入助手打开的浏览器会话与命令行进程独立。

勾选“认证前自动创建”并填写角色及部门。使用后台会话且不设置 `ASM_CLIENT_TOKEN` 时，程序从后台读取部门树和角色，名称必须唯一匹配。默认申请约 4 小时的本地系统用户，按运行机当地时间计算期限，请在与服务器相同时区运行。回读用户 ID、角色和部门后才提交 Portal。已有同名账号不会被修改。空账号或非 `asmtest-` 前缀账号自动改用随机测试名，密码未填时仅为本次认证生成随机密码。独立的 `create-user` 命令仍需指定测试名和密码。若显式配置第三方集成令牌，使用原第三方接口，其有效期遵从该接口配置。

校时为显式操作。只在测试服务器上使用，先确认运行机时间正确。界面在“开始执行”前勾选一次，命令行可执行以下任一命令。

```powershell
./dist/asm-test.exe -mode sync-clock -config config.local.json
./dist/asm-test.exe -mode authenticate -case AUTH-01 -sync-clock -config config.local.json
```

先验证 SSH 主机密钥、管理端与 SSH 主机名、版本和远端检查项，再比较 Unix 时间戳。偏差超过两秒时设置服务器系统时间并回读，失败则终止。不会更改时区或 NTP 配置。认证、批量及预检正常结束时再复核时差。发生大幅校时后，应复查临时账号期限和管理员会话。

### 场景与可访问域

界面的“预期场景 ID”和“预期可访问域 ID”分别写入 `expectedSceneId` 和 `expectedDomainIds`。填写 ASM 管理端返回的 SceneID 和 Domain 列表中的 ID。域 ID 以逗号分隔，按集合精确匹配，包含 ID 为 0 的例外服务器。填 `[]` 表示预期域列表为空。不要将 IPListId 当作域 ID。

两项留空时以首次确认放行时的实际值为基准。报告在 T0 和两轮结束时记录场景及可访问域，每次会话复核也会比对。字段缺失时阻塞，场景或域变化时失败。这项只读检查不修改场景策略，也不代表 SCN-01 的后台保存及回读已完成。

### 准入助手辅助诊断

若操作员用准入助手进入后台，且普通登录未取得令牌，可以在源码目录使用 `ASM_ASSISTED_RUN=1`、`ASM_ASSISTED_USER`（实际 asmtest- 用户名）和 SSH 凭据运行 `go test -run '^TestAssistedLocal$' -v -count=1 -timeout 18m`。等待“已记录日志起点”后在 Portal 提交认证。该诊断只采集本轮事件、确认、testIp、TCP 与两轮 NAC，后台快照、会话及注册结果仍需在管理页复核。缺少独立证据会输出 BLOCKED 和非零退出码，原始报告在 outputs/assisted 下。未放行时的批次只用于诊断。
