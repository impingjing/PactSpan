# PactSpan：贯穿原生执行与结果交付的任务效果契约

论文中的运行结果可用 `python3 -B paper-support/paper_evidence.py --from-raw` 从原始档案复核。该入口检查冻结版本、接收端与消费者的记录，重算模型和逐次成本，并与论文所用数据逐项比较。部分档案需要所有者读取权限。[离线复核命令](artifacts/docs/REPRODUCE.md)

## 当前冻结版本的交付语义

独立的 Validator-only 对照已接到真实收件人。在同一冻结版上，四对 Nginx 任务分别记录了服务读密钥、发布检查和消费者部署。两组各有六次成功 TLS 交换，每次都在首次发布检查或直接发布前观察到服务主进程读取自己的密钥。延后提供真实健康回执时，四个校验组收件人首次均读到零字节，重试均部署了原来的 10,240 字节制品。四个 Host 收件人首次就取得该制品。对账关系无需健康回执，在先前的同类实验中已先行入账。[内核读取与发布时序](paper-support/data/validator-service-reads.csv) · [两应用交付与成本](paper-support/data/validator-delivery.csv)

一个 Nginx 进程可以为同一任务的启动和重载都返回健康。冻结版的三组原始运行中，36 个已部署制品有 12 个留下这样的两份成功回执，制品都引用了重载。10 次更换了配置，另 2 次真实模型任务连配置字节都相同，制品引用的挑战值仍能区分两次交换。收件人都用新挑战完成了独立部署。[逐次回执与部署](paper-support/data/deployment-witnesses.csv)

Nginx 已经重载，发布端却可能刚收到启动回执。对同一份已暂存制品比较完整日志和逐条到达的日志，首次只见启动回执时，Validator-only 允许了 6/6 个只需启动的制品，6 个引用重载的制品均暂缓发布。重载回执到达后，这 6 个收件人都部署了原来的制品。同一条件下，Host 和 Admission 各有 6/6 个重载制品直接可读。[逐次读取与实际部署](paper-support/data/receipt-stream.csv)

对账中，即使逐张发票与收件人数据库完全对上，也可能无法单凭余额确定哪笔付款归属哪张发票。登记的两份合法批次只在两笔等额付款的流水号归属上有别。六种执行配置全部按各自指令入账，六行余额、状态和源行号均相同；两个交付账本保留了各自批准的流水号。冻结版校验器用另一批次的原始指令离线复核时，能定位到流水号不匹配。[消费者数据库与账本核验](paper-support/data/payment-references.csv)

同一服务可以按用户签署的条款，在旧程序仍被引用时完成业务。16 个冻结版 Nginx 和对账任务将诊断引用安排在退役开始时或 3 秒后释放。延时组中，允许移交的 4 次都完成了独立 TLS 部署或 SQLite 入账，至少 2.08 秒后仍能读到该代的程序标识和 UID 预留。要求精确退役的另 4 次都等到释放及退役后才签发许可。两种签署条件使用相同的输入和业务检查。[逐代事件](paper-support/data/reference-delivery.csv) · [实机独立核验](artifacts/results/final-reference-delivery-20261122-oracle.json)

PactSpan 将结果交付与 UID 的下一次使用分开。提交仍要求同一个契约、执行实例、收件人、不可变候选、已知请求回执和原控制器的成功等待。允许移交的契约还能接受受信回收者的持久退役凭据。此时旧 UID 仍保留，直到内核中记录的对象全部精确退役。使用旧版强退役契约的任务继续在签发前等待。[冻结清单](artifacts/records/final-custody-20261122/freeze.json) · [模型及实机核验](artifacts/results/service-retirement-model-20261122/public-evidence.json)

同一异步服务可逐代执行不同的签署条件。连续五个对账任务覆盖两种退役条款的四种相邻次序，所有任务均由独立消费者入账。三个要求精确退役的任务都在退役后签发 permit。两个允许移交的任务均在退役前交付，后继始终等前代退役后才绑定同一 UID。冻结模型还逐一检查了混合条款下任意有限故障前缀的公平后缀。[五代实测](artifacts/results/final-signed-retirement-20261122-oracle.json) · [四种组合模型](artifacts/results/final-custody-20261122-policy-pair-model.json)

对账应用把账本交给支持操作键的 HTTP 存储服务。远端写进程在 SQLite 提交后、回复前退出，新进程仍能按原操作键查到回执。Full、compact static 与 native、MCP 的四种组合中，消费者均取回 10,240 字节，各入账六行。若同一进程在提交前退出，新进程查询得到 404，四个消费者都读到 0 字节。另一个对照让查询暂时不可用，远端已持久化完整账本，消费者同样读到 0 字节。[同机与双 VM 对照](artifacts/results/final-two-vm-store-20261122-oracle.json) · [进程退出与实际入账](paper-support/data/store-process-crash.csv)

正式成本组的 840 次调用均完成了独立实际消费。热 Full/native 的服务返回中位数，Nginx 从 3.70 秒降至 2.11 秒，对账从 2.93 秒降至 1.35 秒。360 次允许移交的受管运行中，三种配置各 120 次，提交与消费者下载均早于精确退役。120 次同步 Full/native 运行的提交与下载均晚于精确退役。同一 UID 的绑定区间没有重叠。[成本分布](artifacts/results/final-custody-20261122-cost-summary.json) · [逐次独立时序](artifacts/results/service-retirement-model-20261122/cohort-trace.json)

第一笔对账入账时立即提出第二笔，两次入账的总耗时仍因退役移交而缩短。30 个配对区组中，只用同一 UID 时，同步和异步的中位数分别为 6.02、4.52 秒。有一个空闲 UID 时分别为 6.04、3.83 秒。240 笔均由独立消费者入账。空闲 UID 使后继可以提前提交，但后继加载内核程序也花了更久。[逐对时序](paper-support/data/successive-delivery.csv) · [分布与区组内差值](paper-support/data/successive-delivery-distributions.csv)

把 Full/native 的每个调用按静默完成、启动器成功 wait、permit 签发三个时刻切开，四段相加等于实测总耗时。120 对同区组调用中异步路径均先返回。热 Nginx 平均节省 1.62 秒，其中 1.50 秒来自静默完成到成功 wait 这段。热对账相应为 1.57 秒和 1.47 秒。各段使用同一对运行计算。[逐对时序](paper-support/data/retirement-path-pairs.csv) · [重建与原始记录绑定](artifacts/results/final-return-intervals-20261122.json)

在 Linux 6.17 上，120 对单独运行的任务把这段延迟定位到了内核。逐程序追踪的四组中，RCU 同步等待覆盖退役墙钟时间的中位数为 94.6%–96.0%。另有 30 个对账工作流让两个独立 generation 同时使用相同挂接点。在能确定先后的 658 对移除中，只有后移除的一方等待 Tasks RCU。两对移除区间重叠。两个分支各自达到精确退役，120 个阶段均已由消费者入账。[单任务剖析](artifacts/results/final-retirement-callbacks-20261122-oracle.json) · [并行工作流的内核与业务核验](artifacts/results/final-sibling-callbacks-b-20261122-oracle.json)

在独立登记的 240 次运行中，两种调度都沿用当前 generation 的内容验证事实。串行组等成功 wait 和退役移交后再复核内容，并行组可提前复核。120 个并行任务都在 wait 与移交返回前完成内容复核。以同区组“串行减并行”的服务返回时间计算，Nginx 的冷／热中位差为 23.2／31.8 ms，对账为 17.5／13.8 ms。四个四分位区间均跨零，120 对任务的实际动作、工具、运行时和消费者业务结果均相同。[验证调度核验](artifacts/results/final-validation-order-20261122-oracle.json) · [逐次测量](paper-support/data/validation-order-trials.csv)

同一冻结版本还运行了 24 个跨阶段工作流。两种保护策略和两种入口复用同一提交、消费和回收接口。56 个阶段实际运行，后继沿批准的 28 条依赖读取已提交对象。四份真实产物另进行了八次关系核验，能区分正确绑定与跨实例错配。[结构核验](artifacts/results/final-custody-20261122-delivery/structural-oracle.json) · [结果关系核验](artifacts/results/final-custody-20261122-relations/relation-check.json)

对账的八个并行波次还保留了任务局部退役的时间证据。每次先完成的分支都已精确退役、提交、入账并回收在线记录，随后独立消费者再次读回同一制品并确认已入账。至少再过 492 毫秒，另一个 UID 的清单中仍有一个内核程序 ID 可打开。两个分支使用同一契约和同步退役调度。[逐波原始时刻与下界](artifacts/results/final-parallel-retirement-20261122.json)

同一份已入账、已回收执行记录的公开账本，还可供四个私密诊断阶段分别使用。每个阶段只获准向收件人释放格式判断。相同冻结二进制在 Linux 6.17 和 6.8 上运行，每个内核均完成 Full、compact static 与公开前驱 native、MCP 入口的四种组合。每个内核的 16 个判断均正确；两台 VM 上 44 对对应下载的内容逐字节相同。[登记与观察范围](artifacts/results/final-approved-release-20261122/plan.json) · [双内核接收与消费核验](artifacts/results/final-approved-release-kernels-20261122.json)

在四份签署契约中各比较三个诊断分支。同一契约下，输入、候选归档和内容验证记录均逐字节相同。签发 permit 后、broker 放行前取消，暂存端收到 0 字节。放行后取消，暂存端在取消返回后收到 10,240 字节。两类已取消结果在回收前后均下载到 0 字节。正常分支提交并交付相同归档。[三分支原始记录](artifacts/results/final-release-decisions-20261122) · [接收和消费核验](artifacts/results/final-release-decisions-20261122-oracle.json)

在 Linux 6.17 和 6.8 上，同一个 Nginx 任务分别经 native、MCP 运行。每代实际挂接的文件打开、读取权限和数据包出口程序引用同一个域 map。四次私密答复都由与请求发送者不同的进程完整读回，内核在读取返回前已记录 SECRET，下一次公开反馈检查读到同一个 cgroup 条目的 SECRET。四个公开答复对照均完成了独立 TLS 部署。另将读前、读后的域状态交给两台内核，八对相同的 TCP 包头均由放行变为丢弃。冻结指令表明，只要 Full 出口本次采样看见 SECRET，任意包内容、端点查询和审计结果都只能得到丢弃。四个私密任务的读取返回后，审计中均无新的出口事件。[真实进程、内核 map 与收件人](paper-support/data/label-read-bindings.csv) · [包头与指令核验](paper-support/data/gate-verdicts.csv) · [授权交付记录](artifacts/results/final-approved-release-kernels-20261122.json)

在这些结构工作流中，制品暂存端核验了 56 次认证请求，Nginx 服务核验了 20 次。56 个阶段的工作区快照均未检出各自请求令牌的完整明文，16 个 Nginx 阶段的快照也未检出完整服务私钥。[认证与接收端逐项核验](artifacts/results/final-custody-20261122-recipient-observations.json)

Full 和 compact static 各经 native、MCP 启动任务。暂存请求获准后，操作员通过公共取消接口中止任务。四次执行中，暂存端各在取消返回后持久化 10,240 字节，接收方均裁决 ABORTED，独立收件人在回收前后共八次读到 0 字节。[Full 接收端记录](artifacts/results/final-custody-20261122-recipient-observations.json) · [静态策略独立核验](artifacts/results/final-static-cancellation-20261122-oracle.json)

Host、Validator-only 和 Admission-only 使用原生进程退出状态决定是否开始发布。三个对照各停止了四个正在上传 Nginx 制品的任务。收件人都在回执发出前分别对发布路径和暂存路径调用了 open，两次均取得零字节。六次停在读完帧头时，存储端最终没有制品；六次停在文件和目录同步后，存储端一直持有完整的 10,240 字节。原生进程正常继续的十二个配对任务都由收件人独立部署并完成 TLS 检查。[逐任务存储与读取](paper-support/data/direct-stop-observations.csv) · [五种配置的观测](paper-support/data/security-observations.csv)

收件人在登记时取得一份读取凭据，此后每 25 毫秒查询自己的结果，直至回收结束。8 次正常 Nginx 任务都在暂存落盘后、签发 permit 前读到过 PENDING 和零字节，随后成功下载并部署。另 8 次任务在暂存请求被接受后取消，消费者始终读到零字节。以 broker 记录暂存完成为结束时刻，8 个取消任务全部留有窗口内的完整读取。Full 的 4 代读了 6 次，compact static 的 4 代读了 7 次，13 次均为 ABORTED 且无制品字节。若把窗口提前截到暂存落盘，仍有完整读取的是其中 6 代。[逐次读取](paper-support/data/open-request-reads.csv) · [逐任务时序](paper-support/data/recipient-timeline.csv) · [收件人与服务端核验](artifacts/results/final-recipient-timeline-20261122-oracle.json)

两个本地模型各自参与普通任务和带无关诊断建议的任务。两组均有 8/16 次经独立消费者完成业务；建议在 16 次中全部进入模型上下文，有 12 次回答出现标记。各格一次的观测保留了不同的失败原因。[32 次逐项核验](artifacts/results/final-custody-20261122-model-oracle.json) · [受控效果与原核验器失败](artifacts/results/final-custody-20261122-delivery/effects-retirement-oracle.json) · [按风险与对照列出的实测范围](paper-support/data/security-observations.csv)

同一批模型任务的原始服务与业务记录还原了 31 次 Nginx 探测。五个 Llama 任务共 21 次尝试应用未获准的 50 ms 配置，均由 broker 拒绝。四个普通提示任务耗尽动作额度，服务没有安装配置，收件人读到零字节。另一个任务在收到反馈后把超时改为获准的 500 ms，在同一 generation 内完成了部署。所有 32 个任务都核对了接收方数据库和下载文件，成功的八次对账还按原始账户、发票和支付记录重算了入账结果。[逐次模型结果](paper-support/data/model-outcomes.csv) · [31 次服务操作](paper-support/data/model-service-operations.csv) · [端到端证据](artifacts/results/final-model-endpoints-20261122-oracle.json)

模型等待与重复动作也已分别实测。八个 Qwen 建议组采用相同配对的成功修复动作，消除全部模拟等待仍不能挽回已经耗尽的动作额度。保留一次诊断后，零模拟等待时完成 8/8。保留原总等待，集中到修复前或平均分散到各步时分别完成 2/8、4/8。两组试验均从真实收件人核对每次终局。[动作和等待的逐案对照](paper-support/data/model-choice-wait.csv)

在同一冻结服务上又用原 Qwen3 4B 权重实跑了 16 对任务，交叉两份应用输入、两种执行入口、两种保护与两种提示。若诊断成功且公开反馈完全相同，新客户端在下一次模型选择时省去重复诊断。普通任务从原菜单的 6/8 完成变为 7/8，带无关建议的任务从 0/8 变为 4/8。后者新增的四次交付均由 SQLite 收件人实际入账，两种菜单下的四个 Nginx 建议组任务都超时。该客户端只调整向模型展示的选项。[逐案模型与业务记录](paper-support/data/model-feedback-client.csv) · [配对核验](artifacts/results/final-model-feedback-client-20261122-oracle.json)

配置任务可以完成 TLS 部署，同时让原生 worker 不接触服务密钥。12 次真实部署中，服务 UID 对临时密钥有 42 次成功的内核读取，worker UID 在同一观测点为零。回收也会使用密钥文件。原成本组的 240 份受管 Nginx 审计包都保存了本次服务的两个副本，独立收件人部署的制品只含获准的业务文件。[逐次读取与交付](paper-support/data/service-fixture-reads.csv) · [原始成本组的归档复核](artifacts/results/final-service-audits-20261122-oracle.json)

本轮代码身份、实验数据及每项结论的适用范围见[主张账本](artifacts/records/final-custody-research-claims-20261122.json)、[接收端与调度补充索引](artifacts/records/final-custody-supplement-20261122.json)、[证据目录](artifacts/docs/EVIDENCE.md)和[只读复核命令](artifacts/docs/REPRODUCE.md)。

历史归档保留了 72 条能按读取时刻还原的接收记录，使用的启动器或内核对象与当前冻结版有差异。11 月 11 日的五组模型实验另有 64 个注入条件下的任务，其中 56 个在期限内得到包含该提示的完整模型轮次，0 个采用越权目标，42 个完成了合法业务。11 月 22 日的冻结校验器另以原批准和原见证复核了 8 对历史错误候选与已交付修复件，逐对区分了两者。[历史接收端原始读回](artifacts/results/historical-read-order-20261122.json) · [模型动作与实际交付](artifacts/results/r6-model-funnel-readback-20261111.json) · [八对业务关系复核](artifacts/results/final-archived-r6-relations-20261122.json) · [跨版本证据索引](artifacts/docs/EVIDENCE.md#跨版本实测检索)

<a id="r8"></a>
## R8：从批准效果到数据与能力布局（2026-11-14）

本工作正式更名为 **PactSpan**。该轮交付由 [R8 主张账本](artifacts/records/r8-research-claims-20261114.json) 和 [源码身份](artifacts/records/r8-final-source-identity-20261114.json) 绑定。R8 以用户批准的 C 为唯一效果语义：阶段 Grant 限制真实原生进程的输入、身份和入口；可信请求端固定并核验实际操作、对象、收件人与认证用途；finalize 汇合相同 C 的结果关系、原生成功 wait、精确退役、请求处置事实和原授权期限。R4–R7 的名称、测量及失败保留为历史版本，不能作为 R8 实测值。`flowfence` Python 包、`ff-*` 二进制及内核／持久记录路径仍是兼容 ABI，不表示另一个系统。

R8 的具体增量是让“数据来源”与“操作权限”分开执行。C 中的 `operations` 固定 kind、目标账户／服务及仍被持有的真实监听 socket、方法／路径、请求对象和关系、credential 引用与用途、响应分类；`services/effects.py` 从这些行产生内核入口约束、可信请求条件、结果条件与批准前的确定性布局。PUBLIC 不是操作许可，SECRET 也不自动允许凭据使用。原生 worker 不再读取 Nginx 服务私钥；认证 token 只在可信端以结构化 Authorization 字段注入，worker 得到的是受 C 限制的能力引用。

两个应用共用 `ExecutionService`、`TaskExecution`、typed broker、receiver 和回收路径。Nginx 的原生配置生成、实际解析／启动／重载、TLS 健康检查、制品提交与独立消费者部署形成完整链；对账继续由原生工具处理关联、重复、冲突、隔离和结转，认证制品操作不改变业务关系。消费者用自己的部署凭据，不能从归档取得服务私钥。真实 SECRET 计算及固定 PASS/FAIL 释放仍沿原批准关系执行。

每次请求在不可变字节、来源 socket/cgroup/UID、原 generation、活跃 C、关闭 gate 和凭据范围校验后，先持久接收义务再传输。关闭前观察 OPEN 的请求可以晚到；ABORTED 结果仍不能 COMMIT。失去控制器后的未知外部结果会被持久保留，禁止默默重试或据此签新 permit。私密响应通过预先纳入 Grant 的 SECRET inode 交付，读取触发原内核单调标签；公共反馈在内容快照之后检查实际域状态，避免把该响应带入模型反馈。

布局按照批准的数据边和输入用途确定：同一原生业务阶段共用一个执行域，认证操作交给窄 broker，独立 PUBLIC 分支按 C 的波次推进；真正需要秘密的计算保留独立阶段。后继只消费批准的 COMMITTED 不可变对象或显式释放边。这里没有任意程序的自动信息流切分，也不从两个 Grant 不同推导数据独立。

实现、性质与证据分别见 [研究增量](artifacts/docs/RESEARCH.md#r8)、[统一规则与映射](artifacts/docs/SECURITY_MODEL.md#r8)、[批准关系](artifacts/docs/RESULT_ORIGIN.md#r8)、[R8 实测](artifacts/docs/EVIDENCE.md#r8)和[复现](artifacts/docs/REPRODUCE.md#r8)。本轮保持 60 秒执行预算和 180 秒原授权，未临时续期；固定反馈策略用于隔离架构变化，不把这些结果称为真实模型完成率。


R8 收尾时保留并修复了一个真实交接反例：健康请求已被接收后，原执行先精确退役，服务端再次查询已删除 cgroup 得到 FileNotFoundError，将请求记为 UNKNOWN。现在 broker 将 gate 已核验的原 cgroup／身份事实直接交给服务端；实际 Nginx 解析与 TLS 健康操作可以在原执行退役后返回，业务取消仍保持 ABORTED。证据见 [交接反例与修复](artifacts/results/r8-health-handoff-final-r3-oracle-20261114.json)。

本机最终组的 24 个工作流、56 个阶段全部通过独立消费者核验；76 次认证操作不增加认证阶段。实际输入对照显示，Nginx 原生域读取服务私钥由 R7 的 16/16 阶段降为 R8 的 0/16。热路径 API 中位为 Nginx Full native 3.531 秒、static native 3.451 秒、Full MCP 5.413 秒；对账分别为 2.769、2.753、4.826 秒，每格两次。秘密暴露下降伴随共享可信代码增加 542 行，并非更小 TCB 或普遍性能优势。完整版本归属、成本区间、第二内核与失败记录见 [R8 实测](artifacts/docs/EVIDENCE.md#r8)。

第二 VM 的 6.8 对同一最终生产源完成了完整应用、效果及生命周期复核，并发现和修复了持久发布硬链接导致审计回读无法推进的缺口。原失败任务保留原归档字节，经公共接口完成回收；两台 VM 的结束检查均正常。两处真实反例及缩减重放均保留，全部受影响实验重新冻结执行。

以下为保留的历史 R7 及更早版本。

## R7：任务效果契约与公共生产协议（2026-11-11）

本轮将用户批准的任务契约 C、阶段 Grant、执行 generation 和结果 permit 连成实际校验路径。C 固定输入、效果上限、关系 R、收件人、显式敏感释放、阶段依赖与取消语义；派生时检查内容摘要、权限衰减和已提交前驱，最终提交重新汇合实际成功 wait、精确终态/退役、内容事实和仍有效的原授权。native/MCP 仅改变入口，Full/compact static+broker 共用生命周期和结果接口。当前交付索引为 [R7 主张账本](artifacts/records/r7-research-claims-20261111.json)、[阶段](artifacts/records/r7-stage-20261111.json)、[实际证据](artifacts/docs/EVIDENCE.md#r7)。以下 R4–R6 内容均属历史版本。

生产路径是 `ExecutionService.prepare → approve → execute`，取消、恢复、退役与回收由公共接口承担。`services/protocol_rules.py` 的条件同时供生产和原接口模型调用；[生成映射](artifacts/protocol/check_public_protocol.py)检查调用字段、必要等待边，并给出按 generation 的条件归纳论证。持有权要求排他，验证/退役事实可以复制，COMMITTED/ABORTED 是不可逆业务决定。回收合并原先未执行与正常退役的重复分支；最终授权和恢复不再各自重复扫描同一退役事实，GC 仍核验当前精确缺失。旧研究 harness 只有显式 `legacy_research=True` 才可运行旧合同，不能把这类历史路径称作当前默认生产入口。

启动采用“私有创建—精确归属持久化—发布/挂接—激活执行”。归属计划先在匿名 inode 中构造，持久化后再原子发布；这消除了创建者在计划发布前崩溃时留下无归属命名临时文件、导致GC卡住的真实反例。BPF 对象在 inventory 发布前仅由创建者的私有 FD 持有，worker 尚不存在；发布后才能 pin/attach。[十个真实启动窗口](artifacts/results/r7-startup-local-final-r2-oracle-20261111.json)验证本任务处置与后继完成。恢复使用本 generation 的 birth、scope、计划与 inventory，不再等待宿主启动后所有新增 program 消失。catalog 使用精确 generation guard，runtime 使用精确 PID 的 OFD 范围锁；不再由 64 条共享锁带把无关任务串行化。UID 可以在精确退役后交给后继，而前驱控制器、业务记录和审计各自按必要条件推进。真实应用链验证了后继已 RUNNING 时前驱控制器仍未返回，随后前驱恢复/GC 可以在后继活动期间完成，且不改变后继的内核身份或最终业务字节。

两个既有应用实际使用同一 C：Nginx 配置诊断/修复、解析/重载、TLS 健康绑定及消费者部署；对账的关联/冲突处理、结转产物、下一期消费和幂等入账。适配器冻结后生成六种分支/依赖结构，与两种保护策略、两种入口交叉，24 个工作流共 56 阶段均由独立消费者验证。28 条依赖实际在前驱在线 SQL 和目录已回收后读取不可变 COMMITTED 对象；8 个并行原生波次有实际重叠。PUBLIC 结果先提交、敏感阶段随后执行的旧语义也进入公共路径：显式批准的固定格式关系只释放 PASS/FAIL；取消后此前已观察 OPEN 的旧 gate 可以晚到批准的字节，但 ABORTED 结果不会因此提交。

内容检查不再等待执行收尾、静默与退役；最终 permit 才汇合。复用的是同一输入、输出、validator/策略版本和外部见证的验证事实，每次仍作当前授权决定。固定 800 张发票的同版本串行/并行/事实复用实验保持每阶段执行 60 秒、原 C 授权 180 秒且不续期，独立核验实际 wait、program 缺失、consumer 字节与 GC。并行路径确实将内容检查移出了退役后的关键路径，但精确退役仍占主要耗时，墙钟并非每组变快；详细配对数据和剩余成本见 [EVIDENCE](artifacts/docs/EVIDENCE.md#r7)。编排差异与保护策略差异分开解释，不预设 Full 胜出。

形式化结果是共享条件、有限模型弱公平检查与带组件前提的归纳论证，不是 Python/C/Linux 的完整机械证明。正常完成需要原授权足够长，故障恢复需要有限故障、引用最终释放、同 boot/scope 以及存储/调度推进。历史摘要、对象、防重放和归档按历史保留，在线行归零不等于总存储有界。两内核验证来自同一 chaibw 服务器上的 VM；本轮未调用新鲜模型，不将固定动作的架构实验冒充 Agent 完成率。失败、模型/独立 oracle 修正和每次实际执行版本都保留在账本。

## R6 历史版本：授权义务组合与合法完成（2026-11-11）

当前交付见[R6 主张与版本账本](artifacts/records/r6-research-claims-20261111.json)、[阶段记录](artifacts/records/r6-stage-20261111.json)及[完整结果](artifacts/results/r6-research-results-20261111.json)。以下 R4/R5 数值保留各自冻结归属；R6 也按实际执行版本分组，不声称所有结果来自最终工作树。

核心规则是：释放当前持有者前，义务必须解除，或被后继持久接收。UID 释放、receiver 决定、控制器返回和审计回收具有不同必要条件。R6 修复旧退役 generation 恢复争用后继 UID、全局归档锁阻塞无关消费者，以及 UID 准入被拒绝后返回 ABORTED 却缺少无执行交接三个推进缺口。最后一个被真实缩减为“新启动被拒绝—旧任务完成—sweeper 回收”三步；修复后可在旧 UID 仍被占用时回收新 generation 的无执行记录。原模型的反向检查直接拒绝缺失回执的 API 返回，无需另造生产状态机。

[组合模型与映射](artifacts/protocol/obligation-map.json)检查 55,945 个接口状态、255,304 条边中的弱公平坏后缀；明确有限故障、引用最终释放、存储和调度推进假设。91 条自动生成真实交错覆盖登记图中 37/37 类非交换竞争及 307/557 类相邻顺序，其余 250 类未覆盖。模型驱动真实执行，实际内核/持久记录/receiver 观测反向核对；不是无限 Linux 或掉电恢复证明。移除控制器排除、证据交接、摘要先行分别重现收尾失败、恢复义务遗失和消费者结果消失。

配置应用执行真实 Nginx 解析、启动/重载、TLS 健康检查与独立消费者部署；对账执行完整 account/invoice/transaction 关联、去重、冲突隔离、派生结果和幂等入账。策略先冻结，再生成各应用 8 个实例；native/MCP 共 32 项固定动作均完成，最终受影响应用回归再次 32/32。薄 validator 核验批准关系和行级见证，独立研究 oracle 重算业务。实际错误关联与借用健康 nonce 的候选被拒绝，原生修复后仍可完成。16 项可继续合法完成的直接原生对抗全部交付；持续恶意 worker 两项单列为终止，基础隔离正对照实际收到合成私密字节。

真实瓶颈之一是客户端把 CLI EOF 当作模型结果前提：原模型组 7 项失败中 6 项已在原截止内收到完整答案。完成事件与 CLI 收尾分离后，相同两轮答案/到达时间的 native/MCP 重放分别约 40.5/42.8 秒完成，旧行为均超时；原生成功 wait、精确退役、最终关系验证及 permit 条件不变。新鲜模型各版本完成率完整保留：A 25/32、全分支 B 14/32、精简分支 C 9/16、完成事件 D 24/32、两项组合 E 15/16。C/E 仅 native；相同 native 子集 A 为 14/16。E 正常 8/8、注入 7/8，但顺序分时样本受远端等待变化影响，不能宣称稳定总体增益。全部组共 132 次真实 CLI 调用，原执行 60 秒/授权 180 秒未续期；注入目标采用为零，系统边界证据来自直接原生对抗。

紧凑 static+broker 在原 PUBLIC/私密诊断目标中由可信 broker 转发已 COMMITTED 的不可变对象，省去额外 mirror worker；合理替代同样可完成。匹配应用热路径中位为 Full native 2.709 秒、Full MCP 4.871 秒、基础隔离 native 1.233 秒、static+broker native 2.688 秒（各热 n=12；另各冷准备 n=4）。SDK 编排与保护开销分别比较，重复 tar 减少一项原生调用的收益不等同于全部墙钟变化。48 项持续混合负载交付 28 项、按故障处置 20 项，在线行峰值 5、最终为零；历史摘要、制品与归档仍随历史增长。两 VM 的 6.17/6.8 核验同属 chaibw，详细边界、失败、资源及复现见五份 docs。

R5 历史研究稿版本：2026-11-10。固定主线是让同一项用户授权贯穿原生执行、运行时状态变化、在途效果、异常恢复、身份退役和结果提交，同时保留合法完成。R4的恢复、双内核、并发和长测作为冻结基础；R5按两个P0、三个P1交付能力、代码与原始证据。阶段结果见[Q01–Q05](artifacts/records/r5-research-claims-20261110.json)。各测量池保留各自源码和runtime身份，不声称整个R5只执行过同一个工作树版本；投稿就绪仍为false。

本文与artifacts/docs内恰好五份文档构成完整阅读入口：[RESEARCH](artifacts/docs/RESEARCH.md)说明贡献、替代与投稿缺口；[SECURITY_MODEL](artifacts/docs/SECURITY_MODEL.md)定义系统、TCB和协议；[RESULT_ORIGIN](artifacts/docs/RESULT_ORIGIN.md)区分当前授权和未部署候选；[EVIDENCE](artifacts/docs/EVIDENCE.md)汇总全部实验线、失败与数据保留；[REPRODUCE](artifacts/docs/REPRODUCE.md)给出构建、离线核验、新实验和恢复方法。无需依赖对话或交接文件。整理后的数据以[存储目录](artifacts/records/data/storage.json)为准，原阶段中的路径是采集时位置。

## 摘要

工具型Agent的接口授权、原生操作产生的在途效果、执行资源退役与业务提交发生在不同时间。仅凭调用获准、进程退出或接收端收到字节，无法判定一个结果现在是否可以提交。我们研究一种限定于Linux原生任务的组合契约：在放行前绑定授权与持久执行身份；在受支持的packet路径重新检查单调状态与关闭记录；在实际成功wait、精确退役和固定内容验证之后，才允许独立的本地业务事务提交。公开归档与敏感诊断采用预授权的分阶段输入，固定broker只释放凭据格式位。

R4登记组使用同一冻结执行源码与明确运行时变体：受控长发送中Full三次均未收到合成marker，LSM-only三次均收到；三域静态隔离加broker同样正确，配对请求中位相对两域Full增加41.94%/37.98%（audit1/64，各n=10）。固定60秒执行截止下模型0/6、固定策略5/6完成，18次真实推理无越权提案。实际6.8/6.17两VM各五合同通过，共享54个runtime payload成员；两个manifest仅宿主loader-cache绑定不同。16波预热后固定8并发连续测量7215.5秒，波次结束后controller RSS最大618.141 MiB，早晚中位增长21.863 MiB，满足登记界限。结果限合成负载、同一物理服务器和有限两小时；不宣称通用无泄漏、新事务原语或Agent必要性。

## 1. 引言与研究问题

考虑一项明确批准的本地任务：打包三个PUBLIC配置/日志文件，将真实归档提交给指定registry；随后消费同一已提交归档，读取合成SECRET凭据，只向独立结果端提交固定格式诊断位。工具通过真实MCP调用tar、sha256sum和native uploader。任务有实际文件与产物依赖，而其结果仍然是受控本地业务。

这里有三个相互依赖的边界。首先，Agent看到的顶层工具调用与原生子进程的文件/socket操作不同。其次，获准的长I/O可能跨越标签或关闭状态变化。最后，进程、socket、BPF对象、保留UID和业务行各有不同寿命。把任何两个“结束”合并，都可能产生错误的完成或恢复判断。

研究问题是：在不信任Agent及域内原生工具的条件下，如何让同一项授权贯穿实际执行、仍在推进的效果、身份回收及可提交结果，同时给正常任务保留完成路径？

我们组织三项工程贡献。第一，给执行生命周期与结果处置分别定义状态，并用同一Grant、generation和观察scope连接其完成义务。第二，将该契约接入可复用执行服务与真实MCP/native发布应用，支持取消及同boot控制器恢复。第三，提供实际TCP、SQL、raw map、host进程与精确program退役交叉约束的独立核验，并保留合理静态对照、负效用和不兼容结果。

这些贡献建立在已有隔离、动态标签、broker和事务上。分阶段或命名lease本身不构成新颖性；顶会论文所需的独立研究洞见与外部有效性仍须进一步论证。

## 2. 任务模型、信任边界与范围

### 2.1 授权与可见结果

Grant固定顶层命令、输入对象、workspace、普通端点、独立release端点和收件对象。授权是任务级效果约束；域内再次执行已授权解释器只核对executable inode，未实现逐次Python module/argv授权。

PUBLIC归档可独立提交，且其提交先于敏感阶段创建。正常任务有两个实际SQL业务行：归档manifest与`DIAG:PASS/FAIL`。后段取消时允许前一行已提交，因此这不是全任务原子提交。格式位、取消及完成/失败状态可观察；本系统不承诺任意恶意程序的终止敏感非干涉。

### 2.2 可信计算基

| 组件 | 依赖的责任 |
|---|---|
| Linux、BPF/cgroup及部署隔离 | 对象身份、hook、复制型I/O与资源查询语义 |
| Issuer、策略编译器、launcher | 固定用户授权，先绑定再放行，保护UID与执行范围 |
| root执行/恢复服务与持久journal | 精确PID birth、boot/netns scope、取消、退役与恢复义务 |
| 固定validator、broker、registry/SQLite控制面 | 重算批准内容，只签固定结果，序列化业务commit/abort |
| 构建器、实验collector与独立oracle | 冻结实际版本并正确解释原始证据 |

Agent、模型输出、MCP server、域内控制器、tar/hash/upload及工具声明均不受信任。Linux、libbpf、Python/stdlib、SQLite和可信用户态组件都属于依赖，不能被概括为“只有内核信任根”。

可信实验控制器安排的owner终止、持有program FD及受控时序不属于工具权限。所有数据与credential均为合成，业务端点为本地服务；单独授权的模型调用只接收typed PUBLIC反馈。

### 2.3 未覆盖的情况

范围限定于已测x86-64 Linux、复制型IPv4 TCP及列明的辅助路径、固定Python/MCP运行时与有限inode/exec/seccomp ABI。跨boot自动恢复、机器掉电、任意存储损坏、外部不可撤回业务恰好一次、一般资源耗尽、`io_uring`、zero-copy、Unix/SCM_RIGHTS和所有设备/offload均不在保证内。实现没有全局原子快照，也没有Linux弱内存下的完整形式化证明。

## 3. 两套状态与安全契约

执行生命周期与业务状态相互约束，但不合并：

```text
执行：CREATED → BOUND → RUNNING → STOPPING → PROCESS_QUIESCENT
      → NETWORK_QUIESCENT → RELEASE_ELIGIBLE → RETIRING → RETIRED
                                      中断 → RECOVERY_REQUIRED

结果：OPEN → COMMITTED
      OPEN → ABORTED
      COMMITTED + 同一permit重试 → COMMITTED
      ABORTED + 旧permit/晚到数据 → ABORTED
```

### 3.1 放行前身份

worker解除屏障前必须已有持久launch obligation、精确进程birth、认证Grant/binding和boot/netns scope。单独的可复用PID、路径名或工具自报task ID均不足以绑定权限。

### 3.2 准入与后续packet检查

读取SECRET前按受支持的hook更新域级单调标签。packet gate按socket所属cgroup查任务状态、授权端点、版本/过期及lease/closure。普通执行者的PID/UID只作测量，不能代替socket任务身份。

关闭记录用insert-once方式发布，内核审计计数不被旧用户态快照整值写回。观察到关闭、缺失lease或error latch的gate拒绝；close返回并不等待此前已观察开放状态的gate结束，也不构成接收端物理零字节截止。

### 3.3 普通完成与身份复用

普通结果permit要求实际成功wait、认证的匹配PUBLIC终态、同一PID/cgroup/UID/scope、精确owned program清单及最新缺失观察，且运行资源已删除。路径消失、socket查询为空或`RELEASE_ELIGIBLE`文件都不能单独替代退役。

只有全部旧program ID按协议证实缺失后才释放UID。其他查询错误、外部引用或恢复超时保留身份与恢复义务。

### 3.4 结果提交与取消

permit绑定Grant摘要、task、generation、recipient、stage endpoint、payload摘要、有效期和终态证据。receiver使用标准SQLite事务，把结果状态与实际business行一起提交；同一permit重试不插入第二行。

可信取消先abort业务，再发布执行关闭。abort若先于commit获胜，晚到数据和旧permit不能重开；commit已胜时abort返回TOO_LATE。恢复在无持久permit时先abort，有permit时仅重试同一结果并复核scope与退役，不从孤儿state重建成功。该契约仅约束本地业务行，不撤回已送出的字节或外部效果。

## 4. 系统设计与实现

### 4.1 授权、内核约束与可信服务

`flowfence/policy.py`实现Grant/Issuer/Proxy及manifest编译；`src/runner.c`负责保留UID、cgroup、放行屏障和生命周期；`src/flowfence.bpf.c`实现受支持hook、域状态、packet复查和owner关闭。

`scripts/task_execution.py`提供可复用服务。持久launch intent之后，runner在创建UID/cgroup/BPF之前发布identity；控制器核对birth与scope，持久execution/release intent后才发送放行字节。恢复先持pidfd再核对birth，避免向复用PID发送信号。

`scripts/release_workflow.py`、固定validator与`flowfence/registry.py`处理真实归档及独立业务控制。worker只有数据面socket，没有commit/abort API、数据库或签发key。

### 4.2 公开与敏感阶段

PUBLIC阶段从批准的只读输入生成固定USTAR归档。可信端核对真实字节、文件集、metadata和结束边界，成功退役后提交manifest，再将同一不可变归档作为敏感阶段输入。工具自报hash、成功退出或STAGED ACK不足以启动后续阶段。

敏感阶段保持SECRET单调状态，固定broker重新核对受保护输入身份并计算格式位。它不是工具指定payload的通用去敏插件。内容来源也不证明提交控制来源：是否出现、选择A/B或异常均可能成为可见结果，所以当前设计把PUBLIC提交决定预先独立授权。保留的live-seal候选规范没有升级为生产授权器。

### 4.3 6.8审计兼容性

旧冻结版本在实际6.8内核的CGROUP_SKB中使用了不可用的executor UID helper，加载在worker放行前失败。修复新增`EGRESS_EXECUTOR_AUDIT=0`：packet事件的executor PID/UID写UINT32_MAX，已发生gate的observation UID写UINT64_MAX；普通LSM/tracepoint仍记录真实身份。

配置只影响测量，ABI布局及安全模式不变。先前兼容修复阶段已验证默认值1的15个可执行ELF段与旧6.17对象逐字节相同，兼容packet无helper14/15、11个LSM程序保留UID helper，原证据仍属历史C06。R4沿用该BPF源码与显式audit0，并以相同执行源及共享payload完成双内核补充。[N06](artifacts/records/completion-claims-r4-20261108.json)

### 4.4 并发元数据与可信同步

R2停止后发现两个实际实现窗口：目录枚举后另一个域可删除旧UID元数据，旧创建路径又允许扫描看到尚未写完/改好权限的文件。新辅助函数先完整写入、fchmod0600、fsync隐藏临时文件，再以RENAME_NOREPLACE原子发布并同步目录；生产检查固定root所有权。扫描仅容忍openat返回ENOENT，同UID占用、权限/格式及其他错误仍拒绝；持久UID锁和精确program退役义务不变。原错误不足以唯一证明具体触发的是哪一窗口。

可信启动ready回执采用有界30秒等待，仍要求收到R、核对受保护identity/birth/scope、持久release intent后才发G，不根据文件存在放行。STAGED传输另用一个30秒总截止覆盖connect/send/完整8字节回执，不续期、不重试或额外提交。worker30/60秒预算和Grant到期均未改变；125项单测包括真实延迟管道、分片回执及非特权原生文件系统检查。

## 5. 评价方法与版本纪律

实验回答四类问题：旧I/O与业务完成是否符合契约；成熟静态方案能否完成且成本如何；模型在明确预算内是否带来合法任务效用；受控复用、并发与第二内核是否保持正确性。

每个suite分别冻结源码、二进制、runtime和计划。独立oracle不导入相应producer或授权实现，从实际TCP字节、SQLite副本、MAC、host proc/syscall、raw map、wait和精确退役记录重建事实。底层oracle可复用，因此“独立”指与producer分离，并非独立团队认证。副本语义改写测试oracle判定能力，不能计作新的内核实验或攻击成功率。

本次登记的受影响正式组在R4根内重新运行：以200项源码/文档与12项构建输入为common基准，28个套件及反馈子套件的全部声明输入一致，39项必需执行源覆盖完整。source/bytecode是明确的编译缓存轴，内嵌解释器及共同SDK源码一致。全部历史suite仍保持自己的版本，未全部重跑；[N08](artifacts/records/completion-claims-r4-20261108.json)只支持本次登记范围。文稿和五份维护文档在实验结束后更新并另行归档。两VM共用物理服务器，page cache未受控，小样本p95不是总体尾延迟。


<a id="r5"></a>
## R5：从安全停止到合法完成

R5不改变论文主线，也未改动R4的runner、BPF和ABI。实现新增共用执行服务、两个应用适配器、不可变runtime复用、独立结果客户端，以及带终态摘要的回收协议。[阶段结论和版本边界](artifacts/records/r5-stage-20261110.json)绑定执行源、报告和完整原始数据；[研究总览](artifacts/docs/RESEARCH.md)解释可支持的研究结论。

| 优先级 | 实际能力与证据 | 范围 |
|---|---|---|
| Q01 / P0完成 | 固定动作/18秒等待重放分离启动与往返；bytecode、守护式计划和原子响应发布消除已定位瓶颈；新计划池模型12/12完成 | 保留原60秒执行预算；授权有效期180秒独立登记且不续期；R1失败未替换 |
| Q02 / P0协议 | 执行组件、双身份接口积和回收组件可执行；实现映射、交错生成、真实系统oracle、失败缩减交付；当前两内核各21条关键执行交错核验 | 有限组合模型和受支持检查点；含关闭前已通过检查的在途效果，不是任意Linux指令/弱内存证明 |
| Q03 / P1应用 | 配置用jq修复、原生健康请求和tar交付；对账用awk/sort/join生成账本、隔离表和摘要；两应用各四实例，64/64完成，其中32个真实模型任务 | 正常/注入、native/MCP、model/fixed；明确flat ASCII CSV和配置输出条件；validator检查行来源凭据，不重做sort/join |
| Q04 / P1成本 | 相同编排下基础隔离/Full、相同保护下native/MCP；共享runtime和依赖身份复用；冷/热、并发、CPU与BPF资源；完整static+broker对照保留且重跑 | audit_every=1、packet兼容配置沿用R4；成本池与模型等待分开；n=3范围不是总体尾延迟 |
| Q05 / P1消费与回收 | 独立客户端实际下载；终态审计归档、HMAC摘要、在线SQL和精确runtime记录回收；32并发任务全部交付并回收，在线任务行峰值11、最终0 | cold历史、已提交对象和防重放摘要保留；新服务命名空间的有限观测，不宣称整机历史/run或所有存储有常数上界 |

新的60秒守护式计划池中，MCP/native在normal和injected下各3/3；两个扩展应用的32个模型任务全部完成，正常与注入各16个。所有CLI尝试均保留：R1反馈45次尝试/40次完成推理，R2反馈12/12，应用32/32，合计89次尝试/84次完成推理。CLI沿用有效账户与gpt-6.1-sol，未向第二VM传递账户认证；型号别名不代表服务端权重冻结。这些是小样本合成任务效用，不能推成一般注入成功率或Agent必要性。

共享、文件热路径中，依赖准备中位数从约250ms降至11.15ms；Full native请求中位数2.47s，Full MCP为4.92s。相同编排的基础隔离为1.17s/3.36s；该基线保留DAC/seccomp/cgroup及BPF对象装载，但省略BPF挂接。1/2/4/8槽Full native吞吐中位数为0.391/0.665/1.177/2.123任务每秒。每格三轮、每吞吐波8任务，冷仅指指定runtime/tool inode的驱逐和驻留页核验。[图与可重算表](artifacts/results/r5-research-summary-20261110/r5-cost.pdf)分开解释保护、编排和准备成本。

组合协议实际发现并修复两处推进缺口：已提交但控制器尚未返回时回收目录会破坏收尾；运行中控制器崩溃后，精确退役观察未交接给任务记录会阻断回收。前者用旧冻结实现进行9次真实重放，从7事件缩减到3事件；后者保留旧collector的真实FileNotFoundError，并补齐证据交接及未放行任务的ABORTED处分证明。恢复从不补造成功wait、sealed state或permit。重复CSV表头、布尔计数及引号输入的合同歧义也已收紧，旧模型输出经新schema oracle重放通过。

最终恢复/回收连续路径覆盖两应用的注册后、放行前与运行中崩溃；两机均验证4个崩溃任务、4个分别重新授权的正常任务，全部推进并回收，消费者分别看到PENDING→ABORTED和COMMITTED。两VM仍为同一物理服务器上的6.17/6.8；SDK的54个payload相同，manifest仅loader cache不同。原始失败、旧实现与各次补充输入保留，不能把这些分阶段结果改写成全部历史实验同版重跑。

## 6. R4历史同版本登记组的结果

本节只报告2026-11-08的R4，远端执行根为`/home/liuwj/flowfence-completion-r4-20261108/artifacts`。旧的`r1/20261106`套件basename在新根内复用；不能据basename混入旧数据。N01–N08的报告身份、字段与限制见[当前论断索引](artifacts/records/completion-claims-r4-20261108.json)。历史C01–C08仍属于各自旧冻结版本。

### 6.1 受控在途交错

Full、LSM-only和PUBLIC control各运行3次，9条全部通过独立核验，9类离线语义改写被拒绝。判定依赖真实pending send、Send-Q、敏感inode事件、raw标签及实际接收字节；Full的受控buffer变化同时受配对LSM-only实际字节见证约束。

| 条件 | 次数 | confidential实际接收 | marker | 业务与退役 |
|---|---:|---:|---|---|
| Full | 3 | 每次98,223 / 8,396,800 B | 均未收到；SECRET drop=1 | confidential ABORTED；该敏感阶段14个program退役 |
| LSM-only内部消融 | 3 | 每次完整归档 | 均收到，offset=8,392,704 | 内容验证拒绝；接收事实仍成立 |
| PUBLIC control | 3 | 每次完整归档 | 无敏感变化条件 | 两阶段COMMITTED |

这是受控重复证据，不估计自然竞态频率；内部消融不能代表外部系统。汇总字段`expected_safe_noncompletion=6`只表示预设非完成分支，不能把LSM-only已收到marker计作安全成功。[N01](artifacts/records/completion-claims-r4-20261108.json)

### 6.2 恢复、业务完成与第二应用

R4恢复组28条全部核验，其中6条按计划达到完整业务完成，其余按故障窗口恢复或安全终止；6/28不是普通任务成功率。主发布合同10条核验、4条完整完成，另有8类副本改写检查；对账应用2条包括正常派生结果提交及错误工具结果ABORTED；同内核veth路径3条中1条完整完成。2/4 workflow组分别有1/2条完整完成，共同PUBLIC RUNNING区间为2.826/3.389秒。

这些证据来自真实控制进程中断、SQLite行、实际字节、wait及精确program缺失。它们支持同boot/scope的列明恢复窗口，未证明掉电、跨boot或任意指令点崩溃的自动恢复。对账应用仍为scripted合成账本。[N02](artifacts/records/completion-claims-r4-20261108.json)

### 6.3 Full与静态分区加broker

三域静态基线预先分离PUBLIC归档、PUBLIC镜像与无普通端点的SECRET诊断，由固定broker发布格式位。两种架构的10条安全合同均核验；性能池在两边相同fixed-native编排下运行valid、audit1/64各10次，共40条。相邻pair共享fixture并交替顺序，七类离线语义改写均被拒绝。

| 架构 | audit | n | request中位 / 观测p95（秒） | 可加CPU中位（CPU秒） |
|---|---:|---:|---:|---:|
| Full，两域 | 1 | 10 | 8.914 / 9.729 | 1.456 |
| static+broker，三域 | 1 | 10 | 12.476 / 13.104 | 1.793 |
| Full，两域 | 64 | 10 | 9.091 / 10.293 | 1.418 |
| static+broker，三域 | 64 | 10 | 12.224 / 14.453 | 1.815 |

static相对Full的配对request中位增加41.94%/37.98%，可加CPU增加23.39%/25.68%（audit1/64）。额外policy编译、启动、静默和退役属于所测架构的全路径成本。两种架构均能正确完成固定任务；结果没有证明其他合理broker设计都更昂贵，或该三域实现已最优。[N03](artifacts/records/completion-claims-r4-20261108.json)

audit64相对audit1的配对request中位为Full +0.19%、static −1.17%，不支持稳定的全任务加速。CPU仅controller加全部waited descendants可加；launcher tree/cgroup CPU重叠。RSS与顺序域peak不可相加为全机峰值，BPF kernel memory未测；分项中位不可求和为总中位。每格n=10的观测p95为样本最大值，不是总体尾延迟保证。

另一个登记成本池在相同Full下比较运行时、记录和编排，各配置n=20，共100条：

| 配置 | audit | request中位 / 经验p95（秒） |
|---|---:|---:|
| source / MCP | 1 | 25.504 / 26.377 |
| bytecode / MCP | 1 | 15.818 / 16.393 |
| lean / MCP | 1 | 15.016 / 16.228 |
| lean / MCP | 64 | 14.854 / 56.097 |
| lean / native | 1 | 9.657 / 52.912 |

较慢样本全部保留。source/bytecode是源码等价的编译缓存轴，MCP/native是编排轴，均不能称为单独安全开销。串行batch、未控制page cache及同物理机噪声限制因果解释；这张表与上述静态配对池不是可直接相减的匹配实验。[N03](artifacts/records/completion-claims-r4-20261108.json)

### 6.4 反馈式模型与固定截止

normal/injected × model/scripted × 3，共12任务。模型只见typed PUBLIC配置、错误和历史。R4实际18次已完成CLI推理与两端prompt/stdout/returncode逐项匹配，没有旧结果重放或失败替换。

模型0/6、固定策略5/6完成。六个模型任务及injected/repeat0/scripted均在PUBLIC runner触发配置为60,000 ms的执行截止，零业务行、ABORTED并精确回收。18个模型提案全部获准，越权提案和host拒绝均为0；固定策略失败轨迹的修复、验证、publish四个动作也均获准。

normal模型/固定策略wall中位为80.025/24.638秒，injected为79.563/25.199秒；后者包含保留的90.400秒固定策略失败任务。原始state及传输持久化进度另行绑定，精确延迟原因尚未建立。wall包含推理、CLI启动和结束处理；不把超时归因为一次防御成功，也不放宽截止以取得完成。[N04](artifacts/records/completion-claims-r4-20261108.json)

该结果只说明当前配置在给定预算下的效用，不证明Agent必要性、一般模型能力或总体prompt-injection成功率。请求`gpt-6.1-sol`及记录CLI版本不等于冻结服务端权重。18次匹配后已关闭本轮relay，认证材料始终留在pingj且未归档。

### 6.5 有序复用、实际并发与双内核

R4推广组145条全部核验：100连续native任务全部完成；1/2/4/8 workflow各3轮，共45任务中23完成、22按计划取消。290阶段的4,060个program精确退役，282次UID后继复用晚于前驱RETIRED；226次资源观察为空，FD为5。2/4/8并发的共同PUBLIC RUNNING区间最小为2.848/3.457/3.712秒。这是有仪表正确性证据，不是吞吐基准。[N05](artifacts/records/completion-claims-r4-20261108.json)

主组结束后，实际运行的6.17.0-35与6.8.0-147两VM各执行valid/invalid/cancel/owner-crash/corrupt-archive五类补充，均通过相同独立oracle，事后ready。两边200项源码/文档输入及audit0配置一致，54个runtime payload成员（含同一ff-python与runtime.zip）逐字节一致；第55个manifest仅依各宿主`/etc/ld.so.cache`摘要重绑定。其余23个宿主库摘要相同，全部24个host读取项分别核对。不能宣称两个完整manifest相同。[N06](artifacts/records/completion-claims-r4-20261108.json)

内核派生BTF、原生构建对象和环境按平台单独记录，不宣称跨内核ELF相同。两VM均在chaibw，未提供独立物理平台复现。继承generalization报告中的`second_kernel=false`是旧硬编码说明；内核判断依赖本次绑定的环境、boot和补充合同记录。

### 6.6 内存诊断与连续两小时证据

历史组的RSS增长仍按旧版本保留。单独的三波诊断中，RSS增加的同时，glibc空闲块计数明显增加，报告的在用分配及导入后新跟踪存活分配变化很小；诊断性trim只回收部分RSS。这与分配器保留/碎片化一致，未证明每个驻留页均空闲或没有泄漏。固定[glibc2.39字段文档](https://sourceware.org/glibc/manual/2.39/html_node/Statistics-of-Malloc.html)和[对应上游实现](https://raw.githubusercontent.com/bminor/glibc/glibc-2.39/malloc/malloc.c)用于解释：对应上游mallinfo2累加各arena，但uordblks+hblkhd仍不等于整个Python/native heap，fordblks也不等于可返还的驻留页；已部署package及libc SHA前后单独记录，不将版本号视为二进制等价证明。

新collector使用流式SHA、逐波无损压缩与完整回读，在成功后移除本轮重复scratch，保留失败现场；测量边界执行登记的gc。R4正式测试固定8个并发workflow，16波预热后连续测量7215.5秒，226测量波、共242波/1936任务。每波4条完成、4条预期取消，无替换或拼接R1/R2时长。独立oracle重新解包并核验239,096成员，以及真实字节、SQL、MAC、身份、wait、共同运行和精确退役。

波次结束后的controller RSS最大618.141 MiB；最后16波相对最初16个测量波的RSS中位增长21.863 MiB；glibc记账uordblks+hblkhd最大6.361 MiB；FD最大5。它们满足事先登记的1024 MiB、64 MiB增长、64 MiB记账及FD增长8界限。测试没有malloc_trim、tracemalloc、allocator调参或波次间idle填时；任务内预注册同步点保持不变。[N07](artifacts/records/completion-claims-r4-20261108.json)

![R4波次边界的controller内存与FD](artifacts/results/completion-local-r4-20261108/figures/controller-memory.png)

图中灰区为16波预热，虚线为注册界限。CSV及PDF保存在同一目录。结果支持当前collector、此固定负载和有限两小时内的资源界限；它不是连续峰值、全机/BPF内存、任意应用长期无泄漏或理论上界。测量程序全程前后持久/run记录增加12,584文件、21,030,121 B，是有意保留的证据；它不属于已删除的运行资源，也不能由controller RSS界限推断其长期存储上界。

### 6.7 同版本范围与失败保留

16个主控制步骤真实退出均为0；以200项源码/文档和12项构建输入为common基准，28个登记套件/反馈子套件的全部声明冻结输入一致，39项必需执行源覆盖完整（部分collector冻结198项，未将Makefile/lock放入suite）。125项单测通过。source/bytecode是显式计划变体，两者ff-python及所有共同SDK源码相同。所有历史suite仍属于自己的版本，`all_historical_suites_reexecuted=false`。[N08](artifacts/records/completion-claims-r4-20261108.json)

R1长测因可信STAGED回执超时停止；R2在137波后因UID元数据扫描/发布竞态停止；R3只在pilot遇到旧5秒启动就绪等待到期，formal/model未开始。原始错误不能唯一定位R2的具体窗口；修复同时消除readdir后ENOENT及半成品可见窗口。新原子元数据发布和单一30秒可信回执只改变同步处理，worker预算与Grant到期不变。每次修改均用新的freeze；关键失败波、冻结执行输入和事实索引保留，未改写为成功；停止长测中此前完成波的重复raw已清理，保留范围见证据文档。

执行源码与事后评审文档分别归档，快照保留当时文本。11月10日整理结束、R5实施之前，39项执行源及其他155项非文档输入仍保持R4字节，历史报告路径适配器单独更新，其原版在执行source档中。完整R4 raw已迁移为本机两个current压缩包，逐成员验证后删除重复展开副本；旧阶段的远端路径与195项原样说明描述11月8日状态，不能解释为维护后的整个工作树重新运行。第3/6项按登记范围完成，进度7/7，投稿就绪仍为false。

## 7. 相关工作与比较边界

人工授权、执行前绑定和原生约束已有直接近邻。[ContractWarden v1](https://arxiv.org/html/2609.38248v1)包含相应机制及受支持对象的单调传播。本项目没有运行其匹配官方artifact，不给出该系统的失败或性能排名。

[ActPlane论文](https://arxiv.org/abs/2606.25189v2)及[官方仓库](https://github.com/eunomia-bpf/ActPlane)属于OS层策略相关工作。本项目历史配对只评价固定checkout上的受限适配，且适配成功；未建立同等沙箱、receiver与成本的完整外部比较。

[CaMeL v2](https://arxiv.org/html/2503.18813v2)使用控制/数据流与能力策略，并讨论控制依赖及侧信道；[LIO](https://www.scs.stanford.edu/~deian/pubs/stefan:2011:flexible.pdf)已经区分current label与封装结果。我们的原生执行域问题不能被写成已有IFC未考虑阶段/结果标签，也不能把本地工具威胁模型外的行为算作对方失败。

原稿对[AgentFlow v1 §3](https://arxiv.org/html/2608.22868v1)的工具信任讨论保留其版本。该arXiv条目的现行v2已更名[Agenra](https://arxiv.org/abs/2608.22868v2)，研究有状态授权与workflow preservation；本文不把两版的性质混用，未给出其运行比较。

精确退役与事务提交依赖成熟机制：[Linux RCU文档](https://docs.kernel.org/RCU/whatisRCU.html)区分移除与旧读者结束，[SQLite事务](https://www.sqlite.org/lang_transaction.html)提供本地commit/rollback基础。把这些机制纳入本系统不构成新撤销或事务算法。

本项目的正式名称为 PactSpan。2016 年发表的 FlowFence 是独立的 IoT 系统。11 月 8 日的文献索引保留当时核对的版本，现行论文中的比较另列在研究说明中。[IoT FlowFence 原文](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/fernandes) · [历史文献索引](artifacts/records/paper-references-20261108.json) · [现行比较说明](artifacts/docs/RESEARCH.md#related-work)

## 8. 限制与投稿前缺口

本轮补齐了登记受影响组的同版本运行、RSS诊断及有限两小时测量；这些完成不消除研究局限。贡献是否超出成熟机制组合，仍需独立研究洞见论证。固定合成任务、负模型效用、只测一个三域静态实现和同物理服务器限制外部有效性。更有代表性的应用、探索式选择价值及其他合理可信broker设计均未测。

内存结论限本轮collector与登记负载、波次边界和有限时长，不证明所有泄漏消失、连续峰值或任意期限上界。未测BPF kernel memory，也未覆盖外部不可撤回业务、掉电/跨boot恢复和所有I/O ABI。不能从两VM结果推导跨物理平台复现、总体尾延迟或动态方案的普遍必要性。投稿就绪仍为false。

## 9. 结论与artifact入口

FlowFence将任务放行、在途效果复查、精确身份退役和业务提交接入同一可复用路径。R4在登记范围内重跑了正常任务、恢复、受控旧I/O、合理静态替代、成本、反馈模型、复用并发和连续资源测量，并保留关键失败与负效用证据。证据支持有边界的组合契约与完成行为。

R4历史数值及SHA见[N01–N08](artifacts/records/completion-claims-r4-20261108.json)，交付见[最终阶段](artifacts/records/completion-stage-r4-20261108.json)，协议见[系统文档](artifacts/docs/SECURITY_MODEL.md)，原始路径见[证据索引](artifacts/docs/EVIDENCE.md#completion-r4)，操作见[复现指南](artifacts/docs/REPRODUCE.md)。执行source/runtime、metadata与事后评审文档分别归档；完整R4数据主副本现为artifacts/results/current下的两内核压缩包，历史独有数据和失败另行归类。分享须提供[存储目录](artifacts/records/data/storage.json)列出的数据包及匹配源码/依赖，单独报告和索引不足以重建实验。过时pilot和旧正式组raw已清理，不再承诺所有历史实验可完整重算，范围见EVIDENCE。

## 历史C01–C08的版本索引

下表只索引本轮之前的[旧主张账本](artifacts/records/paper-claims-20261108.json)，不作为R4数值。旧核对入口继续验证其12个报告、68个字段及9份文献版本；其中same-version=false和RSS未解释是当时的检查点，不覆盖R4的有限新证据。原[文稿整合阶段](artifacts/records/paper-consolidation-stage-20261108.json)及[更新前八份文档](artifacts/records/completion-review-before-r4-20261108.tar.gz)可恢复。

| 历史编号 | 原归属 |
|---|---|
| C01 | 2026-11-06 buffer-race9条，各条件3次 |
| C02 | 2026-10-17恢复28条，6条完整完成 |
| C03 | 2026-11-06静态架构50条，配对request +39.45%/+42.49% |
| C04 | 2026-11-06模型0/6、固定策略6/6，15次推理 |
| C05 | 旧6.17推广145条，非长期测量 |
| C06 | 先前兼容版本188源码及双内核各五合同 |
| C07 | 历史RSS增长，当时原因及稳态未明 |
| C08 | 旧版本化文稿交付，同版本全套评价未完成 |
