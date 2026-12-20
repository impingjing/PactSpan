# PactSpan

> **Preserving Task Authorization from Native Execution to Result Delivery**
> （从原生执行到结果交付，全程保持任务授权）

PactSpan 是一个系统安全 / 形式化方法交叉方向的研究项目，配套论文以匿名形式投稿至 **USENIX Security 2027**。本仓库公开论文源码、逐项可核验的实验结果与离线复现脚本，目标是把论文里的每一个结论都落到可重算的原始记录上。

---

## 一、功能与研究问题

考虑这样一个场景：一个 agent 被要求修复 Nginx 超时、通过 TLS 检查当前配置、并把测试过的配置归档交付给操作员。原生 worker 提交一个经过认证的健康检查，broker 已经接受了这个请求——就在这时操作员取消了任务。检查可能取消之后才被服务收到；内核可能已经准备好停止 worker，而收件人还没有拿到归档。**每个组件都必须判断：在操作员最初授予的权限下，自己现在还能做什么。**

现有的隔离与审计机制无法完整回答这个问题。PactSpan 把操作员签署的**任务效果契约（task effect contract）**编译到整条执行链路上，主要能力包括：

- **原生约束**：用 eBPF（基于 `libbpf-bootstrap`）把放行动作、在途效果复查、身份退役接入同一条可复用路径；native 与 MCP 两种入口共享内核侧执行。
- **类型化服务请求 + broker 认证**：敏感读（如服务私钥）由 broker 保留认证，原生 worker 只能拿到不透明的句柄；工作区快照中查不到完整令牌或私钥明文。
- **不可变结果 + 接收端裁决**：结果作为不可变候选提交，由独立收件人依据请求回执与契约裁决放行 / 取消 / 退役，并支持提交后与实际消费的核对。
- **精确身份退役与持久移交**：把结果交付与 UID 的下一次使用解耦；允许移交的契约可接受受信回收者的持久退役凭据，在旧内核对象精确退役前仍保留旧 UID；要求精确退役的契约则等待退役完成后才签发许可。
- **有界模型检查**：对已批准效果、公开选择与收件人观测，检查生命周期安全（safety）与条件进展（conditional progress），覆盖任意有限故障前缀的公平后缀。
- **可核验的实验证据**：在 Linux 6.17 与 6.8 双内核上，围绕 Nginx 部署与 SQLite 对账两类真实应用，保留成本、时序、失败与负效用证据；论文每个数值都能从冻结档案重算。

---

## 二、仓库结构

| 路径 | 内容 |
| --- | --- |
| `latex/` | 论文源码（`latex/usenixsecurity2027.tex`）与图表宏 |
| `paper-support/` | 论文数值复核脚本、逐项 `check_*.py` 校验器与实验数据 `data/`（CSV） |
| `artifacts/` | 实验档案：冻结清单、结果 `results/`、记录 `records/`、文档 `docs/`（`REPRODUCE.md`、`EVIDENCE.md`、`SECURITY_MODEL.md`） |
| `libbpf-bootstrap/` | eBPF 程序与内核侧实现所依赖的引导代码 |
| `related-works/` | 相关工作笔记 |

> `artifacts/` 与 `libbpf-bootstrap/` 在仓库中记录为指向特定 commit 的 **gitlink**，且本仓库未提供 `.gitmodules`。克隆后这两个目录不会自动填充；其中 `libbpf-bootstrap` 对应上游 <https://github.com/libbpf/libbpf-bootstrap>，`artifacts/` 为受限实验档案，完整原始数据需向作者申请读取权限（见下文「数据说明」）。

---

## 三、安装与环境准备

本项目是论文 artifact，而非传统应用，"安装"即准备复现环境：

```bash
# 1. 克隆仓库
git clone https://github.com/impingjing/PactSpan.git
cd PactSpan

# 2. 准备 Python 依赖（实测 Python 3.13）
python3 -m pip install pymupdf          # check_manuscript.py 读取 PDF
python3 -m pip install matplotlib==3.10.8   # 仅重生成图时需要

# 3. 可选：编译论文需要 LaTeX + latexmk（含 usenix 宏包）
```

核心复核脚本 `paper_evidence.py` 与 `check_*.py` 只依赖 Python 标准库，**无需安装依赖即可运行**；PyMuPDF 与 matplotlib 分别只在校验 PDF、重绘图像时用到。

---

## 四、使用方法 / 复现论文结果

### 4.1 离线数值复核（无需原始档案）

```bash
python3 -B paper-support/paper_evidence.py
```

该命令检查稿件输入是否与冻结报告一致，可按章节拆分：

```bash
python3 -B paper-support/paper_evidence.py --section mechanisms   # 可选 cost / applications / utility / validation / all
```

### 4.2 从原始档案重算（需读取权限）

```bash
python3 -B paper-support/paper_evidence.py --from-raw
```

从执行记录、消费者数据与模型来源重算冻结报告，并逐项比对论文所用数值与逐次时序。部分档案需要所有者读取权限；没有权限时请退回到 4.1。

### 4.3 逐项核验

`paper-support/` 下每个 `check_*.py` 对应论文的一项主张（如 `check_retirement_callbacks.py`、`check_payment_references.py`、`check_release_decisions.py`），可单独运行以核验某一份原始记录。实验数据的离线复核步骤见 `artifacts/docs/REPRODUCE.md`，证据索引见 `artifacts/docs/EVIDENCE.md`。

### 4.4 重绘图像（需 matplotlib 3.10.8）

```bash
python3 -B paper-support/plot_measurements.py
```

### 4.5 编译与校验论文

```bash
# 编译
latexmk -cd -pdf -outdir=/tmp/pactspan-paper latex/usenixsecurity2027.tex

# 编译并校验正文结尾与所有图表（保留 TeX 源与日志）
python3 paper-support/check_manuscript.py --work-dir /tmp/pactspan-check
```

---

## 五、数据说明

- `paper-support/data/` 下的 CSV 是论文直接引用的逐次实测数据（部署见证、回执流、支付引用、逐代退役、成本分布、模型结果等），可公开离线复核。
- `artifacts/results/` 与 `artifacts/records/` 保存冻结版本的原始运行与核验 JSON；主张账本见 `artifacts/records/final-custody-research-claims-20261122.json`。
- 部分路径需要所有者读取权限；历史归档与当前冻结版本的适用范围见 `artifacts/docs/EVIDENCE.md`，安全模型见 `artifacts/docs/SECURITY_MODEL.md`。

---

## 六、注意事项

- **匿名投稿**：论文当前为 USENIX Security 2027 匿名投稿，本 README 与论文保持一致，不披露作者身份；评审期间请勿在提交材料中解除匿名。
- **受限档案**：`artifacts/` 的完整数据与源码/依赖需匹配才能重建实验，单独报告或索引不足以复现；公开分享请遵循 `artifacts/records/data/storage.json` 列出的数据包范围。
- **依赖版本**：图像逐字节比对使用 matplotlib 3.10.8；PF 校验使用 PyMuPDF。版本偏差可能导致 PDF 字节比对失败。
- **许可**：本项目采用 MIT License（见 `LICENSE`），版权方署名 "The PactSpan Authors" 以保持论文匿名；第三方组件（如 Feather 图标、libbpf-bootstrap）保留各自原始许可。

---

## 七、论文

**PactSpan: Preserving Task Authorization from Native Execution to Result Delivery** — USENIX Security 2027（匿名投稿）。

编译产物与核验入口见上文「编译与校验论文」；论文中的复现说明见 `latex/usenixsecurity2027.tex` 结尾。
