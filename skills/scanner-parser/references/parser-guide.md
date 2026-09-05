# 解析指南（Parser Guide）

> 本文件定义 nmap / nuclei 输出如何映射到统一的 findings schema。解析规则要稳定可复现，不能靠猜。

## 一、输出 schema（与 report-generator 对齐）

scanner-parser 的输出是 findings JSON，字段与 `pentest-report-generator` 的输入完全一致，可直接喂给报告生成器。

| 字段 | 来源 | 说明 |
|------|------|------|
| authorization | 用户提供的授权上下文 | 缺则先询问（Gate 1） |
| findings[].id | 生成 | F-001、F-002 顺序编号 |
| findings[].name | nuclei 模板名 / 人工命名 | 用什么工具扫的、扫到什么 |
| findings[].location | nuclei `matched-at` / nmap host:port | 精确到 URL 或 IP:端口 |
| findings[].severity | nuclei `info.severity` 映射 | 见下方映射表 |
| findings[].cvss | 仅当工具输出含 CVSS | **绝不自行估算**（见 risk-rater 的教训） |
| findings[].evidence | `matched-at`、`extracted-results`、响应摘要 | 脱敏后放入 |
| scope.assets | nmap 解析结果 | host:port 列表 |

## 二、nmap 解析规则

### 识别结构

```
Nmap scan report for 10.20.33.41
Host is up (0.045s latency).

PORT     STATE    SERVICE    VERSION
22/tcp   open     ssh        OpenSSH 7.4
80/tcp   open     http       nginx 1.16.1
443/tcp  open     https      nginx
8080/tcp filtered http
```

解析要点：
1. **`Nmap scan report for X`** 行 → 主机地址
2. **`PORT` 表** → 每行一个端口：`端口/协议 状态 服务 版本`
3. **`open` 状态**才进入资产清单；`filtered`/`closed` 不收录
4. **服务版本**（如 `nginx 1.16.1`）保留，但**不据此断言漏洞**——版本号只是线索

### nmap 输出什么、不输出什么

- **输出**：主机清单、开放端口、服务、版本 → 写入 `scope.assets`
- **不输出**：漏洞判定。开放端口 ≠ 漏洞。除非另有验证证据，nmap 结果不产生正文 findings

### 常见陷阱

- 同一主机多次扫描结果 → 去重合并
- `-sV` 版本探测可能误报版本 → 标注 `版本待人工确认`，不据此定级
- 端口扫描结果里出现的内网 IP → 按 evidence-sanitizer 规则脱敏

## 三、nuclei jsonl 解析规则

### 识别结构

每行一个 JSON 对象，核心字段：

```json
{"template-id":"CVE-2021-44228","info":{"name":"Log4j RCE","severity":"critical"},"matched-at":"https://10.20.33.41:8443/","matcher-status":true,"extracted-results":["..."]}
```

| 字段 | 用途 |
|------|------|
| template-id | 模板标识，可关联到已知 CVE |
| info.name | 发现名称（进 findings[].name） |
| info.severity | info/low/medium/high/critical |
| matched-at | 命中位置（进 location） |
| matcher-status | **true 才是发现，false 要丢弃** |
| extracted-results | 提取内容（敏感则脱敏） |

### 严重程度映射

| nuclei 原始值 | 映射为 |
|-------------|--------|
| info | 信息级（入附录，不入正文） |
| low | 低危 |
| medium | 中危 |
| high | 高危 |
| critical | 严重 |

### 过滤与去重

1. `matcher-status: false` 的行**不是发现**，丢弃
2. 同一 template-id + 同一 matched-at 多次命中 → 合并为一条
3. `info` 级别的模板（纯版本探测、无实际风险）→ 移入附录，标注 `[信息]`
4. 相邻主机上同一模板的批量命中 → 保留有代表性的 1 条，其余注明"共 N 台受影响"

## 四、合并 nmap + nuclei

- nuclei 命中的 URL/IP 通常是 nmap 发现的开放端口之一 → 用 nmap 资产清单做交叉验证
- nuclei 报告了但 nmap 没扫到的端口 → 保留并提示"该端口未在 nmap 结果中，建议复核"
- 输出时 `scope.assets` 用 nmap 结果填充，`findings` 主要来自 nuclei

## 五、合规约束

- **不编造**：工具没输出的 CVE、CVSS、impact，一律不写。nuclei 输出含 CVE 编号才引用
- **不估算 CVSS**：需要分数时走 `pentest-risk-rater` 的 `cvss4_score.py`；输出 JSON 的 cvss 字段留空即可（validate.py 已支持可选）
- **脱敏**：`extracted-results` 和响应里可能含 Cookie、Token、内网 IP → 按 evidence-sanitizer 规则处理
- **授权**：解析前确认目标在授权范围内
- **扫描命中 ≠ 漏洞证实**：nuclei 模板命中只是机器判定。critical/high 发现如需作为报告正文证据，应在 evidence 中补充手工验证数据（请求/响应、时间差）；仅有 matcher-status 时标注 `[待人工验证]`，避免将扫描器输出直接等同于已证实漏洞
