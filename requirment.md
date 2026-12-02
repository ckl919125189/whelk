请实现一个纯函数，汇总一次发布的安全扫描结果，给出可解释的发布建议。无需编写源码扫描器、反汇编器、镜像扫描器或日志采集器；题目中的四类检测结果已经由上游系统结构化提供。无需连接外部服务或真正阻断发布。

## 背景

一个服务在发布前会接受四类安全监测：

- `SOURCE`：源码中的硬编码凭据、危险调用等；
- `BINARY`：编译后二进制中的危险符号、嵌入内容等；
- `IMAGE`：容器镜像中的漏洞、配置风险等；
- `LOG`：构建或试运行日志中的敏感信息输出等。

同一风险可能同时出现在源码和镜像中。扫描器也可能尚未上报、执行失败，或上报了旧构建的结果。请只根据**当前构建**的可信结果作出决定，不能把未完成的扫描当作安全通过。

## 输入与业务规则

输入包含 `build_id` 和 `scan_reports`。每条报告包含 `source`、`build_id`、`status`（`SUCCESS` 或 `FAILED`），成功报告还包含 `findings`。每条发现包含 `rule_id`、`fingerprint`、`severity`（`CRITICAL`、`HIGH`、`MEDIUM`、`LOW`）和 `evidence_ref`；可能还包含 `raw_excerpt` 等敏感原文。`evidence_ref` 是上游提供的、已脱敏的定位标识；本题不要求验证其格式。

1. 必须覆盖 `SOURCE`、`BINARY`、`IMAGE`、`LOG` 四类扫描。先忽略 `build_id` 与当前构建不一致的报告，再逐类检查：没有当前报告为 `MISSING`；有多条当前报告为 `CONFLICT`；恰好一条则沿用其 `SUCCESS` / `FAILED` 状态。即使有一类不可用，仍处理其他类的有效发现。
2. 只有状态为 `SUCCESS` 的**唯一当前报告**中的发现可参与风险汇总。按 `(rule_id, fingerprint)` 去重，包括同一报告内部和不同来源之间；去重后保留最高严重级别、去重后的来源列表和证据定位标识列表。不同 `rule_id` 的发现不得仅凭相同指纹合并。
3. 每条汇总风险的动作：`CRITICAL` 或 `HIGH` → `BLOCK`；`MEDIUM` → `REVIEW`；`LOW` → `PASS`。但只要某条风险的来源包括 `LOG` 且 `rule_id` 为 `SECRET_IN_LOG`，即使标为 `LOW`，也必须 `BLOCK`。
4. 整体决定按优先级选取：任一 `FAILED` / `CONFLICT` 扫描或任一 `BLOCK` 风险 → `BLOCK`；否则，任一 `MISSING` 扫描 → `WAIT`；否则，任一 `REVIEW` 风险 → `REVIEW`；否则 → `PASS`。这四个决定是发布建议，不需要实际执行发布。
5. 输出应包含整体决定、四类扫描状态、去重后的风险及其动作，以及能解释 `BLOCK` / `WAIT` / `REVIEW` 的结构化原因。四类扫描按上文固定顺序输出；风险按 `(rule_id, fingerprint)` 排序；同一风险的来源按固定扫描顺序、`evidence_refs` 按字典序排列，确保相同输入得到确定结果。
6. **不得在输出中回显 `raw_excerpt` 或其他原始日志内容**；日志风险仅用已脱敏的 `evidence_ref` 定位。除上述规则外，遇到格式错误等输入时，请说明处理假设，且不要将无法确认安全的输入判为 `PASS`。

## 输入示例（JSON）

```json
{
  "build_id": "rel-42",
  "scan_reports": [
    {
      "source": "SOURCE", "build_id": "rel-41", "status": "SUCCESS", "findings": []
    },
    {
      "source": "SOURCE", "build_id": "rel-42", "status": "SUCCESS",
      "findings": [
        {
          "rule_id": "HARDCODED_SECRET", "fingerprint": "secret-1", "severity": "HIGH",
          "evidence_ref": "src/config.py:12", "raw_excerpt": "<sensitive source excerpt>"
        }
      ]
    },
    {
      "source": "BINARY", "build_id": "rel-42", "status": "SUCCESS",
      "findings": [
        {
          "rule_id": "UNSAFE_FUNCTION", "fingerprint": "binary-1", "severity": "MEDIUM",
          "evidence_ref": "bin/app:0x120"
        }
      ]
    },
    {
      "source": "IMAGE", "build_id": "rel-42", "status": "SUCCESS",
      "findings": [
        {
          "rule_id": "HARDCODED_SECRET", "fingerprint": "secret-1", "severity": "MEDIUM",
          "evidence_ref": "image:layer-3"
        }
      ]
    },
    {
      "source": "LOG", "build_id": "rel-42", "status": "SUCCESS",
      "findings": [
        {
          "rule_id": "SECRET_IN_LOG", "fingerprint": "log-secret-1", "severity": "LOW",
          "evidence_ref": "event:8cf2", "raw_excerpt": "<sensitive log excerpt>"
        }
      ]
    }
  ]
}
```

## 函数签名与输出格式

使用 Python 实现：

```python
def evaluate_security(payload: dict) -> dict:
    """汇总当前构建的安全监测结果并返回发布建议。"""
```

上述输入的一种合格输出：

```json
{
  "decision": "BLOCK",
  "scans": [
    {"source": "SOURCE", "status": "SUCCESS"},
    {"source": "BINARY", "status": "SUCCESS"},
    {"source": "IMAGE", "status": "SUCCESS"},
    {"source": "LOG", "status": "SUCCESS"}
  ],
  "risks": [
    {
      "rule_id": "HARDCODED_SECRET", "fingerprint": "secret-1", "severity": "HIGH",
      "sources": ["SOURCE", "IMAGE"],
      "evidence_refs": ["image:layer-3", "src/config.py:12"],
      "action": "BLOCK"
    },
    {
      "rule_id": "SECRET_IN_LOG", "fingerprint": "log-secret-1", "severity": "LOW",
      "sources": ["LOG"], "evidence_refs": ["event:8cf2"], "action": "BLOCK"
    },
    {
      "rule_id": "UNSAFE_FUNCTION", "fingerprint": "binary-1", "severity": "MEDIUM",
      "sources": ["BINARY"], "evidence_refs": ["bin/app:0x120"], "action": "REVIEW"
    }
  ],
  "reasons": [
    {"code": "HIGH_SEVERITY", "rule_id": "HARDCODED_SECRET", "fingerprint": "secret-1"},
    {"code": "SECRET_IN_LOG", "rule_id": "SECRET_IN_LOG", "fingerprint": "log-secret-1"},
    {"code": "REVIEW_REQUIRED", "rule_id": "UNSAFE_FUNCTION", "fingerprint": "binary-1"}
  ]
}
```

`reasons` 的具体字段可合理调整，但必须能定位触发原因的扫描来源或风险键；上述示例按风险排序列出了所有需要关注的原因，即使整体已被阻断，也保留其他风险信息。扫描异常可使用 `SCAN_FAILED`、`SCAN_CONFLICT`、`SCAN_MISSING` 等稳定原因码。

## 交付要求

- 使用python实现这个纯函数
- 实现 `evaluate_security`，使用mock数据
- 提供必要的单元测试，至少覆盖：旧构建结果忽略；四类扫描中的缺失、失败与冲突；跨来源去重及严重级别取最高；`SECRET_IN_LOG` 覆盖低严重级别；决定优先级；输出不泄露原始日志。
