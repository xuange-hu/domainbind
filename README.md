# domainbind


[![ci](https://github.com/xuange-hu/domainbind/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/domainbind/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/domainbind/releases/tag/v1)

**CVE-2026-136998:批准域名被记录了,却从未真正检查,换一个注入域就能把真实 API key 送出去。domainbind 专查「记录但未执行」的域名绑定。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd domainbind
python -m pip install "domainbind @ git+https://github.com/xuange-hu/domainbind@v1"
python -m domainbind --binding config/binding.json
python -m domainbind --binding config/binding.json --format json
python -m domainbind --binding config/binding.json --fail-on critical
```

第一条命令输出：

```text
domainbind report
  scanned   : 3
  findings  : 4
  [critical] DB001 binding.json:1 approved domain not enforced
             evidence: domain=api.github.com approved=true enforced=false
  [critical] DB002 binding.json:2 key sent to unapproved domain
             evidence: domain=api.github.com.evil.test approved=['api.github.com', 'api.openai.com', 'github.com']
  [high    ] DB004 binding.json:3 key sent with no domain
             evidence: key_sent=true domain=''
  [medium  ] DB003 binding.json:2 domain suffix confusion
             evidence: domain=api.github.com.evil.test contains=api.github.com
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| DB001 | critical | domain is recorded as approved but enforcement flag is false |
| DB002 | critical | a credential was transmitted to a domain outside the approved set |
| DB003 | medium | target contains an approved domain as a non-suffix substring |
| DB004 | high | credential transmission record has no destination domain |

## 设计要点

- Recorded approval is not enforcement; the tool requires an explicit enforced flag to treat a binding as real.
- Domain normalization strips scheme, port, path and trailing dot before comparison, closing formatting bypasses.
- Suffix confusion is detected by containment without a proper subdomain relationship, catching github.com.evil.test.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026 热点：CSA 简报记录 Docker Sandboxes 0.43.0–0.54.x 凭证域绑定失效（CWE-863）,影响 Anthropic/OpenAI/GitHub 等 13 个内置服务。egressledger 记出口,domainbind 验绑定是否生效。

## 许可

MIT — xuange-hu
