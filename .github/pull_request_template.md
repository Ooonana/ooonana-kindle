<!-- 中文、英文都可以 / Either language is fine -->

## 改了什么 / What changed



## 为什么 / Why

<!-- 依据是什么：实测、日志、规范、上游的做法。推断和实测分开写。 -->
<!-- The evidence: measurements, logs, specifications, what upstream does. Keep inference and measurement apart. -->



## 验证到哪一步 / How far it was verified

- [ ] 已获准的标准 GitHub 托管 CI 通过（记录运行编号、准确提交、通过/失败/未运行项） / authorized standard GitHub-hosted CI passed (run ID, exact commit, pass/fail/not-run counts)
- [ ] 需要原生构建或平台验证的部分已按 HQ 单独批准验证；未验证的明确标注 / native/platform validation separately approved by HQ and actually performed, or explicitly marked pending
- [ ] 真机验收单独授权并完成（机型、版本、证据）；未运行则明确说明 / separately authorized device acceptance performed (model, build, evidence), otherwise explicitly not run

## 检查 / Checklist

- [ ] 零支出约束、冻结分支、隐私和生产启用限制均保留 / strict $0 constraints, frozen refs, privacy and production activation barriers preserved
- [ ] 区分源码检查、宿主测试、SDK 编译、平台编译和真机证据 / distinguish source review, host tests, SDK compile, platform compile and device evidence

- [ ] 改了一种语言的文档，另一种也改了 / a document changed in one language is changed in the other
- [ ] 补丁系列只追加，已有的补丁没有改 / the patch series was only appended to
- [ ] framework 资源只改值、不加新名字 / framework resources: values changed, no new names
- [ ] 没有设备专属数据：序列号、MAC、Wi‑Fi 名称、波形、校准 / no device-specific data: serial numbers, MACs, Wi-Fi names, waveforms, calibration
- [ ] 新机型：只加了这个机型自己的东西（见 CONTRIBUTING「移植到其他机型」）/ a new model: only what belongs to that model was added (CONTRIBUTING, "Porting to another model")
