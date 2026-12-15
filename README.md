# home-ip-autoupdate

双数据源自动更新的纯净家庭 IP 落地池，供 Mihomo / Clash Meta 使用。

## 两套后台

1. **Cloudflare Worker**（`worker/`）：实时生成日本、韩国、美国落地 provider。
   - `GET /sub?cc=JP&n=30&token=...`
   - `GET /status?cc=JP&token=...`
   - `SUB_TOKEN` 必须设置为 Worker secret；未设置时接口关闭。
2. **GitHub Actions**（`.github/workflows/update.yml`）：每小时生成
   `dist/jp.yaml`、`dist/kr.yaml`、`dist/us.yaml` 并提交回仓库。

## 纯净门槛

- 数据源：VPN Gate 公开志愿者节点（GitHub 镜像优先，校验 SHA-256；官方接口兜底）。
- 只保留 TCP OpenVPN，排除 `public-vpn` 公共中继。
- OpenVPN remote 必须与被检测 IP 完全一致。
- 每个候选都在 ip.xbuding.com 检测：风险 ≤36%、住宅/ISP 类型，
  排除 Mobile、Hosting、IDC、Business、Education。
- 某国本轮没有纯净节点时保留上一版文件，不用空池覆盖可用池。
- 节点名带纯净度，例如 `JP纯净98-...` 表示风险 2%。

## 主配置

`scripts/build_master.py` 把两套后台与现有机场前置、已验证种子节点合并成
只导入一次的主配置：

- 前置机场每小时自动更新，内置节点兜底。
- Worker 落地 provider 每 30 分钟更新，GitHub 落地 provider 每小时更新。
- 落地 provider 通过前置组拉取，并用 `override.dialer-proxy` 自动挂到前置组后。
- 日本、韩国、美国分别 fallback，死节点自动跳过。

主配置含机场订阅地址与 Worker token，**不得提交到公开仓库**。

## 安全边界

落地节点是志愿者家庭电脑，可能随时下线或换 IP。注册、登录时手动固定一个
节点全程不要切换；重要账号、密码和支付不要走这条线。
