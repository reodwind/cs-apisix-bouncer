# CrowdSec APISIX 插件

CrowdSec APISIX 插件是一个基于 Apache APISIX 的安全防护插件，集成 CrowdSec 特征引擎，支持 IP/路径/域名本地拦截、LAPI 查询和 AppSec 深度检测。

## 功能特性

- 多模式支持（`live` / `stream` / `cache`）
- 本地 `allowlist`/`blocklist`（IP/CIDR、域名、路径）
- LAPI 远程决策 + STREAM 增量同步 + 本地缓存优化
- AppSec 深度检测（HTTP 载荷扫描，支持请求体）
- 真实 IP 提取（多 Header + 方向 + 索引）
- 拦截动作：`exit` / `internal_redirect` / `redirect`

## 目录结构

- `crowdsec.lua`：插件入口，部署连线路由（`check_schema`、`rewrite`、`access`、`preread`）
- `crowdsec/init.lua`：核心策略、缓存与 Stream 定时同步
- `crowdsec/api.lua`：CrowdSec 接口调用（Live / Stream / AppSec）
- `crowdsec/schema.lua`：插件配置 schema
- `crowdsec/ip_extractor.lua`：真实 IP 提取规则
- `apisix/`：APISIX 配置与示例 YAML

## 安装与启用

1. 将插件文件放入 APISIX 插件目录（`apisix/plugins/crowdsec`）
2. `config.yaml` 中启用插件：

```yaml
plugins:
  - crowdsec
```

3. 重启或 reload APISIX

```bash
apisix stop && apisix start
# 或
apisix reload
```

## 元数据（plugin_metadata）

通过 Admin API 配置全局 CrowdSec 连接：

```bash
curl -X PUT http://127.0.0.1:9180/apisix/admin/plugin_metadata/crowdsec \
  -H "X-API-Key: your_admin_key" \
  -H "Content-Type: application/json" \
  -d '{
    "lapi_url": "http://127.0.0.1:8080",
    "api_key": "YOUR_CROWDSEC_API_KEY",
    "sync_interval": 60
  }'
```

参数说明：
- `lapi_url`：CrowdSec LAPI 地址（必需）
- `api_key`：CrowdSec API 密钥（必需）
- `sync_interval`：stream 模式下同步间隔，最小 10

## apisix-config.yaml 中插件元数据配置示例

以 APISIX k8s GatewayProxy 方式配置：

```yaml
apiVersion: apisix.apache.org/v1alpha1
kind: GatewayProxy
metadata:
  name: apisix-config
  namespace: apisix
spec:
  provider:
    controlPlane:
      auth:
        adminKey:
          value: key
        type: AdminKey
      service:
        name: apisix-admin
        port: 9180
    type: ControlPlane
  pluginMetadata:
    crowdsec:
      lapi_url: http://crowdsec-service.waf.svc.cluster.local:8080
      api_key: key
      sync_interval: 60
```

上述 `pluginMetadata.crowdsec` 在 APISIX 启动后会被插件读取作为全局配置。

## Admin API 插件配置示例

如需通过 APISIX Admin API 配置或更新插件元数据：

```bash
curl -X PUT http://127.0.0.1:9180/apisix/admin/plugin_metadata/crowdsec \
  -H "X-API-Key: your_admin_key" \
  -H "Content-Type: application/json" \
  -d '{
    "lapi_url": "http://127.0.0.1:8080",
    "api_key": "YOUR_CROWDSEC_API_KEY",
    "sync_interval": 60
  }'
```

可以先查看当前元数据：

```bash
curl -X GET http://127.0.0.1:9180/apisix/admin/plugin_metadata/crowdsec \
  -H "X-API-Key: your_admin_key"
```

然后设置路由或 GlobalRule 插件配置：

```bash
curl -X PUT http://127.0.0.1:9180/apisix/admin/routes/1 \
  -H "X-API-Key: your_admin_key" \
  -H "Content-Type: application/json" \
  -d '{
    "uri": "/api/*",
    "plugins": {
      "crowdsec": {
        "mode": "stream",
        "rejection": {
          "action": "exit",
          "status": 403,
          "message": "Access denied by CrowdSec"
        },
        "allowlist": {
          "ips": ["192.168.1.0/24"]
        },
        "blocklist": {
          "paths": ["/.git", "/admin"]
        }
      }
    },
    "upstream": {
      "type": "roundrobin",
      "nodes": {"127.0.0.1:8080": 1}
    }
  }'
```

## 插件参数快速参考（可选值选择）

| 参数 | 类型 | 默认值 | 说明 | 可选值 |
| ---- | ---- | ------ | ---- | ------ |
| `mode` | string | live | LAPI 查询模式 | live / stream / cache |
| `fallback_remediation` | string | ban | LAPI/AppSec 失败回退策略 | ban / captcha / bypass |
| `live_config.cache_ttl` | integer | 300 | 本地缓存时间（秒） | 任意正整数 |
| `live_config.fallback_open` | boolean | true | LAPI 查询异常是否放行 | true / false |
| `appsec.enabled` | boolean | false | 是否启用 AppSec 检测 | true / false |
| `appsec.appsec_url` | string | - | AppSec 服务地址 | http(s) URL |
| `appsec.fallback_open` | boolean | true | AppSec 请求失败是否放行 | true / false |
| `appsec.req_body_inspection` | boolean | false | 是否检查请求体 | true / false |
| `rejection.action` | string | exit | 拦截动作 | exit / internal_redirect / redirect |
| `rejection.status` | integer | 403 | exit 模式下 HTTP 状态码 | 200-599 |
| `rejection.message` | string | Access denied by CrowdSec | 拦截消息 | 任意字符串 |
| `rejection.redirect_uri` | string | - | 需要重定向时的目标 URI | 任意 URI |
| `real_ip.enabled` | boolean | false | 是否启用真实 IP 提取 | true / false |
| `real_ip.headers` | array | ["CF-Connecting-IP", "True-Client-IP", "X-Forwarded-For"] | 真实 IP 来源 Header 列表 | 1+ 字符串 |
| `real_ip.direction` | string | left | 解析 X-Forwarded-For 时方向 | left / right |
| `real_ip.index` | integer | 1 | 解析 X-Forwarded-For 的索引 | 正整数 |
| `allowlist.ips` | array | [] | 白名单 IP/CIDR | 1+ IP/CIDR |
| `allowlist.domains` | array | [] | 白名单域名 | 1+ 域名 |
| `allowlist.paths` | array | [] | 白名单路径 | 1+ 路径 |
| `blocklist.ips` | array | [] | 黑名单 IP/CIDR | 1+ IP/CIDR |
| `blocklist.domains` | array | [] | 黑名单域名 | 1+ 域名 |
| `blocklist.paths` | array | [] | 黑名单路径 | 1+ 路径 |

## 插件配置（Route/Service/GlobalRule）

```yaml
plugins:
  crowdsec:
    mode: "live" # live|stream|cache
    fallback_remediation: "ban" # ban|captcha|bypass
    live_config:
      cache_ttl: 300
      fallback_open: true
    appsec:
      enabled: false
      appsec_url: "http://crowdsec-appsec-service.waf.svc.cluster.local:7422"
      fallback_open: true
      req_body_inspection: false
    rejection:
      action: "exit" # exit|internal_redirect|redirect
      status: 403
      message: "Access denied by CrowdSec"
      redirect_uri: "@waf"
    real_ip:
      enabled: false
      headers: ["CF-Connecting-IP", "True-Client-IP", "X-Forwarded-For"]
      direction: "left" # left|right
      index: 1
    allowlist:
      ips: ["192.168.0.0/16"]
      domains: ["trusted.local"]
      paths: ["/health", "/public"]
    blocklist:
      ips: ["1.2.3.4"]
      domains: ["evil.com"]
      paths: ["/.git", "/admin"]
```

## 核心逻辑说明

1. `check_schema`：验证配置结构和 `allowlist`/`blocklist` 具体内容；内部防御 `redirect_uri` 必需
2. `rewrite`：`real_ip` 开启时提取真实 IP 并通过 APISIX Runtime 更新
3. `access`：优先命中 `allowlist` -> `blocklist` -> LAPI -> AppSec；命中拦截后 `rejection` 响应
4. `preread`：Stream/TCP 场景下前置读取，流程同 `access`，但只做本地 + LAPI

## 模式说明

- `live`：每请求走 LAPI；可用 `live_config.fallback_open` 决定 LAPI 异常是否放行
- `stream`：定时拉取决策流（`/v1/decisions/stream`），本地共享缓存并支持 CIDR 匹配
- `cache`：L1/Worker 缓存 + L2 共享缓存 + LAPI 后备

## AppSec 说明

- 调用 `appsec_url`（`/` + `appsec_url`，POST/GET）
- 传递 header：`X-Crowdsec-Appsec-Api-Key`, `Ip`, `Host`, `Verb`, `Uri`, `User-Agent`, `Http-Version`
- 请求体检测支持 `POST/PUT/PATCH`，最大 128KB

## 常见问题

- 白名单优先于黑名单；黑名单命中时直接阻断
- `real_ip` 路径：若上游 CDN 传多个 IP，请根据 `direction` + `index` 取值
- Stream 模式需要配置 `sync_interval`，并确保 `sync_interval >= 10`

## 日志与调试

```bash
tail -f /path/to/apisix/logs/error.log | grep crowdsec
```

## Helm 部署方式：外部插件安装

在 Helm `values.yaml` 中配置 `customPlugins`：

```yaml
apisix:
  customPlugins:
    enabled: true
    plugins:
      - name: "crowdsec"
        attrs: {}
        configMap:
          name: "crowdsec-plugins"
          mounts:
            - key: "crowdsec.lua"
              path: "/usr/local/apisix/apisix/plugins/crowdsec.lua"
```

关键字段：
- `apisix.plugins`：额外插件名称列表，例如 `crowdsec`。
- `customPlugins.enabled`：开启外部插件支持。
- `customPlugins.plugins[]`：插件名称与配置。
- `configMap.name`：用于存放 plugin 脚本的 ConfigMap 名称。
- `mounts[].key`：ConfigMap 键（对应文件名，如 `crowdsec.lua`）。
- `mounts[].path`：容器内插件文件挂载路径。

如果你希望把 `crowdsec` 目录下所有文件一次性挂载，可以在 ConfigMap 中压缩/列举目录下所有文件，并通过 `--from-file` 全部导入：

```bash
kubectl create configmap crowdsec-plugins --from-file=crowdsec/ --namespace apisix --dry-run=client -o yaml | kubectl apply -f -
```

然后在 `customPlugins.plugins[0].configMap.mounts` 中使用目录挂载：

```yaml
configMap:
  name: "crowdsec-plugins"
  mounts:
    - key: "."
      path: "/usr/local/apisix/apisix/plugins/crowdsec"
```

注意：某些 Helm chart 版本可能不支持 `key: "."`，此时需逐个指定文件名：

```yaml
mounts:
  - key: "crowdsec.lua"
    path: "/usr/local/apisix/apisix/plugins/crowdsec.lua"
  - key: "init.lua"
    path: "/usr/local/apisix/apisix/plugins/crowdsec/init.lua"
  - key: "api.lua"
    path: "/usr/local/apisix/apisix/plugins/crowdsec/api.lua"
  - key: "schema.lua"
    path: "/usr/local/apisix/apisix/plugins/crowdsec/schema.lua"
  - key: "ip_extractor.lua"
    path: "/usr/local/apisix/apisix/plugins/crowdsec/ip_extractor.lua"
```

同时需要在 `extraVolumes` / `extraVolumeMounts` 或 Helm chart 中配置对应该 ConfigMap 的挂载：

```yaml
extraVolumeMounts:
  - mountPath: /usr/local/apisix/apisix/plugins/crowdsec
    name: crowdsec-plugins
extraVolumes:
  - configMap:
      name: crowdsec-plugins
    name: crowdsec-plugins
```

并为 `nginx.customLuaSharedDicts` 添加共享字典：

```yaml
apisix:
  nginx:
    customLuaSharedDicts:
      - name: plugin-crowdsec
        size: 10m
```

### Helm 安装步骤

1. 将 `crowdsec.lua` 与插件目录一起制成 ConfigMap：

```bash
kubectl create configmap crowdsec-plugins --from-file=crowdsec.lua --namespace apisix --dry-run=client -o yaml | kubectl apply -f -
```

2. 更新 Helm `values.yaml` 中插件元数据 `pluginMetadata.crowdsec`：

```yaml
apisix:
  pluginMetadata:
    crowdsec:
      lapi_url: http://crowdsec-service.waf.svc.cluster.local:8080
      api_key: key
      sync_interval: 60
```

3. 执行 Helm 部署/升级：

```bash
helm upgrade --install apisix apisix/apisix -n apisix -f values.yaml
```

4. 验证插件是否生效：

```bash
kubectl logs -n apisix deployment/apisix -c apisix | grep crowdsec
```

## 资料参考

- CrowdSec LAPI API
- CrowdSec AppSec 文档

