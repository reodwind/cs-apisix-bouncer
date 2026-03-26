# CrowdSec APISIX Plugin

The CrowdSec APISIX plugin is a security protection plugin based on Apache APISIX that integrates the CrowdSec threat detection engine, supporting local IP/path/domain blocking, LAPI queries, and AppSec deep detection.

## Features

- Multi-mode support (`live` / `stream` / `cache`)
- Local `allowlist`/`blocklist` (IP/CIDR, domains, paths)
- LAPI remote decision + STREAM incremental sync + local cache optimization
- AppSec deep detection (HTTP payload scanning, request body inspection)
- Real IP extraction (multiple headers + direction + index)
- Blocking actions: `exit` / `internal_redirect` / `redirect`

## Directory Structure

- `crowdsec.lua`: Plugin entry point with request routing (`check_schema`, `rewrite`, `access`, `preread`)
- `crowdsec/init.lua`: Core policies, caching, and stream timer synchronization
- `crowdsec/api.lua`: CrowdSec API calls (Live / Stream / AppSec)
- `crowdsec/schema.lua`: Plugin configuration schema
- `crowdsec/ip_extractor.lua`: Real IP extraction rules
- `apisix/`: APISIX configuration and example YAML files

## Installation and Activation

1. Place plugin files into APISIX plugin directory (`apisix/plugins/crowdsec`)
2. Enable plugin in `config.yaml`:

```yaml
plugins:
  - crowdsec
```

3. Restart or reload APISIX

```bash
apisix stop && apisix start
# or
apisix reload
```

## Plugin Metadata (plugin_metadata)

Configure global CrowdSec connection via Admin API:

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

Parameter descriptions:
- `lapi_url`: CrowdSec LAPI address (required)
- `api_key`: CrowdSec API key (required)
- `sync_interval`: Synchronization interval for stream mode, minimum 10

## Plugin Metadata Configuration in apisix-config.yaml

Configure using APISIX k8s GatewayProxy approach:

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

The `pluginMetadata.crowdsec` section will be read by the plugin as global configuration after APISIX starts.

## Admin API Plugin Configuration Examples

To configure or update plugin metadata via APISIX Admin API:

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

Query current metadata:

```bash
curl -X GET http://127.0.0.1:9180/apisix/admin/plugin_metadata/crowdsec \
  -H "X-API-Key: your_admin_key"
```

Configure route or GlobalRule plugin:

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

## Plugin Parameter Quick Reference

| Parameter | Type | Default | Description | Options |
| ---- | ---- | ------ | ---- | ------ |
| `mode` | string | live | LAPI query mode | live / stream / cache |
| `fallback_remediation` | string | ban | Fallback strategy on LAPI/AppSec failure | ban / captcha / bypass |
| `live_config.cache_ttl` | integer | 300 | Local cache TTL (seconds) | Any positive integer |
| `live_config.fallback_open` | boolean | true | Allow traffic on LAPI query error | true / false |
| `appsec.enabled` | boolean | false | Enable AppSec detection | true / false |
| `appsec.appsec_url` | string | - | AppSec service address | http(s) URL |
| `appsec.fallback_open` | boolean | true | Allow traffic on AppSec request failure | true / false |
| `appsec.req_body_inspection` | boolean | false | Inspect request body | true / false |
| `rejection.action` | string | exit | Blocking action | exit / internal_redirect / redirect |
| `rejection.status` | integer | 403 | HTTP status code for exit mode | 200-599 |
| `rejection.message` | string | Access denied by CrowdSec | Blocking message | Any string |
| `rejection.redirect_uri` | string | - | URI for redirect actions | Any URI |
| `real_ip.enabled` | boolean | false | Enable real IP extraction | true / false |
| `real_ip.headers` | array | ["CF-Connecting-IP", "True-Client-IP", "X-Forwarded-For"] | Real IP source headers | 1+ strings |
| `real_ip.direction` | string | left | Direction for X-Forwarded-For parsing | left / right |
| `real_ip.index` | integer | 1 | Index for X-Forwarded-For parsing | Positive integer |
| `allowlist.ips` | array | [] | Allowlist IP/CIDR | 1+ IP/CIDR |
| `allowlist.domains` | array | [] | Allowlist domains | 1+ domains |
| `allowlist.paths` | array | [] | Allowlist paths | 1+ paths |
| `blocklist.ips` | array | [] | Blocklist IP/CIDR | 1+ IP/CIDR |
| `blocklist.domains` | array | [] | Blocklist domains | 1+ domains |
| `blocklist.paths` | array | [] | Blocklist paths | 1+ paths |

## Plugin Configuration (Route/Service/GlobalRule)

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

## Core Logic Explanation

1. `check_schema`: Validates configuration structure and `allowlist`/`blocklist` content; enforces `redirect_uri` requirement for redirect actions
2. `rewrite`: Extracts real IP when enabled and updates via APISIX Runtime
3. `access`: Sequential check: `allowlist` → `blocklist` → LAPI → AppSec; blocks if matched
4. `preread`: TCP/Stream scenario, same as `access` but only checks local + LAPI

## Mode Explanation

- `live`: Query LAPI per request; use `live_config.fallback_open` to decide whether to allow on LAPI error
- `stream`: Fetch decision stream periodically (`/v1/decisions/stream`), cache locally with CIDR matching support
- `cache`: L1/Worker cache + L2 shared cache + LAPI fallback

## AppSec Explanation

- Calls `appsec_url` (`/` + `appsec_url`, POST/GET)
- Passes headers: `X-Crowdsec-Appsec-Api-Key`, `Ip`, `Host`, `Verb`, `Uri`, `User-Agent`, `Http-Version`
- Request body inspection supports `POST/PUT/PATCH`, max 128KB

## Common Questions

- Allowlist takes priority over blocklist; blocklist blocks immediately on match
- For `real_ip`: if upstream CDN passes multiple IPs, use `direction` + `index` to extract the correct one
- Stream mode requires `sync_interval` configuration, ensure `sync_interval >= 10`

## Logging and Debugging

```bash
tail -f /path/to/apisix/logs/error.log | grep crowdsec
```

## Helm Deployment: External Plugin Installation

Configure `customPlugins` in Helm `values.yaml`:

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

Key fields:
- `apisix.plugins`: Additional plugin names list, e.g., `crowdsec`
- `customPlugins.enabled`: Enable external plugins support
- `customPlugins.plugins[]`: Plugin name and configuration
- `configMap.name`: ConfigMap name storing plugin scripts
- `mounts[].key`: ConfigMap key (filename, e.g., `crowdsec.lua`)
- `mounts[].path`: Mount path inside container

To mount all files in the `crowdsec` directory at once, import via `--from-file`:

```bash
kubectl create configmap crowdsec-plugins --from-file=crowdsec/ --namespace apisix --dry-run=client -o yaml | kubectl apply -f -
```

Then use directory mount in `customPlugins.plugins[0].configMap.mounts`:

```yaml
configMap:
  name: "crowdsec-plugins"
  mounts:
    - key: "."
      path: "/usr/local/apisix/apisix/plugins/crowdsec"
```

Note: Some Helm chart versions may not support `key: "."`, in which case specify each file individually:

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

Additionally, configure the ConfigMap mount in `extraVolumes` / `extraVolumeMounts`:

```yaml
extraVolumeMounts:
  - mountPath: /usr/local/apisix/apisix/plugins/crowdsec
    name: crowdsec-plugins
extraVolumes:
  - configMap:
      name: crowdsec-plugins
    name: crowdsec-plugins
```

Add shared dictionary for `nginx.customLuaSharedDicts`:

```yaml
apisix:
  nginx:
    customLuaSharedDicts:
      - name: plugin-crowdsec
        size: 10m
```

### Helm Installation Steps

1. Create ConfigMap with plugin files:

```bash
kubectl create configmap crowdsec-plugins --from-file=crowdsec.lua --namespace apisix --dry-run=client -o yaml | kubectl apply -f -
```

2. Update Helm `values.yaml` with plugin metadata `pluginMetadata.crowdsec`:

```yaml
apisix:
  pluginMetadata:
    crowdsec:
      lapi_url: http://crowdsec-service.waf.svc.cluster.local:8080
      api_key: key
      sync_interval: 60
```

3. Deploy/upgrade with Helm:

```bash
helm upgrade --install apisix apisix/apisix -n apisix -f values.yaml
```

4. Verify plugin is working:

```bash
kubectl logs -n apisix deployment/apisix -c apisix | grep crowdsec
```

## References

- CrowdSec LAPI API Documentation
- CrowdSec AppSec Documentation
