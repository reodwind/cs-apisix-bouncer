local _M = {}

_M.metadata = {
    type = "object",
    properties = {
        lapi_url = { type = "string", pattern = "^http[s]?://", default = "http://crowdsec-service.waf.svc.cluster.local:8080", description = "CrowdSec LAPI Url" },
        api_key = { type = "string", minLength = 1, description = "CrowdSec API Key" },
        sync_interval = { type = "integer", default = 60, minimum = 10 }
    },
    required = { "api_key" }
}


_M.route = {
    type = "object",
    properties = {
        mode = { type = "string", default = "live", enum = { "cache", "live", "stream" } },
        fallback_remediation = { type = "string", default = "ban", enum = { "ban", "captcha", "bypass" } },
        live_config = {
            type = "object",
            properties = {
                cache_ttl = { type = "integer", default = 300 },
                fallback_open = { type = "boolean", default = true }
            },
            default = {}
        },
        appsec = {
            type = "object",
            properties = {
                enabled = { type = "boolean", default = false },
                appsec_url = { type = "string", pattern = "^http[s]?://", default = "http://crowdsec-appsec-service.waf.svc.cluster.local:7422", description = "CrowdSec APPSEC Url" },
                fallback_open = { type = "boolean", default = true },
                req_body_inspection = { type = "boolean", default = false },
                max_body_size = { type = "integer", default = 128, minimum = 1 }

            },
        },
        rejection = {
            type = "object",
            properties = {
                status = { type = "integer", default = 403, minimum = 200, maximum = 599 },
                message = { type = "string", minLength = 1, maxLength = 1024, default = "Access denied by CrowdSec" },
                action = { type = "string", default = "exit", enum = { "exit", "internal_redirect", "redirect" } },
                redirect_uri = { type = "string" }
            },
            default = {}
        },
        real_ip = {
            type = "object",
            properties = {
                enabled = { type = "boolean", default = false },
                headers = {
                    type = "array",
                    items = { type = "string" },
                    default = { "CF-Connecting-IP", "True-Client-IP", "X-Forwarded-For" },
                    minItems = 1
                },
                direction = { type = "string", default = "left", enum = { "left", "right" } },
                index = { type = "integer", default = 1, minimum = 1 }
            }
        },
        allowlist = {
            type = "object",
            properties = {
                ips = { type = "array", items = { type = "string" }, default = {} },
                domains = { type = "array", items = { type = "string" }, default = {} },
                paths = { type = "array", items = { type = "string" }, default = {} },
            }
        },
        blocklist = {
            type = "object",
            properties = {
                ips = { type = "array", items = { type = "string" }, default = {} },
                domains = { type = "array", items = { type = "string" }, default = {} },
                paths = { type = "array", items = { type = "string" }, default = {} },
            }
        }
    }
}

return _M
