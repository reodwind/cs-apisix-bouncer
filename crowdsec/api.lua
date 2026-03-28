local core = require("apisix.core")
local http = require("resty.http")

local LIVE_API = "/v1/decisions?"
local STREAM_API = "/v1/decisions/stream?"
local UA = "cs-apisix-bounce/v0.1"

local APPSEC_API_KEY_HEADER = "X-Crowdsec-Appsec-Api-Key"
local APPSEC_IP_HEADER = "X-Crowdsec-Appsec-Ip"
local APPSEC_HOST_HEADER = "X-Crowdsec-Appsec-Host"
local APPSEC_VERB_HEADER = "X-Crowdsec-Appsec-Verb"
local APPSEC_URI_HEADER = "X-Crowdsec-Appsec-Uri"
local APPSEC_USER_AGENT_HEADER = "X-Crowdsec-Appsec-User-Agent"
local APPSEC_HTTP_VERSION = "X-Crowdsec-Appsec-Http-Version"

local _M = {}

local function parse_duration(duration_str)
    if not duration_str or type(duration_str) ~= "string" then
        return nil
    end

    local total_seconds = 0

    local h = duration_str:match("(%d+)h")
    if h then total_seconds = total_seconds + (tonumber(h) * 3600) end

    local m = duration_str:match("(%d+)m")
    if m then total_seconds = total_seconds + (tonumber(m) * 60) end

    local s = duration_str:match("(%d+%.?%d*)s")
    if s then total_seconds = total_seconds + math.floor(tonumber(s) or 0) end

    if total_seconds > 0 then
        return total_seconds
    end

    return nil
end

function _M.fetch_live_lapi(ip, lapi_url, api_key)
    if type(lapi_url) ~= "string" then return false end
    local base_url = lapi_url:gsub("/+$", "")

    local httpc = http.new()
    httpc:set_timeouts(2000, 2000, 2000)

    local query_args = ngx.encode_args({ ip = ip, contains = "true" })
    local req_url = base_url .. LIVE_API .. query_args

    local res, err = httpc:request_uri(req_url, {
        method = "GET",
        headers = {
            ["X-Api-Key"] = api_key,
            ["User-Agent"] = UA,
            ["Accept"] = "application/json"
        },
        keepalive_timeout = 60000,
        keepalive_pool = 100,
        ssl_verify = false
    })

    core.log.debug("[CrowdSec] LAPI response status: ", res and res.status or "N/A", ", err: ", err or "none", ", body: ",
        res and res.body)

    if not res or res.status ~= 200 then
        return false, nil, err
    end

    if res.status == 200 and res.body and res.body ~= "null" then
        local decisions = core.json.decode(res.body)
        if decisions and type(decisions) == "table" and #decisions > 0 then
            local duration_str = decisions[1].duration
            local dynamic_ttl = parse_duration(duration_str)
            local final_ttl = dynamic_ttl or 60

            if final_ttl > 86400 then
                final_ttl = 86400
            end
            return true, final_ttl, nil
        end
    end

    return false, nil, nil
end

function _M.fetch_stream_lapi(lapi_url, api_key, cache_dict)
    if type(lapi_url) ~= "string" then return false end
    local base_url = lapi_url:gsub("/+$", "")

    local is_startup = not cache_dict:get("CROWDSEC_STARTUP_DONE")

    local req_url = base_url .. STREAM_API
    if is_startup then
        local startup_args = ngx.encode_args({ startup = "true" })
        req_url = req_url .. startup_args
    end

    local httpc = http.new()
    httpc:set_timeouts(5000, 10000, 10000)

    local res, err = httpc:request_uri(req_url, {
        method = "GET",
        headers = {
            ["X-Api-Key"] = api_key,
            ["User-Agent"] = UA,
            ["Accept"] = "application/json"
        },
        ssl_verify = false,
        keepalive = false
    })

    core.log.debug("[CrowdSec Engine] LAPI Stream Response Status: ", res and res.status or "N/A", " | Error: ",
        err or "None", " | Body: ", res and res.body)

    if not res or res.status ~= 200 then
        return false
    end

    local body_table, json_err = core.json.decode(res.body)
    if json_err or type(body_table) ~= "table" then
        return false
    end

    local new_count = 0
    local deleted_count = 0

    local cidr_changed = false
    local cidr_table = {}
    local cidr_str = cache_dict:get("CROWDSEC_CIDR_LIST")
    if cidr_str then
        cidr_table = core.json.decode(cidr_str) or {}
    end
    local now = ngx.time()

    if body_table.new and type(body_table.new) == "table" then
        for _, decision in ipairs(body_table.new) do
            local ip = decision.value

            if ip then
                local dynamic_ttl = parse_duration(decision.duration)
                local final_ttl = dynamic_ttl or 60

                if final_ttl > 86400 then
                    final_ttl = 86400
                end
                if string.find(ip, "/") then
                    cidr_table[ip] = now + final_ttl
                    cidr_changed = true
                else
                    cache_dict:set(ip, true, final_ttl)
                end
                new_count = new_count + 1
            end
        end
    end

    if body_table.deleted and type(body_table.deleted) == "table" then
        for _, decision in ipairs(body_table.deleted) do
            local ip = decision.value

            if ip then
                if string.find(ip, "/") then
                    if cidr_table[ip] then
                        cidr_table[ip] = nil
                        cidr_changed = true
                    end
                else
                    cache_dict:delete(ip)
                end
                deleted_count = deleted_count + 1
            end
        end
    end

    for cidr, exp_time in pairs(cidr_table) do
        if now > exp_time then
            cidr_table[cidr] = nil
            cidr_changed = true
        end
    end

    if cidr_changed then
        cache_dict:set("CROWDSEC_CIDR_LIST", core.json.encode(cidr_table))
        cache_dict:incr("CROWDSEC_CIDR_VERSION", 1, 0)
    end

    if is_startup then
        cache_dict:set("CROWDSEC_STARTUP_DONE", true)
    end

    return true
end

function _M.fetch_api_appsec(ctx, conf, api_key, client_ip)
    local httpc = http.new()
    httpc:set_timeouts(1000, 1000, 1000)
    if not conf.appsec_url then
        return
    end

    local target_url = conf.appsec_url:gsub("/+$", "") .. "/"

    local method = core.request.get_method()
    local req_uri = ctx.var.uri
    local args = core.request.get_uri_args(ctx)
    if args and next(args) then
        req_uri = req_uri .. "?" .. ngx.encode_args(args)
    end

    local headers = core.request.headers(ctx) or {}

    headers[APPSEC_IP_HEADER] = client_ip
    headers[APPSEC_URI_HEADER] = req_uri
    headers[APPSEC_VERB_HEADER] = method
    headers[APPSEC_HOST_HEADER] = core.request.header(ctx, "Host") or ""
    headers[APPSEC_USER_AGENT_HEADER] = core.request.header(ctx, "User-Agent") or ""

    local http_ver = ngx.req.http_version() or 1.1
    headers[APPSEC_HTTP_VERSION] = tostring(math.floor(http_ver * 10))

    if api_key then
        headers[APPSEC_API_KEY_HEADER] = api_key
    end

    local req_body = nil
    if conf.req_body_inspection and (method == "POST" or method == "PUT" or method == "PATCH") then
        local max_size = conf.max_body_size * 1024
        req_body = core.request.get_body(max_size, ctx)
        if not req_body then
            req_body = ""
        end
    end

    local res, err = httpc:request_uri(target_url, {
        method = method,
        headers = headers,
        body = req_body,
        ssl_verify = false
    })

    if not res then return false, 200, err end

    if res.status == 200 then
        return false, res.status
    end

    core.log.warn("[CrowdSec] AppSec response status: ", res and res.status or "N/A", ", err: ", err or "none",
        ", body: ", res and res.body)

    if res.body then
        local payload, json_err = core.json.decode(res.body)
        if not json_err and type(payload) == "table" then
            local action = payload.action
            local http_status = payload.http_status or 403
            return true, http_status, action
        end
    end
    return true, 403, "ban"
end

return _M
