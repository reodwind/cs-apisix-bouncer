local core          = require("apisix.core")
local plugin        = require("apisix.plugin")
local lrucache      = require("resty.lrucache")
local ipmatcher     = require("resty.ipmatcher")
local radixtree     = require("resty.radixtree")

local api           = require("apisix.plugins.crowdsec.api")

local plugin_name   = "crowdsec"
local LOCK_KEY      = "STREAM_TIMER_LOCK"

local plugin_cache  = ngx.shared["plugin-crowdsec"]
local l1_cache, err = lrucache.new(10000)
if not l1_cache then
    core.log.error("Failed to create LRU cache: ", err)
end
local lru_cache          = core.lrucache.new({
    ttl = 300, count = 1024
})

local is_http            = ngx.config.subsystem == "http"
local local_cidr_version = -1
local cidr_matcher       = nil

local _M                 = {}

local function perform_rejection(conf, ctx, custom_message)
    local action = conf.action
    local uri = conf.redirect_uri
    local status_code = conf.status
    local msg = custom_message or conf.message

    if action == "internal_redirect" and uri then
        return ngx.exec(uri)
    elseif action == "redirect" and uri then
        core.response.set_header("Location", uri)
        return core.response.exit(302)
    else
        return core.response.exit(status_code, {
            error = "access_denied",
            message = msg
        })
    end
end

local function timer_handler(premature, cache_dict)
    if premature then return end

    local metadata = plugin.plugin_metadata(plugin_name)
    if not metadata or not metadata.value then
        return
    end

    local lapi_url = metadata.value.lapi_url
    local api_key = metadata.value.api_key
    local interval = metadata.value.sync_interval or 60

    local success = api.fetch_stream_lapi(lapi_url, api_key, cache_dict)

    local lock_ttl = interval + 10
    local ok, err = cache_dict:set(LOCK_KEY, true, lock_ttl)

    if not ok then
        core.log.error("[CrowdSec] failed to renew timer lock: ", err)
    else
        core.log.info("[CrowdSec] successfully renewed timer lock, current TTL: ", lock_ttl, "s")
    end
end

local function trigger_stream_timer(cache_dict)
    local metadata = plugin.plugin_metadata(plugin_name)
    if not metadata or not metadata.value then return end

    local interval = metadata.value.sync_interval or 60
    local lock_ttl = interval + 10

    local ok, err = cache_dict:add(LOCK_KEY, true, lock_ttl)

    if ok then
        local timer_ok, timer_err = ngx.timer.every(interval, timer_handler, cache_dict)

        if not timer_ok then
            core.log.error("[CrowdSec] failed to start timer: ", timer_err)
            cache_dict:delete(LOCK_KEY)
            return
        end
        ngx.timer.at(0, timer_handler, cache_dict)
    end
end

local function sync_worker_cidr_matcher(cache_dict)
    if not cache_dict then return end
    local global_version = cache_dict:get("CROWDSEC_CIDR_VERSION") or 0

    if global_version > local_cidr_version then
        local cidr_str = cache_dict:get("CROWDSEC_CIDR_LIST")
        if cidr_str then
            local cidr_table = core.json.decode(cidr_str)
            local valid_cidrs = {}
            local now = ngx.time()

            if type(cidr_table) == "table" then
                for cidr, exp_time in pairs(cidr_table) do
                    if now <= exp_time then
                        table.insert(valid_cidrs, cidr)
                    end
                end
            end

            local matcher = ipmatcher.new(valid_cidrs)
            if matcher then
                cidr_matcher = matcher
                local_cidr_version = global_version
            end
        end
    end
end

local function execute_lapi(conf, client_ip, lapi_url, api_key)
    local mode = conf.mode
    local query_err = nil
    local is_banned = false

    if mode == "stream" then
        if plugin_cache then trigger_stream_timer(plugin_cache) end
        if plugin_cache and plugin_cache:get(client_ip) then is_banned = true end

        if not is_banned then
            sync_worker_cidr_matcher(plugin_cache)
            if cidr_matcher and cidr_matcher:match(client_ip) then is_banned = true end
        end
    elseif mode == "live" then
        local lapi_ttl
        is_banned, lapi_ttl, query_err = api.fetch_live_lapi(client_ip, lapi_url, api_key)
        if query_err then
            if conf.live_config and not conf.live_config.fallback_open then is_banned = true end
        end
    elseif mode == "cache" then
        --- cache = L1 -> L2 -> LAPI
        local cache_hit = false
        -- L1
        local l1_result = l1_cache and l1_cache:get(client_ip)
        if l1_result ~= nil then
            is_banned = l1_result
            cache_hit = true
        end

        --- L2
        if not cache_hit then
            local l2_result = plugin_cache and plugin_cache:get(client_ip)
            if type(l2_result) == "boolean" then
                if l1_cache then l1_cache:set(client_ip, l2_result, conf.live_config.cache_ttl) end
                is_banned = l2_result or false
                cache_hit = true
            end
        end

        --- L3 = LAPI
        if not cache_hit then
            local lapi_ttl
            is_banned, lapi_ttl, query_err = api.fetch_live_lapi(client_ip, lapi_url, api_key)
            if query_err then
                if conf.live_config and not conf.live_config.fallback_open then is_banned = true end
                if l1_cache then l1_cache:set(client_ip, is_banned, conf.live_config.cache_ttl) end
            else
                local final_ttl = conf.live_config.cache_ttl
                if is_banned then
                    final_ttl = math.min(conf.live_config.cache_ttl, lapi_ttl)
                end
                if l1_cache then l1_cache:set(client_ip, is_banned, final_ttl) end
                if plugin_cache then plugin_cache:set(client_ip, is_banned, lapi_ttl) end
            end
        end
    end

    return is_banned, query_err
end

local function execute_appsec(conf, ctx, client_ip, api_key)
    local is_banned, status, action = api.fetch_api_appsec(ctx, conf, api_key, client_ip)
    return is_banned, action
end

function _M.lapi_api(conf, client_ip, lapi_url, api_key)
    return execute_lapi(conf, client_ip, lapi_url, api_key)
end

function _M.appsec_api(conf, ctx, client_ip, api_key)
    return execute_appsec(conf, ctx, client_ip, api_key)
end

function _M.rejection(conf, ctx, message)
    return perform_rejection(conf, ctx, message)
end

function _M.match_policy(conf_list, ctx, client_ip)
    if not conf_list then return false end
    --- IP
    if conf_list.ips and #conf_list.ips > 0 then
        local matcher = lru_cache(conf_list.ips, nil, core.ip.create_ip_matcher, conf_list.ips)
        if matcher and matcher:match(client_ip) then
            return true
        end
    end
    ---Domain
    if is_http and conf_list.domains and #conf_list.domains > 0 then
        local domain_set = lru_cache(conf_list.domains, nil, function(list)
            local set = {}
            for _, d in ipairs(list) do set[d] = true end
            return set
        end, conf_list.domains)

        if domain_set and domain_set[ctx.var.host] then
            return true
        end
    end
    ---Path
    if is_http and conf_list.paths and #conf_list.paths > 0 then
        local rx_tree = lru_cache(conf_list.paths, nil, function(paths_list)
            local routes = {}
            for _, path in ipairs(paths_list) do
                local match_path = path
                if not core.string.has_suffix(match_path, "*") then
                    match_path = match_path .. "*"
                end

                table.insert(routes, { paths = match_path, handler = true })
            end
            return radixtree.new(routes)
        end, conf_list.paths)

        if rx_tree then
            local uri = ctx.var.uri
            local match = rx_tree:match(uri)
            if match then
                return true
            end
        end
    end

    return false
end

return _M
