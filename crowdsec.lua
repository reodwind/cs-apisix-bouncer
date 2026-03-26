local core                 = require("apisix.core")
local plugin               = require("apisix.plugin")
local is_apisix_or, client = pcall(require, "resty.apisix.client")

local init                 = require("apisix.plugins.crowdsec.init")
local plugin_schema        = require("apisix.plugins.crowdsec.schema")
local ip_extractor         = require("apisix.plugins.crowdsec.ip_extractor")


local plugin_name = "crowdsec"

local _M          = {
    version = 0.1,
    priority = 2500,
    name = plugin_name,
    schema = plugin_schema.route,
    metadata_schema = plugin_schema.metadata,
}

local function validate_policy_list(list_name, policy_data)
    if not policy_data then return true end

    if policy_data.paths and #policy_data.paths > 0 then
        for _, path in ipairs(policy_data.paths) do
            if type(path) ~= "string" then
                return false, "invalid configuration: path in '" .. list_name .. "' must be a string"
            end

            if string.sub(path, 1, 1) ~= "/" then
                return false, "invalid configuration in '" .. list_name .. "': path '" .. path .. "' must start with '/'"
            end
        end
    end

    if policy_data.domains and #policy_data.domains > 0 then
        for _, domain in ipairs(policy_data.domains) do
            if type(domain) ~= "string" then
                return false, "invalid configuration: domain in '" .. list_name .. "' must be a string"
            end

            local ok, err = ngx.re.match(domain, [[^[a-zA-Z0-9.-]+$]], "jo")
            if not ok then
                return false,
                    "invalid configuration in '" ..
                    list_name .. "': domain '" .. domain .. "' contains invalid characters"
            end
        end
    end

    if policy_data.ips and #policy_data.ips > 0 then
        for _, ip in ipairs(policy_data.ips) do
            if type(ip) ~= "string" then
                return false, "invalid configuration: IP in '" .. list_name .. "' must be a string"
            end

            if not core.ip.validate_cidr_or_ip(ip) then
                return false,
                    "invalid configuration in '" .. list_name .. "': '" .. ip .. "' is not a valid IP or CIDR address"
            end
        end
    end

    return true
end

function _M.check_schema(conf, schema_type)
    if schema_type == core.schema.TYPE_METADATA then
        return core.schema.check(plugin_schema.metadata, conf)
    end
    local ok, err = core.schema.check(plugin_schema.route, conf)
    if not ok then
        return false, err
    end

    local allow_ok, allow_err = validate_policy_list("allowlist", conf.allowlist)
    if not allow_ok then
        return false, allow_err
    end

    local block_ok, block_err = validate_policy_list("blocklist", conf.blocklist)
    if not block_ok then
        return false, block_err
    end

    if conf.rejection then
        local action = conf.rejection.action
        local uri = conf.rejection.redirect_uri

        if (action == "internal_redirect" or action == "redirect") then
            if not uri or uri == "" then
                return false,
                "invalid configuration: 'redirect_uri' is strictly required when action is '" .. action .. "'"
            end
        end
    end

    return true
end

function _M.rewrite(conf, ctx)
    if conf.real_ip and conf.real_ip.enabled then
        if not is_apisix_or then
            core.log.error("need to build APISIX-Runtime to support setting real ip")
            return 501
        end

        local custom_ip = ip_extractor.get_real_ip(ctx, conf.real_ip)
        if custom_ip then
            local remote_client_ip = core.request.get_remote_client_ip(ctx)
            local ip, port = core.utils.parse_addr(custom_ip)

            if not ip or (not core.utils.parse_ipv4(ip) and not core.utils.parse_ipv6(ip)) then
                core.log.warn("bad address: ", custom_ip)
                return
            end
            local ok, err = client.set_real_ip(ip, port)
            if not ok then
                core.log.error("failed to set real ip: ", err)
                return
            end
            core.request.set_header(ctx, "X_Client_Ip", custom_ip)
            core.request.set_header(ctx, "X-Forwarded-For", remote_client_ip)
            ctx.Client_Ip = custom_ip
        end
    end
end

function _M.access(conf, ctx)
    local metadata = plugin.plugin_metadata(plugin_name)
    if not metadata or not metadata.value then
        return
    end

    local client_ip = ctx.Client_Ip or core.request.get_remote_client_ip(ctx)
    local api_key = metadata.value.api_key
    local is_banned = false

    --- allowlist
    if init.match_policy(conf.allowlist, ctx, client_ip) then return end
    --- blocklist
    if init.match_policy(conf.blocklist, ctx, client_ip) then is_banned = true end

    --- LAPI
    if not is_banned then
        is_banned = init.lapi_api(conf, client_ip, metadata.value.lapi_url, api_key)
    end
    --- APPSEC
    if not is_banned and conf.appsec and conf.appsec.enabled and conf.appsec.appsec_url then
        is_banned = init.appsec_api(conf.appsec, ctx, client_ip, api_key)
    end

    if is_banned then
        return init.rejection(conf.rejection, ctx, nil)
    end
end

function _M.preread(conf, ctx)
    local metadata = plugin.plugin_metadata(plugin_name)
    if not metadata or not metadata.value then
        return
    end
    local client_ip = ctx.var.remote_addr
    if not client_ip then return end
    local is_banned = false
    --- allowlist
    if init.match_policy(conf.allowlist, ctx, client_ip) then return end
    --- blocklist
    if init.match_policy(conf.blocklist, ctx, client_ip) then is_banned = true end

    if not is_banned then
        is_banned = init.lapi_api(conf, client_ip, metadata.value.lapi_url, metadata.value.api_key)
    end

    if is_banned then
        return conf.rejection.status or 503
    end
end

return _M
