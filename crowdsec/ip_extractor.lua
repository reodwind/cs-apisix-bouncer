local core = require("apisix.core")

local _M = {}

local function parse_ip_from_string(addrs, real_ip_conf)
    if type(addrs) == "table" then
        addrs = addrs[#addrs]
    end

    local idx = core.string.rfind_char(addrs, ",")
    if not idx then
        return addrs
    end

    local total_ips = 0
    for _ in string.gmatch(addrs, "[^,%s]+") do
        total_ips = total_ips + 1
    end

    if total_ips == 0 then
        return nil
    end

    local target_index = 1
    if real_ip_conf.direction == "right" then
        if real_ip_conf.index > total_ips then
            target_index = 1
        else
            target_index = total_ips - real_ip_conf.index + 1
        end
    else
        target_index = real_ip_conf.index
    end

    local current = 0
    for ip in string.gmatch(addrs, "[^,%s]+") do
        current = current + 1
        if current == target_index then
            return ip
        end
    end
end

function _M.get_real_ip(ctx, real_ip_conf)
    if not real_ip_conf.headers or #real_ip_conf.headers == 0 then
        return nil
    end
    for _, header_name in ipairs(real_ip_conf.headers) do
        local addrs = core.request.header(ctx, string.lower(header_name))

        core.log.debug("[CrowdSec] real_ip extracted from header: ", header_name, ", addresses: ", addrs)

        if addrs then
            local extracted_ip = parse_ip_from_string(addrs, real_ip_conf)
            if extracted_ip then
                return extracted_ip
            end
        end
    end
    return nil
end

return _M
