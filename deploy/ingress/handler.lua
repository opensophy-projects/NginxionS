-- Kong HTTP authorization profile. Do not combine with the native plugin.
local http = require "resty.http"
local Handler = { PRIORITY = 3000, VERSION = "1.0.0" }

function Handler:access(conf)
    local headers, err = ngx.req.get_headers(128)
    if err then return kong.response.exit(431) end
    local body, read_err = kong.request.get_raw_body()
    if read_err or (body and #body > 65536) then return kong.response.exit(413) end
    for _, key in ipairs({"content-length", "transfer-encoding", "connection", "expect", "host"}) do
        headers[key] = nil
    end
    headers["x-forwarded-host"] = ngx.var.http_host
    headers["x-forwarded-for"] = ngx.var.remote_addr
    headers["x-forwarded-uri"] = ngx.var.request_uri
    headers["x-forwarded-method"] = ngx.req.get_method()
    headers["x-forwarded-proto"] = ngx.var.scheme
    local client = http.new()
    client:set_timeout(4000)
    local res = client:request_uri(conf.address, {method = "POST", headers = headers, body = body or ""})
    if not res or res.status ~= 200 then
        return kong.response.exit(res and res.status == 403 and 403 or 503)
    end
end

return Handler
