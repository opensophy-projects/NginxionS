-- NginxionS: the block page (conf.d/nginxions-block-page.conf). The page is rendered by the backend of NginxionS from
-- the settings of Agents → Block page; it is read again when the file changes (checked every 5 s).
local M = {}
local FILE = "/data/nginxions/block-page.html"
local cached, checked = nil, 0
local overrides = {}

-- Keys come from the response catalog, never from a request path.
function M.custom(key)
  local now = ngx.now()
  local entry = overrides[key]
  if entry and now - entry.at < 5 then return entry.body end
  local f = io.open("/data/nginxions/pages/" .. key .. ".html", "r")
  local body
  if f then body = f:read("*a"); f:close() end
  overrides[key] = { at = now, body = body }
  return body
end

-- HTML-escaped, and safe as the replacement of gsub (no "%")
local function escape(s)
  local out = tostring(s or ""):gsub("[&<>\"'%%]", {
    ["&"] = "&amp;", ["<"] = "&lt;", [">"] = "&gt;", ['"'] = "&quot;", ["'"] = "&#39;", ["%"] = "%%25",
  })
  return out
end

function M.page()
  local now = ngx.now()
  if now - checked < 5 then return cached end
  checked = now
  local f = io.open(FILE, "r")
  if not f then
    cached = nil
    return nil
  end
  cached = f:read("*a")
  f:close()
  if cached == "" then cached = nil end
  return cached
end

-- the details of the request on the page
function M.fill(page)
  return (page
    :gsub("{{ip}}", escape(ngx.var.remote_addr))
    :gsub("{{time}}", escape(ngx.var.time_iso8601))
    :gsub("{{id}}", escape(ngx.var.request_id))
    :gsub("{{host}}", escape(ngx.var.host)))
end

return M
