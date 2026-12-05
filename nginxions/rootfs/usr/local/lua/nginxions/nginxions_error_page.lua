-- NginxionS: the page of an error nginx answers itself (conf.d/nginxions-block-page.conf): 502 when the server of a site does
-- not answer, 504, 401 of an access list, 404 of a file, 413, 429… get the page of NginxionS (html/nginxions-error.html)
-- in place of the bare "502 Bad Gateway / nginx". An answer of the server of the site is never replaced.
local M = {}
local FILE = "/usr/local/nginx/html/nginxions-error.html"
local template

-- Shared with the response-page preview API.
local f = assert(io.open("/usr/local/nginx/html/nginxions-error-texts.json", "r"))
local TEXTS = require("cjson.safe").decode(f:read("*a"))
f:close()

-- pages that are NginxionS's already (404 host, default site, mTLS)
local OWN = { ["/dead.html"] = true, ["/default.html"] = true }

local function escape(s)
  local out = tostring(s or ""):gsub("[&<>\"'%%]", {
    ["&"] = "&amp;", ["<"] = "&lt;", [">"] = "&gt;", ['"'] = "&quot;", ["'"] = "&#39;", ["%"] = "%%25",
  })
  return out
end

--- the error is nginx's own: no server of the site answered (none asked, or the last one did not send headers)
local function own_error()
  local upstream = ngx.var.upstream_status
  if upstream == nil or upstream == "" then return true end
  local last = (ngx.var.upstream_header_time or ""):match("([^,:%s]+)%s*$")
  return last == nil or last == "-"
end

--- whether the answer gets the page (called in the header filter; 403 is the block page's)
function M.wanted()
  local status = ngx.status
  if status < 400 or status == 403 or status == 444 or status == 499 or status > 599 then return false end
  local uri = ngx.var.uri or ""
  if OWN[uri] or string.sub(uri, 1, 12) == "/.nginxions/" then return false end
  -- a page of the WAF (a custom response of the policy with its own code, title and text): the attachment of the agent
  -- marks it with the incident ID; a 403 of the WAF is still the block page (Agents -> Block page)
  if ngx.header["X-Event-ID"] ~= nil then return false end
  local ctype = ngx.header["Content-Type"]
  if type(ctype) == "table" then ctype = ctype[1] end
  if ctype ~= nil and not string.find(ctype, "^text/html") then return false end
  return own_error()
end

function M.page(custom)
  if not template then
    local f = io.open(FILE, "r")
    if not f then return nil end
    template = f:read("*a")
    f:close()
  end
  local status = ngx.status
  local key = tostring(status)
  if not TEXTS[key] then key = status >= 500 and "5xx" or "4xx" end
  local t = TEXTS[key]
  local body = custom(key) or template
  return (body
    :gsub("{{title}}", escape(status .. " · " .. t[1]))
    :gsub("{{code}}", escape(status))
    :gsub("{{en_title}}", escape(t[1]))
    :gsub("{{en_text}}", escape(t[2]))
    :gsub("{{ru_title}}", escape(t[3]))
    :gsub("{{ru_text}}", escape(t[4]))
    :gsub("{{host}}", escape(ngx.var.host))
    :gsub("{{time}}", escape(ngx.var.time_iso8601))
    :gsub("{{id}}", escape(ngx.var.request_id)))
end

return M
