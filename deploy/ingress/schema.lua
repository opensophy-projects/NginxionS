local typedefs = require "kong.db.schema.typedefs"
return {
    name = "appsec-edge",
    fields = {
        { consumer = typedefs.no_consumer },
        { protocols = typedefs.protocols_http },
        { config = { type = "record", fields = {
            { address = { type = "string", required = true, default = "http://edge:9080/check" } },
        } } },
    },
}
