# Use the host LuaJIT ABI and the same libraries as other nano consumers.
pkg_check_modules(LUAJIT REQUIRED IMPORTED_TARGET luajit)
set(plugin plugins/open-appsec-waf-kong-plugin)
add_library(lua_attachment_wrapper MODULE ${plugin}/lua_attachment_wrapper.c)
target_compile_definitions(lua_attachment_wrapper PRIVATE _GNU_SOURCE)
# Resolve the Lua API in OpenResty, never load a second Lua VM.
target_include_directories(lua_attachment_wrapper PRIVATE ${LUAJIT_INCLUDE_DIRS})
target_link_libraries(lua_attachment_wrapper PRIVATE nano_attachment)
set_target_properties(lua_attachment_wrapper PROPERTIES PREFIX "")
install(TARGETS lua_attachment_wrapper DESTINATION lib/lua/5.1)
install(DIRECTORY ${plugin} DESTINATION share/lua/5.1/kong/plugins FILES_MATCHING PATTERN "*.lua")
