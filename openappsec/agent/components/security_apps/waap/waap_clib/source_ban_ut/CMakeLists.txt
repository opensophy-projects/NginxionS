include_directories(../include)
include_directories(..)

add_unit_test(
    source_ban_ut
    "source_ban_ut.cc"
    "waap_clib;logging;agent_details;table;singleton;time_proxy;metric;event_is;connkey;http_transaction_data;-lboost_regex;messaging;"
)
