#ifndef __WAAP_MIME_TYPE_UTIL_H__
#define __WAAP_MIME_TYPE_UTIL_H__

#include <cctype>
#include <string>

// NginxionS: a MIME type with parameters (audio/ogg; codecs=opus, text/html;profile=mcp-app) is a normal JSON API
// value; its ';' used to score as an OS command separator and turn the request into a Remote Code Execution alert
// (issue 337). Only a strict type/subtype; key=value syntax is benign here, everything else is scanned as before.
namespace Waap {
namespace MimeType {

inline bool
isSimpleToken(const std::string &value, size_t begin, size_t end)
{
    if (begin >= end) return false;
    for (size_t i = begin; i < end; ++i) {
        unsigned char c = value[i];
        if (!(std::isalnum(c) || c == '+' || c == '-' || c == '.' || c == '_')) return false;
    }
    return true;
}

inline bool
isBenignMimeTypeWithParameters(const std::string &value)
{
    size_t semi = value.find(';');
    if (semi == std::string::npos) return false;
    size_t slash = value.find('/');
    if (slash == std::string::npos || slash == 0 || slash >= semi) return false;
    if (value.find('/', slash + 1) < semi) return false;
    if (!isSimpleToken(value, 0, slash) || !isSimpleToken(value, slash + 1, semi)) return false;

    size_t pos = semi;
    bool parameter_found = false;
    while (pos < value.size()) {
        if (value[pos] == ';') ++pos;
        while (pos < value.size() && value[pos] == ' ') ++pos;
        if (pos >= value.size()) break;
        size_t equals = value.find('=', pos);
        size_t next_semi = value.find(';', pos);
        if (equals == std::string::npos || (next_semi != std::string::npos && equals > next_semi)) return false;
        if (!isSimpleToken(value, pos, equals)) return false;
        size_t end = next_semi == std::string::npos ? value.size() : next_semi;
        size_t value_end = end;
        while (value_end > equals + 1 && value[value_end - 1] == ' ') --value_end;
        if (!isSimpleToken(value, equals + 1, value_end)) return false;
        parameter_found = true;
        pos = end;
    }
    return parameter_found;
}

}
}

#endif // __WAAP_MIME_TYPE_UTIL_H__
