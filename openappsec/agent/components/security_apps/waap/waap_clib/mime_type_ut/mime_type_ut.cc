#include "MimeTypeUtil.h"
#include "cptest.h"

using namespace std;
using namespace testing;

// NginxionS: issue 337. A MIME type with parameters is a benign JSON API value; a value with command or markup
// characters is still scanned by the WAF as before.
TEST(MimeType, values_with_parameters_are_benign)
{
    EXPECT_TRUE(Waap::MimeType::isBenignMimeTypeWithParameters("audio/ogg; codecs=opus"));
    EXPECT_TRUE(Waap::MimeType::isBenignMimeTypeWithParameters("text/html;profile=mcp-app"));
    EXPECT_TRUE(Waap::MimeType::isBenignMimeTypeWithParameters("application/json; charset=utf-8"));
    EXPECT_TRUE(Waap::MimeType::isBenignMimeTypeWithParameters("multipart/form-data; boundary=abc-123; charset=utf-8"));
}

TEST(MimeType, payloads_and_plain_values_are_still_scanned)
{
    EXPECT_FALSE(Waap::MimeType::isBenignMimeTypeWithParameters("audio/ogg"));
    EXPECT_TRUE(Waap::MimeType::isBenignMimeTypeWithParameters("audio/ogg; codecs=opus;"));
    EXPECT_FALSE(Waap::MimeType::isBenignMimeTypeWithParameters("audio/ogg; codecs="));
    EXPECT_FALSE(Waap::MimeType::isBenignMimeTypeWithParameters("audio/ogg; $(id)"));
    EXPECT_FALSE(Waap::MimeType::isBenignMimeTypeWithParameters("text/html; x=<script>"));
    EXPECT_FALSE(Waap::MimeType::isBenignMimeTypeWithParameters("text/html; x=\"quoted\""));
    EXPECT_FALSE(Waap::MimeType::isBenignMimeTypeWithParameters("audio/ogg; codecs=opus; evil=$(id)"));
    EXPECT_FALSE(Waap::MimeType::isBenignMimeTypeWithParameters("audio/ogg; codecs=opus /etc/passwd"));
    EXPECT_FALSE(Waap::MimeType::isBenignMimeTypeWithParameters("not-a-mime; key=value"));
    EXPECT_FALSE(Waap::MimeType::isBenignMimeTypeWithParameters("audio/ogg;"));
}
