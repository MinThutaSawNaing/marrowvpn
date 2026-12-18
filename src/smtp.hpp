#pragma once

#include "models.hpp"

#include <string>

namespace awg {

struct SmtpSendResult {
    bool ok = false;
    std::string message;
};

class SmtpClient {
public:
    static SmtpSendResult send_email(
        const SmtpSettings& cfg,
        const std::string& to_email,
        const std::string& subject,
        const std::string& body_text,
        bool mock_mode = false);
};

} // namespace awg
