#pragma once
#include "common/http.hpp"

namespace cs {
// Для каждого запроса создаёт отдельное HTTPS-соединение с проверкой имени.
class HttpsClient {
  public:
    HttpsClient(std::string host, std::string port, const std::string &ca_file, std::size_t limit);
    Response request(http::verb method, std::string_view target, std::string_view token = {}, Bytes body = {},
                     std::string_view content_type = "application/json", std::string_view filename = {});

  private:
    net::awaitable<Response> exchange(Request message);
    std::string host;
    std::string port;
    std::size_t limit;
    ssl::context tls{ssl::context::tls_client};
};
} // namespace cs
