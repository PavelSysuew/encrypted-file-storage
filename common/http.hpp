#pragma once
#include <utility>
#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/beast.hpp>
#include <boost/beast/ssl.hpp>
#include "common/container.hpp"

namespace cs {
namespace net = boost::asio;
namespace ssl = net::ssl;
namespace beast = boost::beast;
namespace http = beast::http;
using tcp = net::ip::tcp;
using Body = http::vector_body<Byte>;
using Request = http::request<Body>;
using Response = http::response<Body>;
using TlsStream = beast::ssl_stream<beast::tcp_stream>;
constexpr std::size_t small_body_limit = 4096;
constexpr std::size_t file_overhead = header_size + 16 + tag_size;

inline std::string_view view(beast::string_view text) { return {text.data(), text.size()}; }
} // namespace cs
