#include "client/network.hpp"

namespace cs {
HttpsClient::HttpsClient(std::string host, std::string port, const std::string &ca_file, std::size_t limit)
    : host(std::move(host)), port(std::move(port)), limit(limit) {
    if (!SSL_CTX_set_min_proto_version(tls.native_handle(), TLS1_2_VERSION)) {
        throw std::runtime_error("Не удалось настроить версию TLS");
    }
    if (ca_file == "-")
        tls.set_default_verify_paths();
    else
        tls.load_verify_file(ca_file);
    tls.set_verify_mode(ssl::verify_peer);
}

net::awaitable<Response> HttpsClient::exchange(Request message) {
    const auto executor = co_await net::this_coro::executor;
    // Таймер DNS разделяет lifetime резолвера с обработчиком отмены.
    auto resolver = std::make_shared<tcp::resolver>(executor);
    net::steady_timer dns_deadline(executor, std::chrono::seconds(10));
    dns_deadline.async_wait([resolver](beast::error_code error) {
        if (!error)
            resolver->cancel();
    });
    beast::error_code resolve_error;
    const auto endpoints =
        co_await resolver->async_resolve(host, port, net::redirect_error(net::use_awaitable, resolve_error));
    dns_deadline.cancel();
    if (resolve_error)
        throw boost::system::system_error(resolve_error);
    TlsStream stream(executor, tls);
    stream.set_verify_callback(ssl::host_name_verification(host));
    beast::error_code address_error;
    net::ip::make_address(host, address_error);
    if (address_error && !SSL_set_tlsext_host_name(stream.native_handle(), host.c_str())) {
        throw std::runtime_error("Не удалось передать имя сервера TLS");
    }
    auto &transport = beast::get_lowest_layer(stream);
    // Общий предел для подключения, рукопожатия и обмена сообщением.
    transport.expires_after(std::chrono::seconds(30));
    co_await transport.async_connect(endpoints, net::use_awaitable);
    co_await stream.async_handshake(ssl::stream_base::client, net::use_awaitable);
    beast::flat_buffer buffer;
    http::response_parser<Body> parser;
    parser.header_limit(8192);
    parser.body_limit(limit + file_overhead);
    if (message.method() == http::verb::post && message.target() == "/api/files") {
        // Сервер может вернуть 413 по длине из заголовка до отправки файла.
        message.set(http::field::expect, "100-continue");
        http::request_serializer<Body> serializer(message);
        co_await http::async_write_header(stream, serializer, net::use_awaitable);
        http::response_parser<Body> preliminary;
        preliminary.header_limit(8192);
        preliminary.body_limit(small_body_limit);
        co_await http::async_read(stream, buffer, preliminary, net::use_awaitable);
        if (preliminary.get().result() != http::status::continue_) {
            beast::error_code ignored;
            transport.expires_after(std::chrono::seconds(2));
            co_await stream.async_shutdown(net::redirect_error(net::use_awaitable, ignored));
            co_return preliminary.release();
        }
        co_await http::async_write(stream, serializer, net::use_awaitable);
    } else {
        co_await http::async_write(stream, message, net::use_awaitable);
    }
    co_await http::async_read(stream, buffer, parser, net::use_awaitable);
    beast::error_code shutdown_error;
    transport.expires_after(std::chrono::seconds(2));
    co_await stream.async_shutdown(net::redirect_error(net::use_awaitable, shutdown_error));
    co_return parser.release();
}

Response HttpsClient::request(http::verb method, std::string_view target, std::string_view token, Bytes body,
                              std::string_view content_type, std::string_view filename) {
    Request message{method, beast::string_view(target.data(), target.size()), 11};
    const auto authority = (host.find(':') == std::string::npos ? host : "[" + host + "]") + ":" + port;
    message.set(http::field::host, authority);
    if (!token.empty())
        message.set(http::field::authorization, "Bearer " + std::string(token));
    if (!body.empty())
        message.set(http::field::content_type, beast::string_view(content_type.data(), content_type.size()));
    if (!filename.empty()) {
        const auto *name = reinterpret_cast<const Byte *>(filename.data());
        message.set("X-Filename-Hex", to_hex({name, filename.size()}));
    }
    message.body() = std::move(body);
    message.keep_alive(false);
    message.prepare_payload();

    // Меню ждёт результата одной операции. Сам обмен выполняется асинхронно.
    net::io_context io{1};
    auto result = net::co_spawn(io, exchange(std::move(message)), net::use_future);
    io.run();
    return result.get();
}
} // namespace cs
