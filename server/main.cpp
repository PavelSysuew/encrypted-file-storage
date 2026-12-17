#include "common/http.hpp"
#include "server/storage.hpp"
#include <charconv>
#include <iostream>
#include <sys/stat.h>

namespace cs {
namespace {
using Json = nlohmann::json;

Response response(unsigned code, std::string_view content_type, Bytes body) {
    Response result{static_cast<http::status>(code), 11};
    result.set(http::field::content_type, beast::string_view(content_type.data(), content_type.size()));
    result.set(http::field::cache_control, "no-store");
    result.body() = std::move(body);
    result.keep_alive(false);
    result.prepare_payload();
    return result;
}

Response json(unsigned code, const Json &value) {
    const auto body = value.dump();
    return response(code, "application/json", Bytes(body.begin(), body.end()));
}

bool is_upload(const Request &request) {
    return request.method() == http::verb::post && request.target() == "/api/files";
}

class Api {
  public:
    Api(Storage &storage, std::size_t limit) : storage(storage), limit(limit) {}

    Response handle(const Request &request) {
        try {
            return route(request);
        } catch (const ApiError &error) {
            return json(error.status, {{"error", error.what()}});
        } catch (const Json::exception &) {
            return json(400, {{"error", "Проверьте поля и синтаксис JSON"}});
        } catch (const std::invalid_argument &error) {
            return json(400, {{"error", error.what()}});
        } catch (const std::exception &error) {
            std::cerr << "Внутренняя ошибка: " << error.what() << '\n';
            return json(500, {{"error", "Внутренняя ошибка сервера"}});
        }
    }

    std::size_t body_limit(const Request &request) const {
        return is_upload(request) ? limit + file_overhead : small_body_limit;
    }

  private:
    Response route(const Request &request) {
        const auto method = request.method();
        const auto target = view(request.target());
        if (method == http::verb::post && (target == "/api/register" || target == "/api/login")) {
            if (request[http::field::content_type] != "application/json") {
                throw ApiError(400, "Ожидается application/json");
            }
            const auto body = Json::parse(request.body());
            const auto &username = body.at("username").get_ref<const std::string &>();
            const auto &password = body.at("password").get_ref<const std::string &>();
            if (target == "/api/register") {
                storage.register_user(username, password);
                return json(201, {{"message", "Пользователь зарегистрирован"}});
            }
            return json(200, {{"token", storage.login(username, password)}});
        }
        const bool logout = method == http::verb::post && target == "/api/logout";
        const bool item = target.starts_with("/api/files/");
        if (!logout && target != "/api/files" && !item)
            throw ApiError(404, "Маршрут не найден");
        const auto authorization = view(request[http::field::authorization]);
        if (!authorization.starts_with("Bearer "))
            throw ApiError(401, "Требуется авторизация");
        const auto token = authorization.substr(7);
        const auto user = storage.authorize(token);
        if (logout) {
            storage.logout(token);
            return response(204, "application/json", {});
        }
        if (target == "/api/files" && method == http::verb::get)
            return json(200, storage.list(user));
        if (is_upload(request)) {
            if (request[http::field::content_type] != "application/octet-stream") {
                throw ApiError(400, "Ожидается application/octet-stream");
            }
            const auto header = inspect_container(request.body());
            if (header.plaintext_size > limit)
                throw ApiError(413, "Файл превышает лимит сервера");
            const auto name_hex = view(request["X-Filename-Hex"]);
            if (name_hex.empty() || name_hex.size() > 510)
                throw ApiError(400, "Укажите имя файла");
            const auto filename = from_hex(name_hex);
            return json(201,
                        storage.upload(user, std::string(filename.begin(), filename.end()), request.body()));
        }
        if (item) {
            const std::string id(target.substr(std::string_view("/api/files/").size()));
            if (method == http::verb::get) {
                return response(200, "application/octet-stream", storage.download(user, id));
            }
            if (method == http::verb::delete_) {
                storage.remove(user, id);
                return response(204, "application/json", {});
            }
        }
        throw ApiError(405, "Метод не поддерживается");
    }

    Storage &storage;
    std::size_t limit;
};

class Session : public std::enable_shared_from_this<Session> {
  public:
    Session(tcp::socket socket, ssl::context &tls, Api &api, net::thread_pool &workers, unsigned &active)
        : stream(std::move(socket), tls), api(api), workers(workers), active(active) {
        ++active;
        parser.header_limit(8192);
        // После заголовка устанавливаем меньший лимит для команд с JSON.
        parser.body_limit(api.body_limit(Request{http::verb::post, "/api/files", 11}));
    }
    ~Session() { --active; }

    void start() {
        deadline();
        stream.async_handshake(ssl::stream_base::server, [self = shared_from_this()](auto error) {
            if (!error)
                self->read_header();
        });
    }

  private:
    void deadline() { beast::get_lowest_layer(stream).expires_after(std::chrono::seconds(30)); }

    void read_header() {
        deadline();
        http::async_read_header(stream, buffer, parser, [self = shared_from_this()](auto error, std::size_t) {
            if (error)
                return self->read_error(error);
            const auto limit = self->api.body_limit(self->parser.get());
            if (self->parser.content_length().value_or(0) > limit) {
                return self->write(json(413, {{"error", "Превышен размер запроса"}}));
            }
            const auto expectation = self->parser.get()[http::field::expect];
            self->parser.body_limit(limit);
            if (expectation.empty())
                return self->read_body();
            if (!beast::iequals(expectation, "100-continue")) {
                return self->write(json(417, {{"error", "Ожидается Expect: 100-continue"}}));
            }
            self->continue_request();
        });
    }

    void continue_request() {
        // Клиент с Expect ждёт разрешения до отправки тела. Лимит уже проверен.
        outgoing = Response{http::status::continue_, 11};
        deadline();
        http::async_write(stream, outgoing, [self = shared_from_this()](auto error, std::size_t) {
            if (!error)
                self->read_body();
        });
    }

    void read_body() {
        deadline();
        http::async_read(stream, buffer, parser, [self = shared_from_this()](auto error, std::size_t) {
            if (error)
                return self->read_error(error);
            self->dispatch();
        });
    }

    void read_error(beast::error_code error) {
        if (error == http::error::body_limit) {
            write(json(413, {{"error", "Превышен размер запроса"}}));
        } else if (error.category() == make_error_code(http::error::bad_method).category() &&
                   error != http::error::end_of_stream && error != http::error::partial_message) {
            write(json(400, {{"error", "Некорректный HTTP-запрос"}}));
        }
    }

    void dispatch() {
        // Передаём полное сообщение рабочему потоку. Сокетом продолжает владеть io_context.
        const auto executor = stream.get_executor();
        net::post(workers, [self = shared_from_this(), executor] {
            auto result = self->api.handle(self->parser.get());
            net::post(executor,
                      [self, result = std::move(result)]() mutable { self->write(std::move(result)); });
        });
    }

    void write(Response result) {
        outgoing = std::move(result);
        deadline();
        http::async_write(stream, outgoing, [self = shared_from_this()](auto error, std::size_t) {
            if (!error) {
                beast::get_lowest_layer(self->stream).expires_after(std::chrono::seconds(2));
                self->stream.async_shutdown([self](auto) {});
            }
        });
    }

    TlsStream stream;
    Api &api;
    net::thread_pool &workers;
    unsigned &active;
    beast::flat_buffer buffer;
    http::request_parser<Body> parser;
    Response outgoing;
};

// Один цикл сети и ограниченный пул для Argon2id и работы с хранилищем.
class Listener {
  public:
    explicit Listener(tcp::endpoint endpoint)
        : acceptor(io), signals(io, SIGINT, SIGTERM), tls(ssl::context::tls_server), workers(2) {
        acceptor.open(endpoint.protocol());
        acceptor.set_option(tcp::acceptor::reuse_address(true));
        acceptor.bind(endpoint);
        acceptor.listen();
    }
    void run(Api &api, const char *certificate, const char *key) {
        if (!SSL_CTX_set_min_proto_version(tls.native_handle(), TLS1_2_VERSION)) {
            throw std::runtime_error("Не удалось настроить версию TLS");
        }
        tls.use_certificate_chain_file(certificate);
        tls.use_private_key_file(key, ssl::context::pem);
        if (SSL_CTX_check_private_key(tls.native_handle()) != 1)
            throw std::runtime_error("Ключ TLS не совпадает с сертификатом");
        signals.async_wait([this](auto error, int) {
            if (!error)
                io.stop();
        });
        accept(api);
        std::cout << "CryptoStorage HTTPS " << acceptor.local_endpoint() << std::endl;
        io.run();
        workers.join();
    }

  private:
    void accept(Api &api) {
        acceptor.async_accept([this, &api](auto error, tcp::socket socket) {
            if (!error && active < 8)
                std::make_shared<Session>(std::move(socket), tls, api, workers, active)->start();
            if (error != net::error::operation_aborted)
                accept(api);
        });
    }
    // active должен пережить обработчики, которые io уничтожает при выходе.
    unsigned active = 0;
    net::io_context io{1};
    tcp::acceptor acceptor;
    net::signal_set signals;
    ssl::context tls;
    net::thread_pool workers;
};

unsigned parse_number(std::string_view input, unsigned maximum, const char *message) {
    unsigned result = 0;
    const auto [end, error] = std::from_chars(input.data(), input.data() + input.size(), result);
    if (error != std::errc{} || end != input.data() + input.size() || result == 0 || result > maximum) {
        throw std::invalid_argument(message);
    }
    return result;
}
} // namespace
} // namespace cs

int main(int argc, char **argv) {
    if (argc < 4 || argc > 8) {
        std::cerr << "Использование: server DATA CERT KEY [PORT [LIMIT_MIB [TOKEN_TTL_SECONDS [ADDRESS]]]]\n";
        return 2;
    }
    try {
        umask(0077);
        const auto port = argc > 4 ? cs::parse_number(argv[4], 65535, "Неверный порт") : 8443;
        const auto limit = argc > 5 ? cs::parse_limit(argv[5]) : cs::default_limit;
        const auto ttl = argc > 6 ? cs::parse_number(argv[6], 604800, "Неверный срок сессии") : 3600;
        const auto address = cs::net::ip::make_address(argc > 7 ? argv[7] : "127.0.0.1");
        cs::Storage storage(argv[1], ttl);
        cs::Api api(storage, limit);
        cs::Listener listener({address, static_cast<unsigned short>(port)});
        listener.run(api, argv[2], argv[3]);
    } catch (const std::exception &error) {
        std::cerr << "Ошибка сервера: " << error.what() << '\n';
        return 1;
    }
}
