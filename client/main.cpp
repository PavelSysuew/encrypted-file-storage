#include "client/network.hpp"
#include "crypto/file.hpp"
#include <cerrno>
#include <filesystem>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
#include <termios.h>
#include <unistd.h>

namespace cs {
namespace {
namespace fs = std::filesystem;
using Json = nlohmann::json;

class EndOfInput {};

// Выключает отображение только на время чтения секрета с терминала.
class HiddenInput {
  public:
    HiddenInput() : terminal(isatty(STDIN_FILENO) == 1) {
        if (!terminal)
            return;
        if (tcgetattr(STDIN_FILENO, &original) != 0)
            throw std::runtime_error("Не удалось прочитать настройки терминала");
        auto hidden = original;
        hidden.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        if (tcsetattr(STDIN_FILENO, TCSANOW, &hidden) != 0)
            throw std::runtime_error("Не удалось скрыть ввод");
    }
    ~HiddenInput() {
        if (terminal) {
            tcsetattr(STDIN_FILENO, TCSANOW, &original);
            std::cout << '\n';
        }
    }

  private:
    bool terminal;
    termios original{};
};

std::string prompt(std::string_view question, bool secret = false) {
    std::cout << question << std::flush;
    std::string answer;
    if (secret) {
        HiddenInput hidden;
        if (!std::getline(std::cin, answer))
            throw EndOfInput{};
    } else if (!std::getline(std::cin, answer)) {
        throw EndOfInput{};
    }
    return answer;
}

Bytes read_file(const fs::path &path, std::size_t limit) {
    if (!fs::is_regular_file(path))
        throw std::runtime_error("Укажите существующий обычный файл");
    const auto size = fs::file_size(path);
    if (size > limit)
        throw std::runtime_error("Файл превышает лимит клиента");
    std::ifstream input(path, std::ios::binary);
    if (!input)
        throw std::runtime_error("Не удалось открыть файл");
    Bytes bytes(static_cast<std::size_t>(size));
    if (!bytes.empty() &&
        !input.read(reinterpret_cast<char *>(bytes.data()), static_cast<std::streamsize>(bytes.size()))) {
        throw std::runtime_error("Не удалось прочитать файл полностью");
    }
    if (input.peek() != std::char_traits<char>::eof() || input.bad()) {
        throw std::runtime_error("Размер файла изменился при чтении");
    }
    return bytes;
}

// Записывает проверенный файл рядом с получателем и публикует его атомарно.
void save_file(const fs::path &destination, Input bytes, bool overwrite) {
    auto pattern = (destination.parent_path() / ".cryptostorage-XXXXXX").string();
    const int fd = mkstemp(pattern.data());
    if (fd < 0)
        throw std::runtime_error("Не удалось создать временный файл");
    bool open = true;
    try {
        while (!bytes.empty()) {
            const auto count = write(fd, bytes.data(), bytes.size());
            if (count < 0 && errno == EINTR)
                continue;
            if (count <= 0)
                throw std::runtime_error("Ошибка записи файла");
            bytes = bytes.subspan(static_cast<std::size_t>(count));
        }
        const int synced = fsync(fd);
        const int closed = close(fd);
        open = false;
        if (synced != 0 || closed != 0)
            throw std::runtime_error("Не удалось завершить запись файла");
        const int result =
            overwrite ? rename(pattern.c_str(), destination.c_str())
                      : renameat2(AT_FDCWD, pattern.c_str(), AT_FDCWD, destination.c_str(), RENAME_NOREPLACE);
        if (result != 0)
            throw std::runtime_error("Не удалось сохранить файл по указанному пути");
    } catch (...) {
        if (open)
            close(fd);
        unlink(pattern.c_str());
        throw;
    }
}

class Menu {
  public:
    Menu(HttpsClient &client, std::size_t limit) : client(client), limit(limit) {}

    void run() {
        while (true) {
            std::cout << "\n================================\n"
                         "          CryptoStorage\n"
                         "================================\n";
            if (username.empty()) {
                std::cout << "\n1. Регистрация\n2. Вход\n0. Выход\n";
            } else {
                std::cout << "\nПользователь: " << username
                          << "\n\n1. Список файлов\n2. Загрузить файл\n3. Скачать файл"
                             "\n4. Удалить файл\n5. Выйти из аккаунта\n0. Завершить программу\n";
            }
            try {
                const auto action = prompt("\nВыберите действие: ");
                if (action == "0")
                    return;
                if (username.empty()) {
                    if (action == "1")
                        credentials(true);
                    else if (action == "2")
                        credentials(false);
                    else
                        std::cout << "Нет такого пункта меню\n";
                } else {
                    if (action == "1")
                        static_cast<void>(list());
                    else if (action == "2")
                        upload();
                    else if (action == "3")
                        download();
                    else if (action == "4")
                        remove();
                    else if (action == "5") {
                        send(http::verb::post, "/api/logout");
                        clear_session();
                    } else
                        std::cout << "Нет такого пункта меню\n";
                }
            } catch (const EndOfInput &) {
                return;
            } catch (const boost::system::system_error &error) {
                std::cerr << "Ошибка соединения или проверки TLS: " << error.code().message() << '\n';
            } catch (const std::exception &error) {
                std::cerr << "Ошибка: " << error.what() << '\n';
            }
        }
    }

  private:
    Response send(http::verb method, const std::string &path, Bytes body = {},
                  std::string_view type = "application/json", std::string_view name = {}) {
        auto result = client.request(method, path, token, std::move(body), type, name);
        const auto status = result.result_int();
        if (status >= 200 && status < 300)
            return result;
        if (status == 401 && !token.empty())
            clear_session();
        const auto error = Json::parse(result.body(), nullptr, false);
        if (error.is_object() && error.contains("error") && error["error"].is_string()) {
            throw std::runtime_error(error["error"].get<std::string>());
        }
        throw std::runtime_error("Сервер вернул HTTP " + std::to_string(status));
    }

    void clear_session() {
        username.clear();
        token.clear();
    }

    void credentials(bool registration) {
        const auto login = prompt("Логин: ");
        const auto password = prompt("Пароль: ", true);
        const auto request = Json{{"username", login}, {"password", password}}.dump();
        const auto response = send(http::verb::post, registration ? "/api/register" : "/api/login",
                                   Bytes(request.begin(), request.end()));
        if (registration) {
            std::cout << "Регистрация завершена. Войдите в аккаунт.\n";
        } else {
            auto new_token = Json::parse(response.body()).at("token").get<std::string>();
            if (new_token.size() != 64 || from_hex(new_token).size() != 32)
                throw std::runtime_error("Неверный ответ входа");
            username = login;
            token = std::move(new_token);
        }
    }

    Json list() {
        const auto result = send(http::verb::get, "/api/files");
        auto files = Json::parse(result.body());
        if (!files.is_array())
            throw std::runtime_error("Некорректный список файлов");
        if (files.empty())
            std::cout << "У вас пока нет файлов.\n";
        for (std::size_t i = 0; i < files.size(); ++i) {
            const auto &file = files.at(i);
            std::cout << i + 1 << ". " << file.at("name").get<std::string>() << " | " << file.at("size")
                      << " байт исходных, " << file.at("encrypted_size") << " байт в хранилище | "
                      << file.at("path").get<std::string>() << '\n';
        }
        return files;
    }

    std::string choose_file() {
        const auto files = list();
        if (files.empty())
            return {};
        const auto choice = prompt("Номер файла (0 — назад): ");
        if (choice == "0")
            return {};
        for (std::size_t i = 0; i < files.size(); ++i) {
            if (choice == std::to_string(i + 1))
                return files.at(i).at("id").get<std::string>();
        }
        throw std::invalid_argument("Неверный номер файла");
    }

    void upload() {
        const fs::path path = prompt("Путь к файлу: ");
        const auto plaintext = read_file(path, limit);
        const auto choice = prompt("Алгоритм (1 — RC6, 2 — Twofish): ");
        if (choice != "1" && choice != "2")
            throw std::invalid_argument("Неверный выбор алгоритма");
        const auto algorithm = choice == "1" ? Algorithm::rc6 : Algorithm::twofish;
        const auto length = prompt("Длина ключа (128, 192, 256): ");
        if (length != "128" && length != "192" && length != "256")
            throw std::invalid_argument("Неверная длина ключа");
        const auto size = static_cast<std::size_t>(std::stoi(length) / 8);
        const auto source = prompt("Ключ (1 — ввести HEX, 2 — сгенерировать): ");
        Bytes key;
        if (source == "1") {
            key = from_hex(prompt("HEX-ключ: ", true));
        } else if (source == "2") {
            key = random_bytes(size);
            std::cout << "Сохраните сгенерированный ключ. Сервер не сможет его восстановить.\n"
                      << to_hex(key) << '\n';
            if (prompt("Ключ сохранён? [да/нет]: ") != "да")
                return;
        } else {
            throw std::invalid_argument("Неверный выбор источника ключа");
        }
        if (key.size() != size)
            throw std::invalid_argument("Ожидается " + std::to_string(2 * size) + " символов HEX");
        auto encrypted = encrypt_file(plaintext, algorithm, key);
        send(http::verb::post, "/api/files", std::move(encrypted), "application/octet-stream",
             path.filename().string());
        std::cout << "Файл загружен.\n";
    }

    void download() {
        const auto id = choose_file();
        if (id.empty())
            return;
        const fs::path path = prompt("Путь сохранения: ");
        if (path.filename().empty())
            throw std::invalid_argument("Укажите имя файла");
        const bool overwrite = fs::exists(fs::symlink_status(path));
        if (overwrite && prompt("Путь уже существует. Перезаписать? [да/нет]: ") != "да")
            return;
        const auto key = from_hex(prompt("HEX-ключ: ", true));
        if (!valid_key_size(key.size()))
            throw std::invalid_argument("Ключ должен содержать 32, 48 или 64 символа HEX");
        const auto result = send(http::verb::get, "/api/files/" + id);
        const auto plaintext = decrypt_file(result.body(), key);
        if (plaintext.size() > limit)
            throw std::invalid_argument("Файл превышает лимит клиента");
        save_file(path, plaintext, overwrite);
        std::cout << "Файл проверен и сохранён.\n";
    }

    void remove() {
        const auto id = choose_file();
        if (id.empty() || prompt("Удалить выбранный файл? [да/нет]: ") != "да")
            return;
        send(http::verb::delete_, "/api/files/" + id);
        std::cout << "Файл удалён.\n";
    }

    HttpsClient &client;
    std::size_t limit;
    std::string username;
    std::string token;
};
} // namespace
} // namespace cs

int main(int argc, char **argv) {
    if (argc < 4 || argc > 5) {
        std::cerr << "Использование: client HOST PORT CA_FILE [LIMIT_MIB]\n";
        return 2;
    }
    try {
        const auto limit = argc == 5 ? cs::parse_limit(argv[4]) : cs::default_limit;
        cs::HttpsClient client(argv[1], argv[2], argv[3], limit);
        cs::Menu menu(client, limit);
        menu.run();
    } catch (const std::exception &error) {
        std::cerr << "Ошибка запуска клиента: " << error.what() << '\n';
        return 1;
    }
}
