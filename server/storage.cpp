#include "server/storage.hpp"
#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <openssl/sha.h>
#include <sodium.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

namespace cs {
namespace fs = std::filesystem;
using Json = nlohmann::json;
namespace {
[[noreturn]] void io_error() { throw std::system_error(errno, std::generic_category(), "Хранилище"); }

class Descriptor {
  public:
    explicit Descriptor(int descriptor) : value(descriptor) {
        if (value < 0)
            io_error();
    }
    ~Descriptor() {
        if (value >= 0)
            close(value);
    }
    Descriptor(const Descriptor &) = delete;
    Descriptor &operator=(const Descriptor &) = delete;
    int get() const { return value; }
    int release() { return std::exchange(value, -1); }

  private:
    int value;
};

// Подготовленный запрос владеет дескриптором SQLite и копиями привязанных строк.
class Query {
  public:
    Query(sqlite3 *db, const char *sql) {
        sqlite3_stmt *raw = nullptr;
        const int status = sqlite3_prepare_v2(db, sql, -1, &raw, nullptr);
        statement.reset(raw);
        check(status);
    }
    void bind(int index, std::string_view value) {
        check(sqlite3_bind_text(statement.get(), index, value.data(), static_cast<int>(value.size()),
                                SQLITE_TRANSIENT));
    }
    void bind(int index, std::int64_t value) { check(sqlite3_bind_int64(statement.get(), index, value)); }
    int step() { return sqlite3_step(statement.get()); }
    bool row() {
        const auto code = step();
        if (code == SQLITE_ROW)
            return true;
        check(code == SQLITE_DONE ? SQLITE_OK : code);
        return false;
    }
    void execute() {
        if (step() != SQLITE_DONE)
            throw std::runtime_error("Ошибка записи SQLite");
    }
    std::int64_t number(int column) const { return sqlite3_column_int64(statement.get(), column); }
    std::string str(int column) const {
        return reinterpret_cast<const char *>(sqlite3_column_text(statement.get(), column));
    }

  private:
    static void check(int status) {
        if (status != SQLITE_OK)
            throw std::runtime_error("Ошибка SQLite");
    }
    std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> statement{nullptr, sqlite3_finalize};
};

void execute_sql(sqlite3 *db, const char *sql) {
    if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK) {
        throw std::runtime_error(sqlite3_errmsg(db));
    }
}

bool is_hex(std::string_view text, std::size_t length) {
    return text.size() == length &&
           std::ranges::all_of(text, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

void validate_credentials(std::string_view username, std::string_view password) {
    const bool valid_username =
        username.size() >= 3 && username.size() <= 32 && std::ranges::all_of(username, [](unsigned char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' ||
                   c == '-';
        });
    if (!valid_username || password.size() < 8 || password.size() > 256) {
        throw ApiError(400, "Логин: 3–32 латинских символа, цифры, _ или -. Пароль: 8–256 байт");
    }
}

std::string hash_password(std::string_view password) {
    std::array<char, crypto_pwhash_STRBYTES> hash{};
    if (crypto_pwhash_str_alg(hash.data(), password.data(), password.size(),
                              crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE,
                              crypto_pwhash_ALG_ARGON2ID13) != 0) {
        throw std::runtime_error("Ошибка Argon2id");
    }
    return hash.data();
}

std::string hash_token(std::string_view token) {
    if (!is_hex(token, 64))
        throw ApiError(401, "Недействительная сессия");
    const auto bytes = from_hex(token);
    std::array<Byte, SHA256_DIGEST_LENGTH> digest{};
    if (!SHA256(bytes.data(), bytes.size(), digest.data()))
        throw std::runtime_error("Ошибка SHA-256");
    return to_hex(digest);
}

std::string file_name(const std::string &id) {
    if (!is_hex(id, 32))
        throw ApiError(400, "Неверный идентификатор файла");
    return id + ".enc";
}

void validate_name(const std::string &name) {
    if (name.empty() || name.size() > 255 || name == "." || name == ".." ||
        std::ranges::any_of(name,
                            [](unsigned char c) { return c < 32 || c == 127 || c == '/' || c == '\\'; })) {
        throw ApiError(400, "Недопустимое имя файла");
    }
    try {
        static_cast<void>(Json(name).dump());
    } catch (const Json::type_error &) {
        throw ApiError(400, "Имя файла должно быть в UTF-8");
    }
}

Json metadata(const Query &query) {
    return {{"id", query.str(0)},         {"name", query.str(1)},
            {"size", query.number(2)},    {"encrypted_size", query.number(3)},
            {"path", "/" + query.str(4)}, {"created_at", query.number(5)}};
}

constexpr auto select_one =
    "SELECT id, original_name, original_size, encrypted_size, storage_path, created_at "
    "FROM files WHERE user_id = ? AND id = ?";

void select_file(Query &query, std::int64_t user, const std::string &id) {
    query.bind(1, user);
    query.bind(2, id);
    if (!query.row())
        throw ApiError(404, "Файл не найден");
}
} // namespace

ApiError::ApiError(unsigned status, const char *message) : std::runtime_error(message), status(status) {}

Storage::Storage(const fs::path &root, unsigned token_ttl) : token_ttl(token_ttl) {
    if (sodium_init() < 0)
        throw std::runtime_error("Не удалось запустить libsodium");
    fs::create_directories(root);
    fs::create_directory(root / "files");
    const Descriptor root_fd(open(root.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (flock(root_fd.get(), LOCK_EX | LOCK_NB) != 0)
        io_error();
    Descriptor files(openat(root_fd.get(), "files", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    // Блокировку держим на том же каталоге, относительно которого открываем файлы.
    if (flock(files.get(), LOCK_EX | LOCK_NB) != 0)
        io_error();
    struct stat root_info {
    }, files_info{};
    if (fstat(root_fd.get(), &root_info) != 0 || fstat(files.get(), &files_info) != 0)
        io_error();
    if (root_info.st_uid != geteuid() || files_info.st_uid != geteuid() ||
        ((root_info.st_mode | files_info.st_mode) & 0077) != 0) {
        throw std::runtime_error("Каталог данных и files должны принадлежать серверу и иметь права 0700");
    }
    sqlite3 *raw = nullptr;
    const auto db_path = fs::canonical(root) / "database.sqlite3";
    const auto status = sqlite3_open_v2(
        db_path.c_str(), &raw, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOFOLLOW, nullptr);
    database.reset(raw);
    if (status != SQLITE_OK)
        throw std::runtime_error(raw ? sqlite3_errmsg(raw) : "Не удалось открыть SQLite");
    execute_sql(raw, R"sql(
        PRAGMA foreign_keys = ON;
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = FULL;
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT (unixepoch())
        );
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
            token_hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL DEFAULT (unixepoch()),
            expires_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS sessions_expiration ON sessions(expires_at);
        CREATE TABLE IF NOT EXISTS files (
            id TEXT NOT NULL PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
            original_name TEXT NOT NULL, storage_path TEXT NOT NULL UNIQUE,
            original_size INTEGER NOT NULL CHECK(original_size >= 0),
            encrypted_size INTEGER NOT NULL CHECK(encrypted_size > 0),
            created_at INTEGER NOT NULL DEFAULT (unixepoch())
        );
        CREATE INDEX IF NOT EXISTS files_owner ON files(user_id, created_at);
    )sql");
    // Удаляем остатки незавершённых загрузок и удаления после аварийного выхода.
    for (const auto &entry : fs::directory_iterator("/proc/self/fd/" + std::to_string(files.get()))) {
        const auto name = entry.path().filename().string();
        if (name.size() != 36 || !is_hex(std::string_view{name}.substr(0, 32), 32))
            continue;
        bool orphan = name.ends_with(".tmp");
        if (name.ends_with(".enc")) {
            Query query(raw, "SELECT 1 FROM files WHERE id = ?");
            query.bind(1, std::string_view{name}.substr(0, 32));
            orphan = !query.row();
        }
        if (orphan && unlinkat(files.get(), name.c_str(), 0) != 0)
            io_error();
    }
    if (fsync(files.get()) != 0)
        io_error();
    dummy_hash = hash_password(to_hex(random_bytes(32)));
    directory = files.release();
}

Storage::~Storage() {
    database.reset();
    close(directory);
}

void Storage::register_user(const std::string &username, const std::string &password) {
    validate_credentials(username, password);
    const auto hash = hash_password(password);
    std::lock_guard lock(mutex);
    Query insert(database.get(),
                 "INSERT INTO users(username,password_hash) VALUES(?,?) ON CONFLICT(username) DO NOTHING");
    insert.bind(1, username);
    insert.bind(2, hash);
    insert.execute();
    if (sqlite3_changes(database.get()) == 0)
        throw ApiError(409, "Логин уже занят");
}

std::string Storage::login(const std::string &username, const std::string &password) {
    validate_credentials(username, password);
    std::int64_t id = 0;
    std::string hash = dummy_hash;
    {
        std::lock_guard lock(mutex);
        Query query(database.get(), "SELECT id,password_hash FROM users WHERE username = ?");
        query.bind(1, username);
        if (query.row()) {
            id = query.number(0);
            hash = query.str(1);
        }
    }
    // Для неизвестного логина тоже выполняем Argon2id. SQLite в это время свободна.
    if (crypto_pwhash_str_verify(hash.c_str(), password.data(), password.size()) != 0 || id == 0) {
        throw ApiError(401, "Неверный логин или пароль");
    }
    const auto token = to_hex(random_bytes(32));
    std::lock_guard lock(mutex);
    execute_sql(database.get(), "DELETE FROM sessions WHERE expires_at <= unixepoch()");
    Query insert(database.get(),
                 "INSERT INTO sessions(user_id,token_hash,expires_at) VALUES(?,?,unixepoch()+?)");
    insert.bind(1, id);
    insert.bind(2, hash_token(token));
    insert.bind(3, token_ttl);
    insert.execute();
    return token;
}

std::int64_t Storage::authorize(std::string_view token) {
    const auto hash = hash_token(token);
    std::lock_guard lock(mutex);
    Query query(database.get(),
                "SELECT user_id FROM sessions WHERE token_hash = ? AND expires_at > unixepoch()");
    query.bind(1, hash);
    if (!query.row())
        throw ApiError(401, "Сессия истекла или недействительна");
    return query.number(0);
}

void Storage::logout(std::string_view token) {
    std::lock_guard lock(mutex);
    Query query(database.get(), "DELETE FROM sessions WHERE token_hash = ?");
    query.bind(1, hash_token(token));
    query.execute();
}

Json Storage::list(std::int64_t user) {
    std::lock_guard lock(mutex);
    Query query(database.get(),
                "SELECT id, original_name, original_size, encrypted_size, storage_path, created_at "
                "FROM files WHERE user_id = ? ORDER BY created_at DESC, id");
    query.bind(1, user);
    auto result = Json::array();
    while (query.row())
        result.push_back(metadata(query));
    return result;
}

Json Storage::upload(std::int64_t user, const std::string &name, Input encrypted) {
    validate_name(name);
    const auto header = inspect_container(encrypted);
    const auto id = to_hex(random_bytes(16));
    const auto final_name = file_name(id);
    const auto temporary = id + ".tmp";
    Descriptor fd(
        openat(directory, temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    bool published = false;
    try {
        while (!encrypted.empty()) {
            const auto written = write(fd.get(), encrypted.data(), encrypted.size());
            if (written < 0 && errno == EINTR)
                continue;
            if (written <= 0)
                io_error();
            encrypted = encrypted.subspan(static_cast<std::size_t>(written));
        }
        if (fsync(fd.get()) != 0)
            io_error();
        std::lock_guard lock(mutex);
        // RENAME_NOREPLACE сохраняет существующий объект даже при совпадении идентификаторов.
        if (renameat2(directory, temporary.c_str(), directory, final_name.c_str(), RENAME_NOREPLACE) != 0)
            io_error();
        published = true;
        if (fsync(directory) != 0)
            io_error();
        struct stat info {};
        if (fstat(fd.get(), &info) != 0)
            io_error();
        execute_sql(database.get(), "BEGIN IMMEDIATE");
        try {
            Query insert(
                database.get(),
                "INSERT INTO files(id,user_id,original_name,storage_path,original_size,encrypted_size) "
                "VALUES(?,?,?,?,?,?) RETURNING "
                "id,original_name,original_size,encrypted_size,storage_path,created_at");
            insert.bind(1, id);
            insert.bind(2, user);
            insert.bind(3, name);
            insert.bind(4, "files/" + final_name);
            insert.bind(5, static_cast<std::int64_t>(header.plaintext_size));
            insert.bind(6, info.st_size);
            if (!insert.row())
                throw std::runtime_error("Не созданы метаданные");
            auto result = metadata(insert);
            insert.execute();
            execute_sql(database.get(), "COMMIT");
            return result;
        } catch (...) {
            sqlite3_exec(database.get(), "ROLLBACK", nullptr, nullptr, nullptr);
            throw;
        }
    } catch (...) {
        // При совсем неудачной записи осиротевший файл удалит проверка при запуске.
        unlinkat(directory, published ? final_name.c_str() : temporary.c_str(), 0);
        throw;
    }
}

Bytes Storage::download(std::int64_t user, const std::string &id) {
    const auto name = file_name(id);
    std::unique_lock lock(mutex);
    std::int64_t size = 0;
    {
        Query query(database.get(), select_one);
        select_file(query, user, id);
        size = query.number(3);
    }
    const int file = openat(directory, name.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (file < 0 && errno == ELOOP)
        throw ApiError(403, "Доступ к символической ссылке запрещён");
    Descriptor fd(file);
    lock.unlock();
    struct stat info {};
    if (fstat(fd.get(), &info) != 0)
        io_error();
    if (!S_ISREG(info.st_mode) || size != info.st_size || size <= 0 ||
        size > static_cast<std::int64_t>(maximum_limit + header_size + 16 + tag_size)) {
        throw std::runtime_error("Файл хранилища повреждён");
    }
    // Открытый дескриптор остаётся действителен при параллельном удалении имени.
    Bytes content(static_cast<std::size_t>(size));
    for (std::size_t offset = 0; offset < content.size();) {
        const auto count = read(fd.get(), content.data() + offset, content.size() - offset);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            throw std::runtime_error("Не удалось прочитать файл");
        offset += static_cast<std::size_t>(count);
    }
    return content;
}

void Storage::remove(std::int64_t user, const std::string &id) {
    const auto name = file_name(id);
    std::lock_guard lock(mutex);
    Query erase(database.get(), "DELETE FROM files WHERE user_id = ? AND id = ?");
    erase.bind(1, user);
    erase.bind(2, id);
    erase.execute();
    if (sqlite3_changes(database.get()) == 0)
        throw ApiError(404, "Файл не найден");
    // Удаление строки лишает файл видимости. Остаток после сбоя убирает запуск.
    if (unlinkat(directory, name.c_str(), 0) != 0 && errno != ENOENT)
        io_error();
}
} // namespace cs
