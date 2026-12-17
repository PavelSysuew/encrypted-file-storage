#pragma once
#include "common/container.hpp"
#include <filesystem>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <sqlite3.h>

namespace cs {
class ApiError : public std::runtime_error {
  public:
    ApiError(unsigned status, const char *message);
    unsigned status;
};

// Владеет базой данных и каталогом файлов одного экземпляра сервера.
class Storage {
  public:
    Storage(const std::filesystem::path &root, unsigned token_ttl);
    ~Storage();
    void register_user(const std::string &username, const std::string &password);
    std::string login(const std::string &username, const std::string &password);
    std::int64_t authorize(std::string_view token);
    void logout(std::string_view token);
    nlohmann::json list(std::int64_t user);
    nlohmann::json upload(std::int64_t user, const std::string &name, Input encrypted);
    Bytes download(std::int64_t user, const std::string &id);
    void remove(std::int64_t user, const std::string &id);

  private:
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> database{nullptr, sqlite3_close};
    int directory = -1;
    unsigned token_ttl;
    std::string dummy_hash;
    std::mutex mutex;
};
} // namespace cs
