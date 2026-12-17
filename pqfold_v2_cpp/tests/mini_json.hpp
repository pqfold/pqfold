#pragma once

#include <charconv>
#include <cctype>
#include <cstdint>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace mini_json {
struct Value {
    enum class Type { object, array, string, number, boolean, null_value };
    Type type = Type::null_value;
    std::map<std::string, Value> object;
    std::vector<Value> array;
    std::string string;
    std::uint64_t number = 0;
    bool boolean = false;
    mutable bool accessed = false;
    const Value& operator[](std::string_view key) const {
        if (type != Type::object) throw std::runtime_error("expected JSON object");
        auto it = object.find(std::string(key));
        if (it == object.end()) throw std::runtime_error("missing JSON field: " + std::string(key));
        it->second.accessed = true;
        return it->second;
    }
    const Value& operator[](std::size_t index) const {
        if (type != Type::array || index >= array.size()) throw std::runtime_error("invalid JSON index");
        array[index].accessed = true;
        return array[index];
    }
    void require_accessed() const {
        if (!accessed) throw std::runtime_error("unverified JSON field");
        if (type == Type::object) {
            for (const auto& [key, value] : object) {
                if (!value.accessed) throw std::runtime_error("unverified JSON field: " + key);
                value.require_accessed();
            }
        } else if (type == Type::array) {
            for (const auto& v : array) v.require_accessed();
        }
    }
};
class Parser {
public:
    explicit Parser(std::string_view input) : input_(input) {}
    Value parse() {
        auto v = value();
        space();
        if (pos_ != input_.size()) fail();
        return v;
    }
private:
    [[noreturn]] void fail() const { throw std::runtime_error("invalid JSON at " + std::to_string(pos_)); }
    void space() { while (pos_ < input_.size() && std::isspace(static_cast<unsigned char>(input_[pos_]))) ++pos_; }
    bool take(char c) {
        space();
        if (pos_ < input_.size() && input_[pos_] == c) { ++pos_; return true; }
        return false;
    }
    std::string str() {
        if (!take('"')) fail();
        std::string out;
        while (pos_ < input_.size()) {
            const char c = input_[pos_++];
            if (c == '"') return out;
            if (static_cast<unsigned char>(c) < 0x20 || c == '\\') fail();
            out += c;
        }
        fail();
    }
    Value value() {
        space();
        if (pos_ == input_.size()) fail();
        Value v;
        if (take('{')) {
            v.type = Value::Type::object;
            if (take('}')) return v;
            do {
                auto key = str();
                if (!take(':')) fail();
                if (!v.object.emplace(std::move(key), value()).second) fail();
            } while (take(','));
            if (!take('}')) fail();
        } else if (take('[')) {
            v.type = Value::Type::array;
            if (take(']')) return v;
            do { v.array.push_back(value()); } while (take(','));
            if (!take(']')) fail();
        } else if (input_[pos_] == '"') {
            v.type = Value::Type::string; v.string = str();
        } else if (input_[pos_] >= '0' && input_[pos_] <= '9') {
            v.type = Value::Type::number;
            const char* begin = input_.data() + pos_;
            const char* end = input_.data() + input_.size();
            const auto result = std::from_chars(begin, end, v.number);
            if (result.ec != std::errc{}) fail();
            pos_ += static_cast<std::size_t>(result.ptr - begin);
        } else if (input_.substr(pos_, 4) == "true") {
            v.type = Value::Type::boolean; v.boolean = true; pos_ += 4;
        } else if (input_.substr(pos_, 5) == "false") {
            v.type = Value::Type::boolean; v.boolean = false; pos_ += 5;
        } else if (input_.substr(pos_, 4) == "null") {
            v.type = Value::Type::null_value; pos_ += 4;
        } else fail();
        return v;
    }
    std::string_view input_;
    std::size_t pos_ = 0;
};
}
