// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.JSON/Reader.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <initializer_list>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "SerialAuth.Encoding/UTF8.hpp"
#include "SerialAuth.JSON/Escape.hpp"

namespace SerialAuth::JSON
{
    namespace
    {
        bool IsSpace(char character)
        {
            return character == ' ' || character == '\n' || character == '\r' || character == '\t';
        }
    }

    Reader::Reader(std::span<char> text)
        : m_text(text)
    {}

    bool Reader::ReadObject(std::initializer_list<Field> fields)
    {
        if (!Encoding::UTF8::IsValid({m_text.data(), m_text.size()}) || !Skip('{'))
        {
            return false;
        }

        bool isClosed = Skip('}');

        while (!isClosed)
        {
            const std::optional<std::string_view> name = ReadString();
            const bool hasValue = name && Skip(':');
            const std::optional<std::string_view> value = hasValue ? ReadString() : std::nullopt;

            if (!value)
            {
                return false;
            }

            for (const auto& [wanted, target] : fields)
            {
                if (*name != wanted)
                {
                    continue;
                }

                if (target.data() != nullptr)
                {
                    return false;
                }

                target = *value;
                break;
            }

            isClosed = Skip('}');

            if (!isClosed && !Skip(','))
            {
                return false;
            }
        }

        return std::ranges::all_of(m_text, IsSpace);
    }

    std::optional<std::string_view> Reader::ReadString()
    {
        if (!Skip('"'))
        {
            return std::nullopt;
        }

        const std::string_view text(m_text.data(), m_text.size());
        const std::size_t size = Escape::Find(text);

        if (!text.substr(size).starts_with('"'))
        {
            return ReadEscaped(size);
        }

        m_text = m_text.subspan(size + 1);
        return text.substr(0, size);
    }

    std::optional<std::string_view> Reader::ReadEscaped(std::size_t size)
    {
        std::string_view rest(m_text.data(), m_text.size());
        rest.remove_prefix(size);

        while (rest.starts_with('\\'))
        {
            const std::optional<char32_t> symbol = Escape::Decode(rest);

            if (!symbol)
            {
                return std::nullopt;
            }

            const std::string text = Encoding::UTF8::Encode(*symbol);
            const std::size_t plain = Escape::Find(rest);

            std::ranges::copy(text, m_text.subspan(size).begin());
            std::memmove(m_text.subspan(size + text.size()).data(), rest.data(), plain);

            size += text.size() + plain;
            rest.remove_prefix(plain);
        }

        if (!rest.starts_with('"'))
        {
            return std::nullopt;
        }

        const std::string_view value(m_text.data(), size);
        m_text = m_text.last(rest.size() - 1);
        return value;
    }

    bool Reader::Skip(char expected)
    {
        while (!m_text.empty() && IsSpace(m_text.front()))
        {
            m_text = m_text.subspan(1);
        }

        if (m_text.empty() || m_text.front() != expected)
        {
            return false;
        }

        m_text = m_text.subspan(1);
        return true;
    }
}