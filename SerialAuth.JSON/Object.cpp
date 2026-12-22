// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.JSON/Object.hpp"

#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace SerialAuth::JSON
{
    namespace
    {
        constexpr std::string_view EscapeLetters = "\"\\/bfnrt";
        constexpr std::string_view EscapedCharacters = "\"\\/\b\f\n\r\t";
        constexpr std::string_view HexDigits = "0123456789abcdef";

        constexpr std::array<bool, 256> Plain = []
        {
            std::array<bool, 256> plain{};
            plain.fill(true);

            for (std::size_t character = 0; character < 0x20; ++character)
            {
                plain[character] = false;
            }

            plain['"'] = false;
            plain['\\'] = false;
            return plain;
        }();

        void SkipWhitespace(std::span<const char> text, std::size_t& position)
        {
            while (position < text.size())
            {
                const char character = text[position];

                if (character != ' ' && character != '\t' && character != '\n' && character != '\r')
                {
                    return;
                }

                ++position;
            }
        }

        bool Consume(std::span<const char> text, std::size_t& position, char expected)
        {
            SkipWhitespace(text, position);

            if (position == text.size() || text[position] != expected)
            {
                return false;
            }

            ++position;
            return true;
        }

        std::optional<std::uint32_t> ReadCodeUnit(std::span<const char> text, std::size_t& position)
        {
            if (text.size() - position < 4)
            {
                return std::nullopt;
            }

            const char* const end = text.data() + position + 4;
            std::uint32_t unit = 0;
            const std::from_chars_result result = std::from_chars(text.data() + position, end, unit, 16);

            if (result.ec != std::errc{} || result.ptr != end)
            {
                return std::nullopt;
            }

            position += 4;
            return unit;
        }

        std::optional<std::string_view> ReadString(std::span<char> text, std::size_t& position)
        {
            if (!Consume(text, position, '"'))
            {
                return std::nullopt;
            }

            const std::size_t start = position;

            while (position < text.size() && Plain[static_cast<std::uint8_t>(text[position])])
            {
                ++position;
            }

            std::size_t written = position;

            while (position < text.size())
            {
                const char character = text[position++];

                if (character == '"')
                {
                    return std::string_view{text.data() + start, written - start};
                }

                if (static_cast<std::uint8_t>(character) < 0x20)
                {
                    return std::nullopt;
                }

                if (character != '\\')
                {
                    text[written++] = character;
                    continue;
                }

                if (position == text.size())
                {
                    return std::nullopt;
                }

                const char escape = text[position++];
                const std::size_t letter = EscapeLetters.find(escape);

                if (letter != std::string_view::npos)
                {
                    text[written++] = EscapedCharacters[letter];
                    continue;
                }

                const std::optional<std::uint32_t> unit = escape == 'u' ? ReadCodeUnit(text, position) : std::nullopt;

                if (!unit || (*unit >= 0xDC00 && *unit <= 0xDFFF))
                {
                    return std::nullopt;
                }

                std::uint32_t code = *unit;

                if (code >= 0xD800 && code <= 0xDBFF)
                {
                    if (text.size() - position < 2 || text[position] != '\\' || text[position + 1] != 'u')
                    {
                        return std::nullopt;
                    }

                    position += 2;
                    const std::optional<std::uint32_t> low = ReadCodeUnit(text, position);

                    if (!low || *low < 0xDC00 || *low > 0xDFFF)
                    {
                        return std::nullopt;
                    }

                    code = 0x10000 + ((code - 0xD800) << 10U) + (*low - 0xDC00);
                }

                if (code < 0x80)
                {
                    text[written++] = static_cast<char>(code);
                }
                else if (code < 0x800)
                {
                    text[written++] = static_cast<char>(0xC0 | (code >> 6U));
                    text[written++] = static_cast<char>(0x80 | (code & 0x3FU));
                }
                else if (code < 0x10000)
                {
                    text[written++] = static_cast<char>(0xE0 | (code >> 12U));
                    text[written++] = static_cast<char>(0x80 | ((code >> 6U) & 0x3FU));
                    text[written++] = static_cast<char>(0x80 | (code & 0x3FU));
                }
                else
                {
                    text[written++] = static_cast<char>(0xF0 | (code >> 18U));
                    text[written++] = static_cast<char>(0x80 | ((code >> 12U) & 0x3FU));
                    text[written++] = static_cast<char>(0x80 | ((code >> 6U) & 0x3FU));
                    text[written++] = static_cast<char>(0x80 | (code & 0x3FU));
                }
            }

            return std::nullopt;
        }

        void AppendString(std::string& output, std::string_view text)
        {
            output.push_back('"');
            std::size_t start = 0;

            for (std::size_t position = 0; position < text.size(); ++position)
            {
                const char character = text[position];

                if (Plain[static_cast<std::uint8_t>(character)])
                {
                    continue;
                }

                output.append(text.substr(start, position - start));
                output.push_back('\\');
                const std::size_t letter = EscapedCharacters.find(character);

                if (letter != std::string_view::npos)
                {
                    output.push_back(EscapeLetters[letter]);
                }
                else
                {
                    output.append("u00");
                    output.push_back(HexDigits[static_cast<std::uint8_t>(character) >> 4U]);
                    output.push_back(HexDigits[static_cast<std::uint8_t>(character) & 0x0FU]);
                }

                start = position + 1;
            }

            output.append(text.substr(start));
            output.push_back('"');
        }
    }

    std::optional<Object> Object::Parse(std::span<char> text)
    {
        Object object;
        std::size_t position = 0;

        if (!Consume(text, position, '{'))
        {
            return std::nullopt;
        }

        bool isClosed = Consume(text, position, '}');

        while (!isClosed)
        {
            const std::optional<std::string_view> name = ReadString(text, position);

            if (!name || !Consume(text, position, ':'))
            {
                return std::nullopt;
            }

            const std::optional<std::string_view> value = ReadString(text, position);

            if (!value || object.m_count == FieldLimit || object.String(*name))
            {
                return std::nullopt;
            }

            object.m_names[object.m_count] = *name;
            object.m_values[object.m_count] = *value;
            ++object.m_count;
            isClosed = Consume(text, position, '}');

            if (!isClosed && !Consume(text, position, ','))
            {
                return std::nullopt;
            }
        }

        SkipWhitespace(text, position);

        if (position != text.size())
        {
            return std::nullopt;
        }

        return object;
    }

    void Object::Append
    (
        std::string& output,
        std::initializer_list<std::pair<std::string_view, std::string_view>> fields
    )
    {
        output.push_back('{');
        bool isFirst = true;

        for (const auto& [name, value] : fields)
        {
            if (!isFirst)
            {
                output.push_back(',');
            }

            isFirst = false;
            AppendString(output, name);
            output.push_back(':');
            AppendString(output, value);
        }

        output.push_back('}');
    }

    std::optional<std::string_view> Object::String(std::string_view name) const
    {
        for (std::size_t index = 0; index < m_count; ++index)
        {
            if (m_names[index] == name)
            {
                return m_values[index];
            }
        }

        return std::nullopt;
    }
}