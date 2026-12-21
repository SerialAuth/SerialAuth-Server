// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.Database/Result.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace SerialAuth::Database
{
    namespace
    {
        constexpr std::size_t CountSize = sizeof(std::uint16_t);
        constexpr std::size_t LengthSize = sizeof(std::uint32_t);
        constexpr std::uint32_t NullLength = 0xFFFFFFFF;

        template <std::size_t Size>
        std::uint32_t ReadNumber(std::string_view bytes)
        {
            std::array<unsigned char, Size> raw{};
            std::copy_n(bytes.begin(), raw.size(), raw.begin());
            std::uint32_t number = 0;

            for (const unsigned char byte : raw)
            {
                number = (number << 8U) | byte;
            }

            return number;
        }
    }

    std::size_t Result::RowCount() const
    {
        return m_rowCount;
    }

    std::optional<std::string_view> Result::Value(std::size_t row, std::size_t column) const
    {
        const std::string_view rows = m_rows;
        const std::size_t field = m_fields[(row * m_columnCount) + column];
        const std::uint32_t length = ReadNumber<LengthSize>(rows.substr(field));

        if (length == NullLength)
        {
            return std::nullopt;
        }

        return rows.substr(field + LengthSize, length);
    }

    bool Result::AddRow(std::string_view row)
    {
        if (row.size() < CountSize)
        {
            return false;
        }

        const std::size_t columnCount = ReadNumber<CountSize>(row);

        if (m_rowCount > 0 && columnCount != m_columnCount)
        {
            return false;
        }

        const std::size_t firstField = m_fields.size();
        std::size_t offset = CountSize;

        for (std::size_t column = 0; column < columnCount; ++column)
        {
            if (row.size() - offset < LengthSize)
            {
                break;
            }

            const std::uint32_t length = ReadNumber<LengthSize>(row.substr(offset));
            const std::size_t valueSize = length == NullLength ? 0 : length;

            if (row.size() - offset - LengthSize < valueSize)
            {
                break;
            }

            m_fields.push_back(m_rows.size() + offset);
            offset += LengthSize + valueSize;
        }

        if (m_fields.size() - firstField != columnCount || offset != row.size())
        {
            m_fields.resize(firstField);
            return false;
        }

        m_rows.append(row);
        m_columnCount = columnCount;
        ++m_rowCount;
        return true;
    }
}